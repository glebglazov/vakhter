package control

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewayca"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/secrets"
	"github.com/glebglazov/vakhter/internal/sharedpolicy"
	"github.com/glebglazov/vakhter/internal/totp"
)

// readByOwnerReason is why a secret of a source that the owner reads is not
// loaded, and the command that loads it. Doctor and status print it.
const readByOwnerReason = "read by the owner: run vakhter secrets load"

// ownerReason names the gateways to load on when this one refuses an owner load.
func (s *Server) ownerReason(p policy.Policy) string {
	if me, ok := p.Member(s.cfg.Name); ok && me.OwnerLoad == policy.OwnerLoadRefused {
		return readByOwnerReason + " on " + oneOf(p.Senders(me.Name)) + ", which sends it here"
	}
	return readByOwnerReason
}

// view is the policy on disk: the approved folder (state/policy.d), which is
// the policy that runs, and the staged one (state/staged), which waits for a
// proof as a whole, with the files each was read from.
type view struct {
	approvedFiles, stagedFiles map[string][]byte // stagedFiles nil: nothing waits
	approved, staged           policy.Policy
	waits                      []string            // the approval diff of staged over approved
	sameRights                 bool                // waits changes only the text of the files
	stagedBroken               bool                // the files in the staged folder are no valid policy
	notLoaded                  []string            // secrets of the running policy that did not load
	notLoadedSources           map[string][]string // the same lines, by the name of their source
	notLoadedNames             []approve.NotLoaded // the same secrets, with no reference and no error
}

func (v *view) hasStaged() bool { return v.stagedFiles != nil }

// runsStaged says whether the staged files run on this gateway already.
func (v *view) runsStaged() bool { return v.hasStaged() && sameFiles(v.stagedFiles, v.approvedFiles) }

// waiting is what the staged policy changes, for every gateway and not only for
// this one: the lines of a unified diff from the files that run to the staged
// ones. A change that gives and takes no right, such as a comment, is a diff of
// the files as they are, for it is part of what the owner signs.
func (v *view) waiting() []string { return v.waits }

// setWaits writes the diff that waiting returns.
// When the staged files run here already, by a tap on the approval page, they
// wait for the other gateways, and the diff is from sharedFiles, those of the
// newest version.
func (v *view) setWaits(sharedFiles map[string][]byte) error {
	v.waits, v.sameRights = nil, false
	if !v.hasStaged() {
		return nil
	}
	old := v.approvedFiles
	if v.runsStaged() && sharedFiles != nil {
		old = sharedFiles
	}
	from, err := policy.LoadApprovedFiles(old)
	if err != nil {
		return err
	}
	to, err := policy.LoadFiles(v.stagedFiles)
	if err != nil {
		return err
	}
	if v.waits, err = policy.Changes(from, to); err == nil && len(v.waits) == 0 {
		v.sameRights = true
		v.waits = sharedpolicy.Text(old, v.stagedFiles, nil)
	}
	return err
}

// loadPolicy reads policy files as the part that this gateway holds: what it
// serves, and the owner secrets that it sends to other gateways. Each policy
// that the gateway holds comes from here, so a secret for another gateway is
// never loaded or compared. approved reads a policy that this gateway approved
// before, which may be of an older version.
func (s *Server) loadPolicy(files map[string][]byte, approved bool) (policy.Policy, error) {
	load := policy.LoadFiles
	if approved {
		load = policy.LoadApprovedFiles
	}
	p, err := load(files)
	if err != nil {
		return policy.Policy{}, err
	}
	return p.Holds(s.cfg.Name), nil
}

// served is the part of state that the proxy gets: the policy that this
// gateway serves, and only its values. A secret that the gateway holds only to
// send on is then never in a call.
func (s *Server) served(state proxy.State) proxy.State {
	p := state.Policy.OnGateway(s.cfg.Name)
	vault := secrets.Vault{}
	for id := range p.GrantedLocations() {
		if v, ok := state.Vault[id]; ok {
			vault[id] = v
		}
	}
	return proxy.State{Policy: p, Vault: vault, CA: state.CA}
}

func (s *Server) policyDir() string { return filepath.Join(s.cfg.State, "policy.d") }
func (s *Server) stagedDir() string { return filepath.Join(s.cfg.State, "staged") }

// Load reads the policy from disk and makes the first state of the gateway:
// the CA, and the secrets of the grants that load. A secret that does not
// load, for example because its source has no secret zero yet, leaves the
// gateway up so that source.set can fix it; a call that needs it gets a 503.
func (s *Server) Load(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	approvedFiles, err := readFolder(s.policyDir())
	if err != nil {
		return err
	}
	approved, err := s.loadPolicy(approvedFiles, true)
	if err != nil {
		return fmt.Errorf("the approved policy in %s is not valid: %w", s.policyDir(), err)
	}
	v := &view{approvedFiles: approvedFiles, approved: approved}
	if stagedFiles, err := readFolder(s.stagedDir()); err != nil {
		return err
	} else if len(stagedFiles) > 0 {
		if staged, err := s.loadPolicy(stagedFiles, false); err != nil {
			// A staged policy cannot hurt: it only waits. The next stage replaces it.
			// The state tells it, for the change that waited is not done.
			s.logf("the staged policy is not valid and is ignored: %v", err)
			v.stagedBroken = true
		} else {
			v.stagedFiles, v.staged = stagedFiles, staged
		}
	}
	if err := s.loadShared(); err != nil {
		return err
	}
	if err := v.setWaits(s.shared.Load().files); err != nil {
		return fmt.Errorf("write the diff of the staged policy: %w", err)
	}
	if s.cfg.CAWaits && s.rootCA(s.hostsOf(approved)) == nil {
		if err := s.loadNextCA(approved); err != nil {
			return err
		}
	}
	state, err := s.build(ctx, v, &load{})
	if err != nil {
		return err
	}
	s.commit(v, state)
	return nil
}

// load is what a build takes in besides the policy and the secrets it keeps.
type load struct {
	// given holds values that the owner sent, for secrets of sources that the
	// owner reads. They replace what the gateway holds.
	given map[secrets.ID]secrets.Secret
	// reread names the secrets of sources that the gateway reads that it must
	// read again although it holds them. A read that fails keeps the old
	// value, and its line goes to rereadFailed.
	reread       map[secrets.ID]bool
	rereadFailed []string
	// rejected has a line for each value of the owner that the policy cannot
	// use. given has none of them.
	rejected []string
	// newCA is a gateway CA made for this change, in memory. The build uses
	// it in place of the CA on disk, and settle writes it to disk only when
	// the build works. oldCA is then the CA that it replaced.
	newCA, oldCA *gatewayca.CA
	// nextCA is a gateway CA made for this change that waits beside the one
	// that runs, until vakhter ca trust (see Config.CAWaits).
	nextCA *gatewayca.CA
}

// The CA that waits has folders of its own, in those of the CA that runs.
func (s *Server) nextCADirs() (keyDir, certDir string) {
	return filepath.Join(s.cfg.State, "next-ca"), filepath.Join(s.cfg.Public, "next-ca")
}

// loadNextCA opens the CA that waits. A start with a policy whose hosts neither
// CA covers makes one, so that a gateway starts with any policy it approved.
func (s *Server) loadNextCA(p policy.Policy) error {
	keyDir, certDir := s.nextCADirs()
	next, err := gatewayca.Open(keyDir, certDir)
	var file *fs.PathError
	switch {
	case err == nil:
	case errors.As(err, &file) && !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("the gateway CA that waits: %w", err)
	default:
		// None waits, or a stop left a part of it, which must not stop the start.
		if err := s.dropNextCA(); err != nil {
			return err
		}
	}
	hosts := p.OnGateway(s.cfg.Name).Hosts()
	cur, err := gatewayca.Open(s.cfg.State, s.cfg.Public)
	if err != nil {
		return nil // build makes the first CA, or says what is wrong with this one
	}
	missing := cur.Uncovered(hosts)
	if len(missing) > 0 && (next == nil || len(next.Uncovered(hosts)) > 0) {
		if next, err = gatewayca.New(keyDir, certDir, hosts); err != nil {
			return err
		}
		if err := s.keepNextCA(next); err != nil {
			return err
		}
	}
	if len(missing) > 0 {
		s.nextCA.Store(next)
	}
	return nil
}

// keepNextCA puts next in place of the CA that waits. Nobody trusts the old one,
// so it goes, and a stop between the writes only leaves one that
// loadNextCA drops.
func (s *Server) keepNextCA(next *gatewayca.CA) error {
	if err := s.dropNextCA(); err != nil {
		return err
	}
	_, err := next.Keep()
	return err
}

func (s *Server) dropNextCA() error {
	keyDir, certDir := s.nextCADirs()
	return errors.Join(os.RemoveAll(keyDir), os.RemoveAll(certDir))
}

// caRenewal says whether p, as the approved policy, needs a new gateway CA:
// missing are its hosts that the CA that runs does not cover. hosts are what
// the new CA covers: the hosts of p and of the policy that runs, so that the
// CA on disk covers whichever of the two the next start finds. Both are nil
// when the CA covers p, or the CA that waits does, or an iPhone or iPad signs
// for the hosts. The caller holds s.mu.
func (s *Server) caRenewal(p policy.Policy) (hosts, missing []string) {
	need := p.OnGateway(s.cfg.Name).Hosts()
	if s.rootCA(need) != nil {
		return nil, nil
	}
	missing = s.cur.CA.Uncovered(need)
	if next := s.nextCA.Load(); len(missing) == 0 || next != nil && len(next.Uncovered(need)) == 0 {
		return nil, nil
	}
	return s.hostsOf(s.view.Load().approved, p), missing
}

// hostsOf is every host of the policies on this gateway, sorted, each once.
func (s *Server) hostsOf(ps ...policy.Policy) []string {
	var hosts []string
	for _, p := range ps {
		hosts = append(hosts, p.OnGateway(s.cfg.Name).Hosts()...)
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// caNow is the gateway-ca file of the CA that runs. The caller holds s.mu.
func (s *Server) caNow() string { return caText(s.cur.CA.SHA1(), s.cur.CA.Hosts()) }

// renewCA makes the new gateway CA for the hosts of a policy, which l carries
// into settle. Where a person must trust it first, it waits beside the CA that
// runs, so that only the calls to the new hosts fail until then.
func (s *Server) renewCA(l *load, hosts []string) error {
	if s.cfg.CAWaits {
		keyDir, certDir := s.nextCADirs()
		ca, err := gatewayca.New(keyDir, certDir, hosts)
		if err != nil {
			return fmt.Errorf("make a gateway CA for the new hosts: %w", err)
		}
		l.nextCA = ca
		return nil
	}
	return s.replaceCA(l, hosts)
}

// replaceCA makes a gateway CA for hosts that runs at once.
func (s *Server) replaceCA(l *load, hosts []string) error {
	ca, err := gatewayca.New(s.cfg.State, s.cfg.Public, hosts)
	if err != nil {
		return fmt.Errorf("make a new gateway CA: %w", err)
	}
	l.newCA = ca
	return nil
}

// renewed is what the owner needs to trust the CA that settle kept for l.
func (s *Server) renewed(l *load) *CARenewResult {
	if l.nextCA != nil {
		return &CARenewResult{CertPath: l.nextCA.CertPath(), NewSHA1: l.nextCA.SHA1(), Waits: true}
	}
	if l.newCA == nil {
		return nil
	}
	res := &CARenewResult{CertPath: l.newCA.CertPath(), NewSHA1: l.newCA.SHA1()}
	if l.oldCA != nil {
		res.OldSHA1 = l.oldCA.SHA1()
		res.OldKept = filepath.Join(s.cfg.State, "old-ca", l.oldCA.SHA1())
	}
	return res
}

// runningCAHosts are those of hosts that the CA that runs must cover: all of
// them, but none when a CA that covers them waits. The proxy then refuses the
// calls to the hosts that are new.
func (s *Server) runningCAHosts(l *load, hosts []string) []string {
	next := s.nextCA.Load()
	if l.nextCA != nil {
		next = l.nextCA
	}
	if next != nil && len(next.Uncovered(hosts)) == 0 {
		return nil
	}
	return hosts
}

// pickCA gives the CA that runs for hosts: l.newCA, one that an iPhone or iPad
// signed, or the one on disk.
func (s *Server) pickCA(hosts []string, l *load) (*gatewayca.CA, error) {
	if l.newCA != nil {
		return l.newCA, l.newCA.Covers(hosts)
	}
	ca, err := s.rootCA(hosts), error(nil)
	switch {
	case ca != nil: // it may cover less: then only the calls to the other hosts fail
	case !s.haveCur:
		return gatewayca.LoadOrCreate(s.cfg.State, s.cfg.Public, s.runningCAHosts(l, hosts))
	default:
		if ca, err = gatewayca.Open(s.cfg.State, s.cfg.Public); err == nil {
			err = ca.Covers(s.runningCAHosts(l, hosts))
		}
	}
	if err == nil && s.haveCur && ca.SHA1() == s.cur.CA.SHA1() {
		ca = s.cur.CA // keeps its cache of leaves
	}
	return ca, err
}

// build makes the gateway state for the policy of v. It reads only the
// references that are new, and keeps each secret that the running state holds,
// so a change asks 1Password for nothing that is already loaded. It never
// reads a source that the owner reads: those values come only from
// secrets.load, so a secret of such a source that is not held is not loaded. The CA is
// what pickCA gives.
func (s *Server) build(ctx context.Context, v *view, l *load) (proxy.State, error) {
	running := v.approved
	ca, err := s.pickCA(running.OnGateway(s.cfg.Name).Hosts(), l)
	if err != nil {
		return proxy.State{}, err
	}

	vault := secrets.Vault{}
	var failed []string
	bySource := map[string][]string{}
	var names []approve.NotLoaded
	fail := func(id secrets.ID, source, line string) {
		failed = append(failed, line)
		bySource[source] = append(bySource[source], line)
		names = append(names, approve.NotLoaded{Secret: id.String(), Source: source})
	}
	oldRefs := map[secrets.ID]secrets.Location{}
	if s.haveCur {
		oldRefs = s.cur.Policy.GrantedLocations()
	}
	granted := running.GrantedLocations()
	for id, loc := range granted {
		if given, ok := l.given[id]; ok {
			vault[id] = given
			continue
		}
		held, isHeld := s.cur.Vault[id]
		isHeld = isHeld && oldRefs[id] == loc
		works := isHeld && usable(running, id, held.Value()) == nil
		// Only a source that the gateway reads can give a better one here.
		if isHeld && !l.reread[id] && (works || loc.Source.ReadBy == secrets.ByOwner) {
			vault[id] = held
			continue
		}
		if loc.Source.ReadBy == secrets.ByOwner {
			fail(id, loc.Source.Name, fmt.Sprintf("%s (%s): %s", id, loc, s.ownerReason(running)))
			continue
		}
		loaded, err := secrets.Load(ctx, map[secrets.ID]secrets.Location{id: loc}, s.cfg.Resolve)
		line := ""
		if err != nil {
			line = strings.TrimPrefix(err.Error(), "secrets did not resolve:\n  ")
		} else if err = usable(running, id, loaded[id].Value()); err != nil {
			line = fmt.Sprintf("%s (%s): %v", id, loc, err)
		}
		if err != nil {
			if works {
				// A read again that fails leaves the value that works.
				vault[id] = held
				l.rereadFailed = append(l.rereadFailed, line)
				continue
			}
			fail(id, loc.Source.Name, line)
			continue
		}
		maps.Copy(vault, loaded)
	}
	// A value that the policy cannot use is named now, as a secret that did not
	// load, and not at the first call.
	for id, loc := range granted {
		held, ok := vault[id]
		if !ok {
			continue
		}
		if err := usable(running, id, held.Value()); err != nil {
			delete(vault, id)
			fail(id, loc.Source.Name, fmt.Sprintf("%s (%s): %v", id, loc, err))
		}
	}
	sort.Strings(failed)
	v.notLoaded = failed
	v.notLoadedSources = bySource
	slices.SortFunc(names, func(a, b approve.NotLoaded) int { return strings.Compare(a.Secret, b.Secret) })
	v.notLoadedNames = names
	return proxy.State{Policy: running, Vault: vault, CA: ca}, nil
}

// usable says why the policy cannot use value for the secret id: a seed that
// gives no code would fail each call for keys, and a private key that does not
// parse or is not the key of its public_key would fail each signature. The
// error never holds the value. It tells nobody more than the policy does, so a
// caller with no proof can hear it: the public_key is public.
func usable(p policy.Policy, id secrets.ID, value string) error {
	t, _ := p.Tool(id.Tool)
	var err error
	if id.Part == secrets.MFASeed && t.Kind == policy.ToolAWS {
		_, err = totp.Parse(value)
	} else if t.Kind == policy.ToolSSH {
		_, err = t.SSH[id.Name].Signer(value)
	}
	return err
}

// notLoadedOf adds to lines what v says about the secrets in names. A secret
// that lines tell about already gets no second line.
func (v *view) notLoadedOf(names map[string]bool, lines []string) []string {
	nameOf := func(line string) string { name, _, _ := strings.Cut(line, " ("); return name }
	out := slices.Clone(lines)
	for _, line := range v.notLoaded {
		if n := nameOf(line); names[n] && !slices.ContainsFunc(lines, func(l string) bool { return nameOf(l) == n }) {
			out = append(out, line)
		}
	}
	slices.Sort(out)
	return out
}

// commit makes state and v what the gateway runs. The caller holds s.mu.
func (s *Server) commit(v *view, state proxy.State) {
	for _, line := range v.notLoaded {
		s.logf("secret not loaded: %s", line)
	}
	s.use(state)
	s.view.Store(v)
}

// use makes state what the gateway runs. The caller holds s.mu.
func (s *Server) use(state proxy.State) {
	s.cur, s.haveCur = state, true
	s.keepCAInUse()
	s.cfg.Gateway.Use(s.served(state))
}

// dropCoveredCA removes the CA that waits when the one that runs covers all hosts
// of p, so nothing waits for it. The caller holds s.mu.
func (s *Server) dropCoveredCA(p policy.Policy) {
	if s.nextCA.Load() == nil || len(s.cur.CA.Uncovered(s.hostsOf(p))) > 0 {
		return
	}
	s.nextCA.Store(nil)
	if err := s.dropNextCA(); err != nil {
		s.logf("remove the gateway CA that waited: %v", err)
	}
}

// reload makes the state again from the policy on disk. Each secret that
// failed before is tried again, and the CA on disk is used.
func (s *Server) reload(ctx context.Context) (*view, error) {
	next := *s.view.Load()
	state, err := s.build(ctx, &next, &load{})
	if err != nil {
		return nil, err
	}
	s.commit(&next, state)
	return &next, nil
}

// meet gives the files of the policy that runs without the rights that the
// staged files take away, for policy stage --removals-now.
func (s *Server) meet(approvedFiles, stagedFiles map[string][]byte) (map[string][]byte, error) {
	approved, err := s.loadPolicy(approvedFiles, true)
	if err != nil {
		return nil, err
	}
	staged, err := s.loadPolicy(stagedFiles, false)
	if err != nil {
		return nil, err
	}
	met := policy.Meet(approved, staged)
	switch {
	case policy.Equal(met, approved):
		return approvedFiles, nil
	case policy.Equal(met, staged):
		return stagedFiles, nil
	}
	return policy.Files(met)
}

// settle makes approvedFiles the approved policy and stagedFiles the staged
// one. Staged files wait only while they differ from the files that run or
// from sharedFiles, those of the newest version. It builds the new state
// first and writes the files only when that works; then it swaps the state in.
// l carries the values that the owner sent, for the build, and a new CA, which
// settle writes. It returns the new view and the changes of the running
// policy, as the lines of a diff.
func (s *Server) settle(ctx context.Context, approvedFiles, stagedFiles, sharedFiles map[string][]byte, l *load) (*view, []string, error) {
	approved, err := s.loadPolicy(approvedFiles, true)
	if err != nil {
		return nil, nil, err
	}
	v := &view{approvedFiles: approvedFiles, approved: approved}
	before := s.view.Load()
	v.stagedBroken = stagedFiles == nil && before.stagedBroken
	if stagedFiles != nil && !(sameFiles(stagedFiles, approvedFiles) && (sharedFiles == nil || sameFiles(stagedFiles, sharedFiles))) {
		if v.staged, err = s.loadPolicy(stagedFiles, false); err != nil {
			return nil, nil, err
		}
		v.stagedFiles = stagedFiles
	}
	if err := v.setWaits(sharedFiles); err != nil {
		return nil, nil, fmt.Errorf("write the diff of the staged policy: %w", err)
	}
	changes, err := policy.Changes(before.approved, v.approved)
	if err != nil {
		return nil, nil, fmt.Errorf("write the diff of the running policy: %w", err)
	}
	state, err := s.build(ctx, v, l)
	if err != nil {
		return nil, nil, err
	}
	// The CA goes before the policy: a stop between the two leaves a CA that
	// covers the hosts of both policies, never a policy that the CA on disk
	// does not cover, which would stop the next start.
	if l.newCA != nil {
		if l.oldCA, err = l.newCA.Keep(); err != nil {
			return nil, nil, fmt.Errorf("write the new gateway CA: %w", err)
		}
	}
	if err := s.keepWayBack(approved, state.CA); err != nil {
		return nil, nil, err
	}
	if l.nextCA != nil {
		if err := s.keepNextCA(l.nextCA); err != nil {
			return nil, nil, fmt.Errorf("write the gateway CA for the new hosts: %w", err)
		}
		s.nextCA.Store(l.nextCA)
	}
	if !sameFiles(v.approvedFiles, before.approvedFiles) {
		if err := replaceFolder(s.policyDir(), v.approvedFiles); err != nil {
			return nil, nil, fmt.Errorf("write the approved policy: %w", err)
		}
	}
	if !sameFiles(v.stagedFiles, before.stagedFiles) || v.hasStaged() != before.hasStaged() || v.stagedBroken != before.stagedBroken {
		if err := s.writeStaged(v); err != nil {
			return nil, nil, fmt.Errorf("write the staged policy: %w", err)
		}
	}
	s.commit(v, state)
	s.dropCoveredCA(v.approved)
	s.apps.wake()
	return v, changes, nil
}

// writeStaged makes state/staged hold the staged policy of v, or removes it.
func (s *Server) writeStaged(v *view) error {
	if !v.hasStaged() {
		return os.RemoveAll(s.stagedDir())
	}
	return replaceFolder(s.stagedDir(), v.stagedFiles)
}
