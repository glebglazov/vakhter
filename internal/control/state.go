package control

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/glebglazov/vakhter/internal/gatewayca"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/secrets"
	"github.com/glebglazov/vakhter/internal/totp"
)

// readByOwnerReason is why a secret of a source that the owner reads is not
// loaded, and the command that loads it. Doctor and status print it.
const readByOwnerReason = "read by the owner: run vakhter secrets load"

// view is the policy on disk: the approved folder (state/policy.d), which is
// the policy that runs, and the staged one (state/staged), whose additions wait
// for a proof, with the files each was read from.
type view struct {
	approvedFiles, stagedFiles map[string][]byte // stagedFiles nil: nothing waits
	approved, staged           policy.Policy
	waits                      []string            // the approval diff of staged over approved
	notLoaded                  []string            // secrets of the running policy that did not load
	notLoadedSources           map[string][]string // the same lines, by the name of their source
}

func (v *view) hasStaged() bool { return v.stagedFiles != nil }

// waiting is what the staged policy adds: the lines of a unified diff from the
// policy that runs to the staged one. The removals are in the policy that runs
// already, so each line of it waits for a proof.
func (v *view) waiting() []string { return v.waits }

// setWaits writes the diff that waiting returns.
func (v *view) setWaits() (err error) {
	v.waits = nil
	if v.hasStaged() {
		v.waits, err = policy.Changes(v.approved, v.staged)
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
			s.logf("the staged policy is not valid and is ignored: %v", err)
		} else {
			v.stagedFiles, v.staged = stagedFiles, staged
		}
	}
	if err := v.setWaits(); err != nil {
		return fmt.Errorf("write the diff of the staged policy: %w", err)
	}
	state, err := s.build(ctx, v, &load{})
	if err != nil {
		return err
	}
	s.commit(v, state)
	if s.signed, err = s.readVersion(); err != nil {
		return err
	}
	if _, version, err := s.applyWaiting(ctx); err != nil {
		s.logf("the signed policy version %d waits, and it did not apply: %v", s.signed.Newest.Version, err)
	} else if version > 0 {
		s.logf("applied the signed policy version %d", version)
	}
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
	// newCA is a gateway CA made for this change, in memory. The build uses
	// it in place of the CA on disk, and settle writes it to disk only when
	// the build works. oldCA is then the CA that it replaced.
	newCA, oldCA *gatewayca.CA
}

// caRenewal says whether p, as the approved policy, needs a new gateway CA:
// missing are its hosts that the CA that runs does not cover. hosts are what
// the new CA covers: the hosts of p and of the policy that runs, so that the
// CA on disk covers whichever of the two the next start finds. Both are nil
// when the CA covers p. The caller holds s.mu.
func (s *Server) caRenewal(p policy.Policy) (hosts, missing []string) {
	if missing = s.cur.CA.Uncovered(p.OnGateway(s.cfg.Name).Hosts()); len(missing) == 0 {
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

// renewCA makes the new gateway CA for hosts that l carries into settle.
func (s *Server) renewCA(l *load, hosts []string) error {
	ca, err := gatewayca.New(s.cfg.State, s.cfg.Public, hosts)
	if err != nil {
		return fmt.Errorf("make a new gateway CA: %w", err)
	}
	l.newCA = ca
	return nil
}

// renewed is what the owner needs to trust the CA that settle kept for l.
func (s *Server) renewed(l *load) *CARenewResult {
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

// build makes the gateway state for the policy of v. It reads only the
// references that are new, and keeps each secret that the running state holds,
// so a change asks 1Password for nothing that is already loaded. It never
// reads a source that the owner reads: those values come only from
// secrets.load, so a secret of such a source that is not held is not loaded. The CA is
// l.newCA when the change makes one, else the one on disk.
func (s *Server) build(ctx context.Context, v *view, l *load) (proxy.State, error) {
	running := v.approved
	hosts := running.OnGateway(s.cfg.Name).Hosts()
	var ca *gatewayca.CA
	var err error
	if l.newCA != nil {
		ca, err = l.newCA, l.newCA.Covers(hosts)
	} else if !s.haveCur {
		ca, err = gatewayca.LoadOrCreate(s.cfg.State, s.cfg.Public, hosts)
	} else if ca, err = gatewayca.Open(s.cfg.State, s.cfg.Public); err == nil {
		if ca.SHA1() == s.cur.CA.SHA1() {
			ca = s.cur.CA // keeps its cache of leaves
		}
		err = ca.Covers(hosts)
	}
	if err != nil {
		return proxy.State{}, err
	}

	vault := secrets.Vault{}
	var failed []string
	bySource := map[string][]string{}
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
		if held, ok := s.cur.Vault[id]; ok && oldRefs[id] == loc && !l.reread[id] {
			vault[id] = held
			continue
		}
		if loc.Source.ReadBy == secrets.ByOwner {
			line := fmt.Sprintf("%s (%s): %s", id, loc, readByOwnerReason)
			failed = append(failed, line)
			bySource[loc.Source.Name] = append(bySource[loc.Source.Name], line)
			continue
		}
		loaded, err := secrets.Load(ctx, map[secrets.ID]secrets.Location{id: loc}, s.cfg.Resolve)
		if err != nil {
			line := strings.TrimPrefix(err.Error(), "secrets did not resolve:\n  ")
			if held, ok := s.cur.Vault[id]; ok && oldRefs[id] == loc {
				// A read again that fails leaves the value that works.
				vault[id] = held
				l.rereadFailed = append(l.rereadFailed, line)
				continue
			}
			failed = append(failed, line)
			bySource[loc.Source.Name] = append(bySource[loc.Source.Name], line)
			continue
		}
		maps.Copy(vault, loaded)
	}
	// A seed that gives no code would fail each call for keys, and a private
	// key that does not parse or is not the key of its public_key would fail
	// each signature, so each is named now, as a secret that did not load.
	// The error never holds the seed or the key.
	for id, loc := range granted {
		held, ok := vault[id]
		if !ok {
			continue
		}
		var err error
		t, _ := running.Tool(id.Tool)
		if id.Part == secrets.MFASeed && t.Kind == policy.ToolAWS {
			_, err = totp.Parse(held.Value())
		} else if t.Kind == policy.ToolSSH {
			_, err = t.SSH[id.Name].Signer(held.Value())
		}
		if err != nil {
			delete(vault, id)
			line := fmt.Sprintf("%s (%s): %v", id, loc, err)
			failed = append(failed, line)
			bySource[loc.Source.Name] = append(bySource[loc.Source.Name], line)
		}
	}
	sort.Strings(failed)
	v.notLoaded = failed
	v.notLoadedSources = bySource
	return proxy.State{Policy: running, Vault: vault, CA: ca}, nil
}

// commit makes state and v what the gateway runs. The caller holds s.mu.
func (s *Server) commit(v *view, state proxy.State) {
	for _, line := range v.notLoaded {
		s.logf("secret not loaded: %s", line)
	}
	s.cur, s.haveCur = state, true
	s.cfg.Gateway.Use(s.served(state))
	s.view.Store(v)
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

// settle makes approvedFiles the approved policy and stagedFiles the staged
// one. What the staged policy takes away applies at once: the approved policy
// becomes Meet(approved, staged) and is written to disk, so a later stage is
// compared with the policy that runs and cannot bring a removal back. A staged
// policy that adds nothing becomes the approved one. It builds the new state
// first and writes the files only when that works; then it swaps the state
// in. l carries the values that the owner sent, for the build. It returns the
// new view and the changes of the running policy, as the lines of a diff. With l.newCA, it also
// writes that CA, which then runs.
func (s *Server) settle(ctx context.Context, approvedFiles, stagedFiles map[string][]byte, l *load) (*view, []string, error) {
	approved, err := s.loadPolicy(approvedFiles, true)
	if err != nil {
		return nil, nil, err
	}
	v := &view{approvedFiles: approvedFiles, approved: approved}
	if stagedFiles != nil {
		staged, err := s.loadPolicy(stagedFiles, false)
		if err != nil {
			return nil, nil, err
		}
		met := policy.Meet(approved, staged)
		switch {
		case policy.Equal(met, staged):
			v.approvedFiles, v.approved = stagedFiles, staged
		case policy.Equal(met, approved):
			v.stagedFiles, v.staged = stagedFiles, staged
		default:
			metFiles, err := policy.Files(met)
			if err != nil {
				return nil, nil, err
			}
			if v.approved, err = s.loadPolicy(metFiles, false); err != nil {
				return nil, nil, fmt.Errorf("the policy after the removals is not valid: %w", err)
			}
			v.approvedFiles = metFiles
			v.stagedFiles, v.staged = stagedFiles, staged
		}
	}
	if err := v.setWaits(); err != nil {
		return nil, nil, fmt.Errorf("write the diff of the staged policy: %w", err)
	}
	before := s.view.Load()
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
	if !sameFiles(v.approvedFiles, before.approvedFiles) {
		if err := replaceFolder(s.policyDir(), v.approvedFiles); err != nil {
			return nil, nil, fmt.Errorf("write the approved policy: %w", err)
		}
	}
	if !sameFiles(v.stagedFiles, before.stagedFiles) || v.hasStaged() != before.hasStaged() {
		if err := s.writeStaged(v); err != nil {
			return nil, nil, fmt.Errorf("write the staged policy: %w", err)
		}
	}
	s.commit(v, state)
	return v, changes, nil
}

// writeStaged makes state/staged hold the staged policy of v, or removes it.
func (s *Server) writeStaged(v *view) error {
	if !v.hasStaged() {
		return os.RemoveAll(s.stagedDir())
	}
	return replaceFolder(s.stagedDir(), v.stagedFiles)
}
