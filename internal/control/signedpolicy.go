package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/sharedpolicy"
)

// One touch in an app approves a policy change on every gateway. The app signs
// a policy version: a number, the version before it, and the hash of the
// files. The files travel with it. Each gateway checks the signature by itself
// against its own roster, so it does not matter who brings a version: an app,
// or another gateway. No gateway trusts another one for a policy.
//
// A tap on the approval page signs no version. Its files run on that gateway
// only, until the next version replaces them.

const signedPolicyKind = "vakhter/signed-policy/2"

// signedPolicy is what one gateway sends to another: every version, and the
// files of the newest one.
type signedPolicy struct {
	Versions []approval.Signed `json:"versions"`
	Files    map[string][]byte `json:"files"`
}

// sharedPolicy is the chain of versions that this gateway took, and the files
// of the newest one. A gateway keeps a version only once it runs, so a version
// that it cannot run stays with the sender, which tries again.
type sharedPolicy struct {
	chain sharedpolicy.Chain
	files map[string][]byte // nil: no version yet
}

// newest is the version that counts here; its number is 0 when there is none.
func (p *sharedPolicy) newest() sharedpolicy.Version {
	v, _ := p.chain.Newest()
	return v
}

// earlier is the number of an older version with exactly these files; 0: none.
func (p *sharedPolicy) earlier(files map[string][]byte) uint64 {
	hash := policy.HashFiles(files)
	if p.newest().Files == hash {
		return 0
	}
	for i := len(p.chain) - 1; i >= 0; i-- {
		if p.chain[i].Files == hash {
			return p.chain[i].Version
		}
	}
	return 0
}

func (s *Server) sharedPath() string { return filepath.Join(s.cfg.State, "shared-policy.json") }

// versionPath holds only the number of the version that runs. An older vakhter
// reads it, so the numbers go on when the owner goes back to one, and the
// first version of an app comes after those that a passkey signed.
func (s *Server) versionPath() string { return filepath.Join(s.cfg.State, "policy-version.json") }

type versionFile struct {
	Runs uint64 `json:"runs"`
}

// loadShared reads the versions from disk. The caller holds s.mu.
func (s *Server) loadShared() error {
	var number versionFile
	if err := readJSON(s.versionPath(), &number); err != nil {
		return err
	}
	s.runs.Store(number.Runs)
	var file signedPolicy
	if err := readJSON(s.sharedPath(), &file); err != nil {
		return err
	}
	chain, err := sharedpolicy.Open(file.Versions)
	if err != nil {
		return fmt.Errorf("%s: %w", s.sharedPath(), err)
	}
	p := &sharedPolicy{chain, file.Files}
	if len(chain) > 0 && policy.HashFiles(p.files) != p.newest().Files {
		return fmt.Errorf("%s: the files are not those of version %d", s.sharedPath(), p.newest().Version)
	}
	s.shared.Store(p)
	return nil
}

// readJSON reads a file of the state folder. A missing file leaves v as it is.
func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(data, v)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	// Without Sync, a power loss after the rename can leave an empty file.
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// keepShared writes p, whose files run now, and wakes who waits for it: the
// other gateways and the apps. The caller holds s.mu.
func (s *Server) keepShared(p *sharedPolicy) error {
	if err := s.mayKeep(); err != nil {
		return err
	}
	if err := writeJSON(s.sharedPath(), signedPolicy{p.chain.Signed(), p.files}); err != nil {
		return err
	}
	runs := p.newest().Version
	if err := writeJSON(s.versionPath(), versionFile{runs}); err != nil {
		return err
	}
	s.shared.Store(p)
	s.runs.Store(runs)
	s.wakeCarry()
	s.apps.wake()
	return nil
}

func (s *Server) wakeCarry() {
	select {
	case s.carry <- struct{}{}:
	default:
	}
}

// checkVersions gives the chain with the offered versions, when they come after
// the one that runs here. took is false when this gateway has them already.
func (s *Server) checkVersions(versions []approval.Signed, files map[string][]byte) (next *sharedPolicy, took bool, err error) {
	if !s.appsReady() {
		return nil, false, errors.New("this gateway is not on a roster, so it takes no policy from an app")
	}
	s.tellVersion(versions)
	chain, took, err := s.shared.Load().chain.Take(versions, s.rosterNow())
	if err != nil || !took {
		return nil, false, err
	}
	if err := sharedpolicy.CheckFiles(files); err != nil {
		return nil, false, err
	}
	next = &sharedPolicy{chain, files}
	if n := next.newest(); policy.HashFiles(files) != n.Files {
		return nil, false, fmt.Errorf("the files are not those of policy version %d", n.Version)
	}
	return next, true, nil
}

// maxTold is how many versions a gateway remembers that it told of.
const maxTold = 1000

// tellVersion tells the owner's apps once of a well signed version that is new
// here, when this gateway has the push key of Apple. It does so also for a
// version that this gateway then refuses, for another one may run it, and with
// no look at notices_to. So neither the version nor the gateway that brought it
// can keep the notice back.
func (s *Server) tellVersion(versions []approval.Signed) {
	if len(versions) == 0 {
		return
	}
	v, err := sharedpolicy.Read(versions[len(versions)-1])
	if err != nil || v.Counts(s.rosterNow()) != nil || s.shared.Load().chain.Knows(v.Hash) {
		return
	}
	s.told.mu.Lock()
	defer s.told.mu.Unlock()
	if !s.told.versions[v.Hash] {
		if len(s.told.versions) >= maxTold || s.told.versions == nil {
			s.told.versions = map[approval.Hash]bool{}
		}
		s.told.versions[v.Hash] = true
		s.apple.send(s.rosterNow(), s.cfg.Name, "", appNotice{Kind: policyVersion, Version: v.Version}, policyNoticeTTL)
	}
}

// takeShared runs a policy version that somebody brought and then keeps it. Its
// files replace those that run, also the ones that only this gateway had from
// a tap on its approval page. A stop between the two writes leaves the files
// without their version, and the sender brings it again. It returns the
// changes of the running policy, and false when this gateway had the version.
func (s *Server) takeShared(ctx context.Context, versions []approval.Signed, files map[string][]byte) ([]string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, took, err := s.checkVersions(versions, files)
	if err != nil || !took {
		return nil, false, err
	}
	if err := s.mayKeep(); err != nil { // before the files go to policy.d
		return nil, false, err
	}
	p, err := s.loadPolicy(files, false)
	if err != nil {
		return nil, false, fmt.Errorf("policy version %d does not load here, so the old policy runs on: %w", next.newest().Version, err)
	}
	l := &load{}
	caHosts, _ := s.caRenewal(p)
	caOld := s.caNow()
	if caHosts != nil {
		if err := s.renewCA(l, caHosts); err != nil {
			return nil, false, err
		}
	}
	_, changes, err := s.settle(ctx, files, s.view.Load().stagedFiles, next.files, l)
	if err != nil {
		return nil, false, fmt.Errorf("policy version %d did not apply, so the old policy runs on: %w", next.newest().Version, err)
	}
	if ca := s.renewed(l); ca != nil {
		changes = append(changes, fileDiff(caFile, caOld, caText(ca.NewSHA1, caHosts))...)
		if ca.Waits {
			s.logf("made the gateway CA %s for the new hosts of policy version %d: they work after vakhter ca trust on this machine", ca.NewSHA1, next.newest().Version)
		} else {
			s.logf("made the new gateway CA %s (%s) for the hosts of policy version %d: each program that vakhter run started must start again", ca.NewSHA1, ca.CertPath, next.newest().Version)
		}
	}
	return changes, true, s.keepShared(next)
}

// SignedPolicy takes the policy versions that another gateway carries. The
// approval page posts it.
func (s *Server) SignedPolicy(signed gatewaykey.Signed) error {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "policy.signed"}
	err := func() error {
		msg, err := s.openRelay(signed, signedPolicyKind, func(_, _ policy.Member) bool { return true })
		if err != nil {
			return err
		}
		if msg.Policy == nil {
			return fmt.Errorf("a signed policy message from %s with no policy", msg.From)
		}
		return s.bringShared(msg.Policy.Versions, msg.Policy.Files, "from "+msg.From, &entry)
	}()
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("signed policy: %v", err)
	}
	s.cfg.Audit.Write(entry)
	return err
}

// bringShared takes versions from who, and says in entry what they did.
func (s *Server) bringShared(versions []approval.Signed, files map[string][]byte, who string, entry *audit.Entry) error {
	changes, took, err := s.takeShared(context.Background(), versions, files)
	if err != nil {
		return fmt.Errorf("%w (%s)", err, who)
	}
	entry.Outcome, entry.Changes = audit.Done, changes
	if len(changes) > 0 {
		entry.Outcome = audit.Reloaded
	}
	n := s.shared.Load().newest()
	entry.Reason = fmt.Sprintf("version %d, files %s, %s", n.Version, n.Files.Short(), who)
	if !took {
		entry.Reason += ": had it already"
		return nil
	}
	s.rememberVersion(versions[len(versions)-1], n.Version, changes)
	return nil
}

// localChanges is what runs only here, as a diff from the files of the newest
// version: what a tap on the approval page approved, and the removals of
// policy stage --removals-now. nil: nothing, or there is no version.
func (s *Server) localChanges() ([]string, error) {
	p, v := s.shared.Load(), s.view.Load()
	if p.files == nil || sameFiles(p.files, v.approvedFiles) {
		return nil, nil
	}
	shared, err := s.loadPolicy(p.files, true)
	if err != nil {
		return nil, err
	}
	return policy.Changes(shared, v.approved)
}

// appPolicy is what a pull says about the policy. The tag changes with the rest.
func (s *Server) appPolicy() (*approve.AppPolicy, error) {
	p := s.shared.Load()
	local, err := s.localChanges()
	if err != nil {
		return nil, err
	}
	out := &approve.AppPolicy{Runs: s.runs.Load(), Versions: p.chain.Signed(), Files: p.files, Local: local}
	data, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	out.Tag = hex.EncodeToString(sum[:8])
	return out, nil
}

// carryPolicy sends the policy versions to each other gateway until each one
// has the newest.
func (s *Server) carryPolicy(ctx context.Context) {
	took := map[string]approval.Hash{} // by gateway: the version that it took
	s.carryLoop(ctx, s.carry, func() bool { return s.carryOnce(ctx, took) })
}

// carryLoop runs once, which sends the newest thing to each gateway that has
// not taken it and says whether all have: at the start, on each wake, and
// again after a wait that doubles while a gateway does not answer. A gateway
// that has it already answers yes, so a start sends it again at no cost.
func (s *Server) carryLoop(ctx context.Context, wake <-chan struct{}, once func() bool) {
	retry := s.cfg.CarryRetry
	for {
		var again <-chan time.Time
		if !once() {
			again = time.After(retry)
			retry = min(retry*2, relayMaxRetry)
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
			retry = s.cfg.CarryRetry
		case <-again:
		}
	}
}

// carryOnce reports whether each other gateway has the newest version.
func (s *Server) carryOnce(ctx context.Context, took map[string]approval.Hash) bool {
	p := s.shared.Load()
	if len(p.chain) == 0 || s.cfg.Name == "" || s.cfg.Party.Origin == "" {
		return true
	}
	newest := p.newest()
	all := true
	for _, g := range s.otherGateways() {
		if took[g.Name] == newest.Hash {
			continue
		}
		if err := s.sendSigned(ctx, g.Name, &signedPolicy{p.chain.Signed(), p.files}); err != nil {
			s.logf("signed policy: send version %d to %s: %v", newest.Version, g.Name, err)
			all = false
			continue
		}
		took[g.Name] = newest.Hash
		s.wakeDeliver() // it refuses a send with secrets that its older policy does not name
	}
	return all
}

func (s *Server) sendSigned(ctx context.Context, to string, sp *signedPolicy) error {
	payload, err := json.Marshal(relayMessage{Kind: signedPolicyKind, From: s.cfg.Name, To: to, Time: s.cfg.Now(), Policy: sp})
	if err != nil {
		return err
	}
	return s.postRelay(ctx, to, "/relay/policy", s.key.Sign(payload))
}
