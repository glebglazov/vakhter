package control

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proof"
)

// One passkey tap approves one policy change on every gateway. policy.approve
// asks the passkey to sign the hash of the staged files with the next policy
// version. Each gateway sends that signed policy to the other gateways of its
// policy, and each one checks the signature itself, against its own passkeys
// and its own staged files, before it applies its own part. No gateway trusts
// another for a policy: the gateway key of the sender only says who carried
// the signature.

const signedPolicyKind = "vakhter/signed-policy/1"

// signedPolicy is a passkey's approval of the policy files with Hash, as
// policy version Version.
type signedPolicy struct {
	Version   uint64           `json:"version"`
	Hash      policy.FilesHash `json:"hash"`
	Assertion proof.Assertion  `json:"assertion"`
}

// policyChallenge is what the passkey signs for a signed policy. Its prefix
// keeps it apart from the random challenge of any other operation, so a
// signature of one kind cannot approve the other.
func policyChallenge(version uint64, hash policy.FilesHash) []byte {
	h := sha256.New()
	h.Write([]byte("vakhter signed policy 1\n"))
	h.Write(binary.BigEndian.AppendUint64(nil, version))
	h.Write(hash[:])
	return h.Sum(nil)
}

// versionState is what state/policy-version.json keeps: the policy version
// that runs, and the newest signed policy that this gateway took. Newest is
// kept after it applies, so the gateway can send it to a gateway that was
// down. Only a passkey proof moves the version: a stage and Touch ID leave it.
type versionState struct {
	Runs   uint64        `json:"runs"`
	Newest *signedPolicy `json:"newest,omitempty"`
}

// waiting is the signed policy whose files this gateway has not staged yet.
func (v versionState) waiting() *signedPolicy {
	if v.Newest != nil && v.Newest.Version > v.Runs {
		return v.Newest
	}
	return nil
}

// next is the version that the next signed policy gets.
func (v versionState) next() uint64 {
	n := v.Runs
	if v.Newest != nil {
		n = max(n, v.Newest.Version)
	}
	return n + 1
}

// newer refuses a signed policy that is not higher than the version that runs
// and the newest one that waits.
func (v versionState) newer(version uint64) error {
	top := v.next() - 1
	if version <= top {
		return fmt.Errorf("policy version %d is not higher than %d, the newest that this gateway has", version, top)
	}
	return nil
}

func (s *Server) versionPath() string { return filepath.Join(s.cfg.State, "policy-version.json") }

func (s *Server) readVersion() (versionState, error) {
	var v versionState
	data, err := os.ReadFile(s.versionPath())
	if errors.Is(err, fs.ErrNotExist) {
		return v, nil
	}
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return v, fmt.Errorf("%s: %w", s.versionPath(), err)
	}
	return v, nil
}

// keepVersion writes v and makes it what the gateway has. The caller holds
// s.mu.
func (s *Server) keepVersion(v versionState) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := s.versionPath() + ".new"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.versionPath()); err != nil {
		return err
	}
	s.signed = v
	return nil
}

// signNew keeps sp as the newest signed policy, which now runs, and wakes
// carryLoop to send it. The caller holds s.mu.
func (s *Server) signNew(sp signedPolicy) error {
	if err := s.keepVersion(versionState{Runs: sp.Version, Newest: &sp}); err != nil {
		return err
	}
	s.wakeCarry()
	return nil
}

func (s *Server) wakeCarry() {
	select {
	case s.carry <- struct{}{}:
	default:
	}
}

// applyWaiting applies the signed policy that waits when this gateway has its
// files: staged, or approved already after a stop between the two writes. It
// writes the policy first and the version after it, so a stop between them
// leaves files that the next start finds approved. Otherwise the signature
// waits for the next stage. When the files add hosts that the gateway CA does
// not cover, it makes a new CA too. The caller holds s.mu. It returns the changes of
// the running policy and the version that applied, 0 when none did.
func (s *Server) applyWaiting(ctx context.Context) ([]string, uint64, error) {
	w := s.signed.waiting()
	if w == nil {
		return nil, 0, nil
	}
	v := s.view.Load()
	var changes []string
	switch {
	case v.hasStaged() && policy.HashFiles(v.stagedFiles) == w.Hash:
		// The signature approves the files, and with them the new gateway
		// CA that their hosts need here, as policy.approve makes one on the
		// gateway where the passkey signed.
		l := &load{}
		var caOld string
		caHosts, _ := s.caRenewal(v.staged)
		if caHosts != nil {
			caOld = caText(s.cur.CA.SHA1(), s.cur.CA.Hosts())
			if err := s.renewCA(l, caHosts); err != nil {
				return nil, 0, err
			}
		}
		var err error
		if _, changes, err = s.settle(ctx, v.stagedFiles, nil, l); err != nil {
			return nil, 0, err
		}
		if ca := s.renewed(l); ca != nil {
			changes = append(changes, fileDiff(caFile, caOld, caText(ca.NewSHA1, caHosts))...)
			s.logf("made the new gateway CA %s (%s) for the hosts of the signed policy version %d: vakhter doctor on this machine checks that you trust it, and each program that vakhter run started must start again", ca.NewSHA1, ca.CertPath, w.Version)
		}
	case !v.hasStaged() && policy.HashFiles(v.approvedFiles) == w.Hash:
	default:
		return nil, 0, nil
	}
	next := s.signed
	next.Runs = w.Version
	if err := s.keepVersion(next); err != nil {
		return nil, 0, err
	}
	return changes, w.Version, nil
}

// SignedPolicy takes a signed policy that another gateway of the policy
// carries. The approval page posts it.
func (s *Server) SignedPolicy(signed gatewaykey.Signed) error {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "policy.signed"}
	defer func() { s.cfg.Audit.Write(entry) }()
	reason, changes, err := s.takeSigned(signed)
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("signed policy: %v", err)
		return err
	}
	entry.Outcome, entry.Reason, entry.Changes = audit.Done, reason, changes
	if len(changes) > 0 {
		entry.Outcome = audit.Reloaded
	}
	return nil
}

func (s *Server) takeSigned(signed gatewaykey.Signed) (string, []string, error) {
	msg, err := s.openRelay(signed, signedPolicyKind, func(_, _ policy.Member) bool { return true })
	if err != nil {
		return "", nil, err
	}
	sp := msg.Policy
	if sp == nil {
		return "", nil, fmt.Errorf("a signed policy message from %s with no policy", msg.From)
	}
	about := fmt.Sprintf("version %d, files %s, from %s", sp.Version, sp.Hash.Short(), msg.From)
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.signed.Newest; n != nil && n.Version == sp.Version && n.Hash == sp.Hash {
		return about + ": had it already", nil, nil
	}
	if err := s.signed.newer(sp.Version); err != nil {
		return "", nil, fmt.Errorf("%s: %w", about, err)
	}
	if !slices.Contains(s.view.Load().approved.Gateway.Proofs, policy.Passkey) {
		return "", nil, fmt.Errorf("%s: the policy of this gateway does not accept a passkey", about)
	}
	keys, err := s.usableKeys()
	if err != nil {
		return "", nil, err
	}
	origins, err := s.policyOrigins()
	if err != nil {
		return "", nil, err
	}
	key, err := s.cfg.Party.CheckAssertionFrom(origins, policyChallenge(sp.Version, sp.Hash), sp.Assertion, keys)
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", about, err)
	}
	if err := s.keys.Update(key); err != nil {
		return "", nil, err
	}
	next := s.signed
	next.Newest = sp
	if err := s.keepVersion(next); err != nil {
		return "", nil, err
	}
	s.wakeCarry()
	changes, applied, err := s.applyWaiting(context.Background())
	if err != nil {
		return "", nil, fmt.Errorf("%s: kept, but it did not apply: %w", about, err)
	}
	if applied == 0 {
		return about + ": waits for the same staged files", nil, nil
	}
	return about + ": applied", changes, nil
}

// policyOrigins are the approval pages where a passkey may sign a signed
// policy: this gateway's own, and the one of each gateway of its policy. Only
// a signed policy takes the pages of other gateways; every other proof comes
// from this gateway's own page.
func (s *Server) policyOrigins() ([]string, error) {
	origins := []string{s.cfg.Party.Origin}
	for _, m := range s.view.Load().approved.Members {
		if m.Name == s.cfg.Name {
			continue
		}
		o, err := s.memberOrigin(m.Name)
		if err != nil {
			return nil, err
		}
		origins = append(origins, o)
	}
	return origins, nil
}

// memberOrigin is the approval page of another gateway: its name in the
// tailnet domain of this gateway's page, at the same port.
func (s *Server) memberOrigin(name string) (string, error) {
	// The passkey address may be the tailnet itself, so the domain comes
	// from the page's own name.
	u, err := url.Parse(s.cfg.Party.Origin)
	if err != nil || s.cfg.Party.Origin == "" {
		return "", errors.New("this gateway has no approval page, so it cannot reach another gateway")
	}
	_, domain, ok := strings.Cut(u.Hostname(), ".")
	if !ok {
		return "", errors.New("this gateway has no approval page, so it cannot reach another gateway")
	}
	host := name + "." + domain
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	return "https://" + host, nil
}

// carryLoop sends the newest signed policy to each other gateway of the
// policy until each one takes it: at the start, when a new one comes, and
// again after a wait that doubles while a gateway does not answer. A gateway
// that has it already answers yes, so a start sends it again at no cost.
func (s *Server) carryLoop(ctx context.Context) {
	took := map[string]uint64{} // by gateway: the version that it took
	retry := s.cfg.CarryRetry
	for {
		var again <-chan time.Time
		if !s.carryOnce(ctx, took) {
			again = time.After(retry)
			retry = min(retry*2, relayMaxRetry)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.carry:
			retry = s.cfg.CarryRetry
		case <-again:
		}
	}
}

// carryOnce sends the newest signed policy to each gateway that has not taken
// it. It reports whether each one took it.
func (s *Server) carryOnce(ctx context.Context, took map[string]uint64) bool {
	s.mu.Lock()
	newest := s.signed.Newest
	members := s.view.Load().approved.Members
	s.mu.Unlock()
	if newest == nil || s.cfg.Name == "" || s.cfg.Party.Origin == "" {
		return true
	}
	all := true
	for _, m := range members {
		if m.Name == s.cfg.Name || took[m.Name] >= newest.Version {
			continue
		}
		if err := s.sendSigned(ctx, m.Name, newest); err != nil {
			s.logf("signed policy: send version %d to %s: %v", newest.Version, m.Name, err)
			all = false
			continue
		}
		took[m.Name] = newest.Version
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
