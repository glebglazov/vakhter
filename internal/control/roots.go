package control

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewayca"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/phoneroot"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/roster"
)

// An iPhone or iPad signs the CA of each gateway, so a Mac trusts the root of the
// device once, and not each new CA. The gateway makes a key for that CA and tells
// the public half to the others, so the device can sign also for a gateway that
// is off. Each gateway checks each certificate by itself and carries all of them.
//
// The CA that the gateway made itself stays on disk, with its trust. An older
// vakhter starts with that one.

const casKind = "vakhter/cas/1"

// caInUse is the CA that runs, with its root. A device that left the roster takes
// its CAs out of the bundle, and the one that runs must go on until a new one
// takes its place.
type caInUse struct {
	CA   []byte `json:"ca"`   // DER
	Root []byte `json:"root"` // DER
	By   string `json:"by"`   // the name of the device
}

// trustedRoot is a root that the keychain of this Mac trusts.
type trustedRoot struct {
	Name string `json:"name"`
	Cert []byte `json:"cert"` // DER
}

type rootsFile struct {
	Bundle  phoneroot.Bundle `json:"bundle"`
	Trusted []trustedRoot    `json:"trusted,omitempty"`
	InUse   *caInUse         `json:"in_use,omitempty"`
}

// heldRoots is the file, and what of its bundle counts under the roster.
type heldRoots struct {
	rootsFile
	set phoneroot.Set
	key *ecdsa.PrivateKey // of the gateway CA; nil until this gateway is on a roster
	pub approval.PublicKey
}

type roots struct {
	mu    sync.Mutex // one change of held at a time; taken after Server.mu
	held  atomic.Pointer[heldRoots]
	carry chan struct{} // wakes carryCAs
	lacks atomic.Bool   // the CA that runs does not cover a host of the policy
}

func (s *Server) rootsPath(name string) string { return filepath.Join(s.cfg.State, "roots", name) }

func (s *Server) wakeRoots() {
	select {
	case s.roots.carry <- struct{}{}:
	default:
	}
}

// loadRoots reads the roots. A file that does not read starts empty: the other
// gateways send the certificates again, and until then the CA that the gateway
// made itself runs.
func (s *Server) loadRoots() error {
	s.roots.carry = make(chan struct{}, 1)
	next := &heldRoots{}
	if err := readJSON(s.rootsPath("roots.json"), &next.rootsFile); err != nil {
		s.logf("the roots start again: %v", err)
		next.rootsFile = rootsFile{}
	}
	if _, err := os.Stat(s.rootsPath("ca-key.pem")); err == nil {
		if err := next.openKey(s.rootsPath("ca-key.pem")); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// Without an error: what does not count any more, settleRoots removes.
	next.set, _ = phoneroot.Read(next.Bundle, s.rosterNow(), s.cfg.Now())
	s.roots.held.Store(next)
	return nil
}

func (h *heldRoots) openKey(path string) error {
	key, err := gatewayca.LoadOrCreateKey(path)
	if err != nil {
		return err
	}
	h.key = key
	h.pub, err = approval.PublicOf(&key.PublicKey)
	return err
}

// changeRoots writes what change makes of the roots. The trust file goes with it.
func (s *Server) changeRoots(change func(next *heldRoots) error) (changed bool, err error) {
	s.roots.mu.Lock()
	defer s.roots.mu.Unlock()
	before := s.roots.held.Load()
	next := *before
	next.Trusted = slices.Clone(before.Trusted)
	taken := change(&next) // an error about one item does not stop the others
	was, err := json.Marshal(before.rootsFile)
	if err != nil {
		return false, err
	}
	now, err := json.Marshal(next.rootsFile)
	if err != nil {
		return false, err
	}
	if changed = !bytes.Equal(was, now); changed {
		if err := s.mayKeep(); err != nil {
			return false, err
		}
		if err := os.MkdirAll(s.rootsPath(""), 0o700); err != nil {
			return false, err
		}
		if err := writeJSON(s.rootsPath("roots.json"), next.rootsFile); err != nil {
			return false, err
		}
	}
	s.roots.held.Store(&next)
	return changed, taken
}

// settleRoots makes the roots fit the roster: it makes and tells the CA key of
// this gateway, and removes what does not count any more.
func (s *Server) settleRoots() error {
	changed, err := s.changeRoots(func(next *heldRoots) error {
		now, r := s.cfg.Now(), s.rosterNow()
		next.set, _ = phoneroot.Read(next.Bundle, r, now)
		next.Bundle = next.set.Bundle()
		if !s.appsReady() {
			return nil
		}
		if next.key == nil {
			if err := s.mayKeep(); err != nil {
				return err
			}
			if err := next.openKey(s.rootsPath("ca-key.pem")); err != nil {
				return err
			}
		}
		at := now
		if i := slices.IndexFunc(next.set.Keys, func(k phoneroot.Key) bool { return k.Gateway == s.cfg.Name }); i >= 0 {
			said := next.set.Keys[i]
			if said.Key == next.pub {
				return nil
			}
			if !at.After(time.Unix(said.Time, 0)) { // the newest one counts
				at = time.Unix(said.Time+1, 0)
			}
		}
		signed, err := phoneroot.SignCAKey(s.key, s.cfg.Name, next.pub, at)
		if err != nil {
			return err
		}
		next.Bundle.Keys = append(next.Bundle.Keys, signed)
		next.set, err = phoneroot.Read(next.Bundle, r, now)
		next.Bundle = next.set.Bundle()
		return err
	})
	if changed {
		s.apps.wake()
	}
	return err
}

// takeCAs keeps each offered item that counts here. An error is about the rest: a
// sender with a newer roster brings them again.
func (s *Server) takeCAs(offered phoneroot.Bundle, who string) error {
	if !s.appsReady() {
		return errors.New("this gateway is not on a roster, so it takes no gateway CA")
	}
	var signed []string
	changed, err := s.changeRoots(func(next *heldRoots) error {
		now, r := s.cfg.Now(), s.rosterNow()
		have, _ := phoneroot.Read(next.Bundle, r, now)
		var err error
		next.set, err = phoneroot.Read(have.Bundle().With(offered), r, now)
		next.Bundle = next.set.Bundle()
		for _, ca := range next.set.CAs {
			if !slices.ContainsFunc(have.CAs, func(o phoneroot.CA) bool { return o.Cert.Equal(ca.Cert) }) {
				signed = append(signed, fmt.Sprintf("%s signed the CA of %s", ca.Root.Name, ca.Gateway))
			}
		}
		return err
	})
	if changed {
		s.wakeRoots()
		s.apps.wake()
	}
	entry := audit.Entry{Time: s.cfg.Now(), Op: "ca.signed", Outcome: audit.Done, Reason: strings.Join(append(signed, "from "+who), ", ")}
	if err != nil {
		err = fmt.Errorf("%w (from %s)", err, who)
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("gateway CAs: %v", err)
	}
	if err != nil || len(signed) > 0 {
		s.cfg.Audit.Write(entry)
	}
	return err
}

func (s *Server) takeAppCAs(from roster.Approver, body json.RawMessage) error {
	var b approve.CABundle
	if err := approval.Decode(body, &b); err != nil {
		return err
	}
	return s.takeCAs(phoneroot.Bundle{Roots: b.Roots, CAs: b.CAs}, from.Name)
}

// TakeCAs takes the gateway CAs that another gateway carries. The approval page
// posts it.
func (s *Server) TakeCAs(signed gatewaykey.Signed) error {
	msg, err := s.openRelay(signed, casKind, anyGateway)
	if err == nil && msg.CAs == nil {
		err = fmt.Errorf("a message from %s with no gateway CAs", msg.From)
	}
	if err != nil {
		s.cfg.Audit.Write(audit.Entry{Time: s.cfg.Now(), Op: "ca.signed", Outcome: audit.Refused, Reason: err.Error()})
		s.logf("gateway CAs: %v", err)
		return err
	}
	return s.takeCAs(*msg.CAs, msg.From)
}

// carryCAs keeps the roots in step with the roster, runs the CA that they give,
// and sends them to each other gateway until each one has them all.
func (s *Server) carryCAs(ctx context.Context) {
	took := map[string][sha256.Size]byte{} // by gateway: the hash of the bundle that it took
	s.carryLoop(ctx, s.roots.carry, func() bool {
		if s.onTrial() {
			return false
		}
		all := true
		if err := errors.Join(s.settleRoots(), s.refreshCA()); err != nil {
			s.logf("gateway CAs: %v", err)
			all = false
		}
		bundle := s.roots.held.Load().Bundle
		if !s.appsReady() || s.cfg.Party.Origin == "" {
			return all
		}
		data, err := json.Marshal(bundle)
		if err != nil {
			s.logf("gateway CAs: %v", err)
			return false
		}
		hash := sha256.Sum256(data)
		for _, g := range s.otherGateways() {
			if took[g.Name] == hash {
				continue
			}
			payload, err := json.Marshal(relayMessage{Kind: casKind, From: s.cfg.Name, To: g.Name, Time: s.cfg.Now(), CAs: &bundle})
			if err == nil {
				err = s.postRelay(ctx, g.Name, "/relay/cas", s.key.Sign(payload))
			}
			if err != nil {
				s.logf("gateway CAs: send them to %s: %v", g.Name, err)
				all = false
				continue
			}
			took[g.Name] = hash
		}
		return all
	})
}

// trusts says whether programs here trust the root. On Linux the gateway writes
// the file that they read.
func (s *Server) trusts(h *heldRoots, root []byte) bool {
	return !s.cfg.CAWaits || slices.ContainsFunc(h.Trusted, func(t trustedRoot) bool { return bytes.Equal(t.Cert, root) })
}

// rootCA gives the CA for hosts that an iPhone or iPad signed, or nil when the
// gateway still uses the one that it made itself. The CA that runs stays while it
// covers the hosts, so that programs start again as seldom as possible. It also
// stays when nothing better is there, and then the calls to the other hosts fail.
func (s *Server) rootCA(hosts []string) *gatewayca.CA {
	h := s.roots.held.Load()
	if !s.appsReady() || h.key == nil {
		return nil
	}
	now := s.cfg.Now()
	var best phoneroot.CA
	for _, ca := range h.set.CAs {
		if !ca.Cert.PublicKey.(*ecdsa.PublicKey).Equal(&h.key.PublicKey) || !s.trusts(h, ca.Root.Cert.Raw) || !ca.Covers(hosts, now) {
			continue
		}
		if h.InUse != nil && bytes.Equal(ca.Cert.Raw, h.InUse.CA) && ca.Covers(hosts, now.Add(phoneroot.RenewAt)) {
			best = ca
			break
		}
		if best.Cert == nil || ca.Cert.NotBefore.After(best.Cert.NotBefore) {
			best = ca
		}
	}
	if best.Cert != nil {
		return gatewayca.Under(best.Cert, h.key)
	}
	if h.InUse == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(h.InUse.CA)
	if err != nil || !h.key.PublicKey.Equal(cert.PublicKey) {
		return nil
	}
	return gatewayca.Under(cert, h.key)
}

// keepCAInUse writes which CA runs, and the file that programs trust. The caller
// holds s.mu. After a failure the next start finds the same CA in the bundle.
func (s *Server) keepCAInUse() {
	s.roots.lacks.Store(len(s.cur.CA.Uncovered(s.hostsOf(s.cur.Policy))) > 0)
	_, err := s.changeRoots(func(next *heldRoots) error {
		if s.onTrial() {
			return nil
		}
		if s.cur.CA.SelfSigned() {
			next.InUse = nil
			return nil
		}
		raw := s.cur.CA.Raw()
		for _, ca := range next.set.CAs {
			if bytes.Equal(ca.Cert.Raw, raw) {
				next.InUse = &caInUse{CA: raw, Root: ca.Root.Cert.Raw, By: ca.Root.Name}
			}
		}
		return nil
	})
	if err == nil {
		err = s.writeTrustFile()
	}
	if err != nil {
		s.logf("gateway CAs: %v", err)
	}
}

// writeTrustFile writes the CA that the gateway made and the roots that programs
// here trust. A program that reads it at its start then trusts each later CA.
// With no root there is no file, as before the first root.
func (s *Server) writeTrustFile() error {
	if s.onTrial() {
		return nil
	}
	s.roots.mu.Lock()
	defer s.roots.mu.Unlock()
	h := s.roots.held.Load()
	var certs [][]byte
	add := func(der []byte) {
		if !slices.ContainsFunc(certs, func(o []byte) bool { return bytes.Equal(o, der) }) {
			certs = append(certs, der)
		}
	}
	if h.InUse != nil {
		add(h.InUse.Root)
	}
	for _, r := range h.set.Roots {
		if s.trusts(h, r.Cert.Raw) {
			add(r.Cert.Raw)
		}
	}
	path := filepath.Join(s.cfg.Public, gatewayca.TrustFile)
	if len(certs) == 0 {
		if err := os.Remove(path); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	own, err := os.ReadFile(filepath.Join(s.cfg.Public, "ca.pem"))
	if err != nil {
		return err
	}
	want := append(own, phoneroot.PEM(certs...)...)
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, want) {
		return nil
	}
	if err := os.WriteFile(path+".new", want, 0o644); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// refreshCA runs the CA that the roots give now, with the policy and the secrets
// as they are.
func (s *Server) refreshCA() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.haveCur {
		return nil
	}
	p := s.view.Load().approved
	if s.cfg.CAWaits && !s.appsReady() && !s.cur.CA.SelfSigned() {
		// Nobody signs for this gateway any more, so it makes its own CA again.
		if err := s.loadNextCA(p); err != nil {
			return err
		}
	}
	ca, err := s.pickCA(s.hostsOf(p), &load{})
	if err != nil {
		return err
	}
	if ca.SHA1() == s.cur.CA.SHA1() {
		return s.writeTrustFile() // for a root that is new or gone
	}
	if err := s.keepWayBack(p, ca); err != nil {
		return err
	}
	s.logf("the gateway CA %s runs now, signed by %s", ca.SHA1(), signerOf(ca))
	state := s.cur
	state.CA = ca
	s.use(state)
	s.dropCoveredCA(p)
	return nil
}

func signerOf(ca *gatewayca.CA) string {
	if ca.SelfSigned() {
		return "the gateway itself"
	}
	return "an iPhone or iPad"
}

// keepWayBack makes the CA on disk cover p where no person must trust it, while
// ca, which an iPhone or iPad signed, is the one that runs. An older vakhter does
// not start when its CA does not cover its policy. On a Mac it makes one that
// waits. The caller holds s.mu, and writes p after this.
func (s *Server) keepWayBack(p policy.Policy, ca *gatewayca.CA) error {
	if s.cfg.CAWaits || ca.SelfSigned() {
		return nil
	}
	hosts := s.hostsOf(p)
	if s.haveCur {
		hosts = s.hostsOf(s.view.Load().approved, p)
	}
	if own, err := gatewayca.Open(s.cfg.State, s.cfg.Public); err == nil && own.Covers(hosts) == nil {
		return nil
	}
	own, err := gatewayca.New(s.cfg.State, s.cfg.Public, hosts)
	if err == nil {
		_, err = own.Keep()
	}
	if err != nil {
		return fmt.Errorf("write the gateway CA for an older vakhter: %w", err)
	}
	return nil
}

// caNeeds gives the gateways with no CA for all hosts of the policies, of files as
// they are on disk. It is empty until an iPhone or iPad has a root: before that,
// each gateway makes its own CA.
func (s *Server) caNeeds(policies ...map[string][]byte) ([]approve.CANeed, error) {
	h := s.roots.held.Load()
	if len(h.set.Roots) == 0 {
		return nil, nil
	}
	return s.needs(h, policies...)
}

func (s *Server) needs(h *heldRoots, policies ...map[string][]byte) ([]approve.CANeed, error) {
	var ps []policy.Policy
	for _, files := range policies {
		p, err := policy.LoadApprovedFiles(files)
		if err != nil {
			return nil, err
		}
		ps = append(ps, p)
	}
	until := s.cfg.Now().Add(phoneroot.RenewAt)
	var out []approve.CANeed
	for _, k := range h.set.Keys {
		var hosts []string
		for _, p := range ps {
			hosts = append(hosts, p.OnGateway(k.Gateway).Hosts()...)
		}
		slices.Sort(hosts)
		hosts = slices.Compact(hosts)
		if len(hosts) > 0 && !h.covers(k.Gateway, hosts, until) {
			out = append(out, approve.CANeed{Gateway: k.Gateway, Key: k.Signed, Hosts: hosts})
		}
	}
	return out, nil
}

func (h *heldRoots) covers(gateway string, hosts []string, until time.Time) bool {
	return slices.ContainsFunc(h.set.CAs, func(ca phoneroot.CA) bool { return ca.Gateway == gateway && ca.Covers(hosts, until) })
}

// casSigned refuses a policy change whose new hosts would fail on a gateway until
// somebody signs its CA.
func (s *Server) casSigned(needs []approve.CANeed) error {
	h, until := s.roots.held.Load(), s.cfg.Now().Add(phoneroot.RenewAt)
	for _, n := range needs {
		if !h.covers(n.Gateway, n.Hosts, until) {
			return fmt.Errorf("the change has a new host, and only an iPhone or iPad with the newest vakhter app can sign the CA of %s for it", n.Gateway)
		}
	}
	return nil
}

// appCAs is what a pull says about the CAs; nil: this gateway is on no roster.
func (s *Server) appCAs() *approve.CAState {
	h := s.roots.held.Load()
	if !s.appsReady() || h.key == nil {
		return nil
	}
	out := &approve.CAState{Roots: h.set.Bundle().Roots}
	var err error
	if out.Needs, err = s.needs(h, s.view.Load().approvedFiles); err != nil {
		s.logf("app: the gateway CAs: %v", err)
		return nil
	}
	data, err := json.Marshal(out)
	if err != nil {
		s.logf("app: the gateway CAs: %v", err)
		return nil
	}
	sum := sha256.Sum256(data)
	out.Tag = hex.EncodeToString(sum[:8])
	return out
}

// caBy is the device that signed the CA that runs; empty: none did.
func (s *Server) caBy() string {
	if use := s.roots.held.Load().InUse; use != nil {
		return use.By
	}
	return ""
}

// rootStatus is the roots of the devices on the roster, and then those that the
// keychain still trusts for a device that left.
func (s *Server) rootStatus() []RootStatus {
	h := s.roots.held.Load()
	status := func(name string, cert []byte, state RootState) RootStatus {
		return RootStatus{Name: name, SHA1: phoneroot.SHA1(cert), Code: phoneroot.Code(cert), Cert: cert, State: state}
	}
	var out []RootStatus
	listed := map[string]bool{}
	for _, r := range h.set.Roots {
		state := RootWaits
		if s.trusts(h, r.Cert.Raw) {
			state = RootTrusted
		}
		out = append(out, status(r.Name, r.Cert.Raw, state))
		listed[string(r.Cert.Raw)] = true
	}
	for _, t := range h.Trusted {
		if !listed[string(t.Cert)] {
			out = append(out, status(t.Name, t.Cert, RootGone))
		}
	}
	return out
}

// prepareCARoots takes what vakhter ca trust did in the keychain. The gateway
// then uses a CA under a new root at once.
func prepareCARoots(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[CARootsArgs](args)
	if err != nil {
		return prepared{}, err
	}
	if (a.Trusted == "") == (a.Removed == "") {
		return prepared{}, errors.New("give one root")
	}
	return immediate(func(c *call) (any, error) {
		if _, err := s.changeRoots(func(next *heldRoots) error {
			if a.Removed != "" {
				// Programs must still trust the CA that runs.
				if use := next.InUse; use != nil && phoneroot.SHA1(use.Root) == a.Removed {
					return errors.New("the gateway CA that runs is under this root: sign a new one on an iPhone or iPad first")
				}
				next.Trusted = slices.DeleteFunc(next.Trusted, func(t trustedRoot) bool { return phoneroot.SHA1(t.Cert) == a.Removed })
				return nil
			}
			i := slices.IndexFunc(next.set.Roots, func(r phoneroot.Root) bool { return phoneroot.SHA1(r.Cert.Raw) == a.Trusted })
			if i < 0 {
				return errors.New("no iPhone or iPad on the roster has this root: run vakhter ca trust again")
			}
			if r := next.set.Roots[i]; !s.trusts(next, r.Cert.Raw) {
				next.Trusted = append(next.Trusted, trustedRoot{r.Name, r.Cert.Raw})
			}
			return nil
		}); err != nil {
			return nil, err
		}
		if a.Trusted != "" {
			c.entry.Reason = "the keychain trusts the root " + a.Trusted
		} else {
			c.entry.Reason = "the keychain does not trust the root " + a.Removed
		}
		return struct{}{}, s.refreshCA()
	})
}
