package control

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewayca"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/phoneroot"
	"github.com/glebglazov/vakhter/internal/roster"
)

// withHost gives a tool of its own to doc, with a host that no CA covers yet.
func withHost(doc, name string) string {
	return strings.Replace(doc, "tools:\n", "tools:\n  "+name+":\n    hosts: ["+name+".example.com]\n    header: Authorization\n    secrets:\n      main: {reference: op://TDS/"+name+"/key, gateways: [macbook-tds-1, hetzner-workbench]}\n", 1)
}

// rootOf is the root of the app's device that the gateways know, or a new one.
func (a *app) rootOf(known [][]byte) []byte {
	a.t.Helper()
	for _, der := range known {
		if cert, err := x509.ParseCertificate(der); err == nil {
			if key, err := approval.PublicOf(cert.PublicKey); err == nil && key == a.approve.Public() {
				return der
			}
		}
	}
	der, err := phoneroot.NewRoot(a.approve.Signer(), "iphone", time.Now(), serialOf(a))
	if err != nil {
		a.t.Fatal(err)
	}
	return der
}

func serialOf(a *app) *big.Int { return big.NewInt(a.nonce.Add(1)) }

// signCAs signs a CA for each need, as the app does.
func (a *app) signCAs(known [][]byte, needs []approve.CANeed) approve.CABundle {
	a.t.Helper()
	root := a.rootOf(known)
	out := approve.CABundle{Roots: [][]byte{root}}
	for _, n := range needs {
		var said struct {
			Key approval.PublicKey `json:"key"`
		}
		if err := json.Unmarshal(n.Key.Payload, &said); err != nil {
			a.t.Fatal(err)
		}
		der, err := phoneroot.NewCA(a.approve.Signer(), root, n.Gateway, said.Key, n.Hosts, time.Now(), serialOf(a))
		if err != nil {
			a.t.Fatal(err)
		}
		out.CAs = append(out.CAs, der)
	}
	return out
}

func (a *app) caState(url string, gw gatewaykey.PublicKey) *approve.CAState {
	return a.pull(url, gw, approve.PullRequest{Roster: a.now.Hash()}).CAs
}

// newRootPair is a pair whose first gateway is a Mac, where a person trusts each
// root, and whose second one runs on Linux. Each knows the CA key of both.
func newRootPair(t *testing.T) *pairedPair {
	t.Helper()
	sp := newSignedPair(t)
	sp.before, sp.next = withHost(sp.before, "github"), withHost(sp.next, "github")
	p := sp.paired(func(c *Config) { c.CAWaits = c.Name == "macbook-tds-1" })
	eventually(t, "each gateway knows both CA keys", func() bool {
		return len(p.mac.srv.roots.held.Load().set.Keys) == 2 && len(p.hz.srv.roots.held.Load().set.Keys) == 2
	})
	return p
}

// signFirst makes the root of the phone and the first CAs, and trusts the root on
// the Mac.
func (p *pairedPair) signFirst() {
	p.t.Helper()
	st := p.phone.caState(p.macURL, p.macKey.Public())
	if st == nil || len(st.Roots) != 0 || len(st.Needs) != 2 {
		p.t.Fatalf("the Mac asks for %+v", st)
	}
	p.bringCAs(p.phone.signCAs(st.Roots, st.Needs))
	roots := p.mac.status().Roots
	if len(roots) != 1 || roots[0].State != RootWaits || roots[0].Name != "iphone" {
		p.t.Fatalf("%+v", roots)
	}
	if !runningOf(p.mac.srv).SelfSigned() {
		p.t.Fatal("the Mac uses a CA under a root that nobody trusted")
	}
	result[struct{}](p.t, p.mac.open(p.mac.owner, "ca.roots", CARootsArgs{Trusted: roots[0].SHA1}))
	if runningOf(p.mac.srv).SelfSigned() {
		p.t.Fatal("the Mac does not use the CA of the phone after the trust")
	}
	eventually(p.t, "hetzner-workbench uses the CA of the phone", func() bool { return !runningOf(p.hz.srv).SelfSigned() })
}

func (p *pairedPair) bringCAs(b approve.CABundle) {
	p.t.Helper()
	if ans, _ := p.phone.call(p.macURL, p.macKey.Public(), approve.AppCAs, b); ans.Error != "" {
		p.t.Fatal(ans.Error)
	}
}

func (r *rig) status() Status { return result[Status](r.t, r.open(r.owner, "status", nil)) }

func runningOf(s *Server) *gatewayca.CA {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur.CA
}

// reaches says whether a program that trusts only file accepts the gateway for
// host.
func reaches(t *testing.T, r *rig, file, host string) error {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	trust, between := x509.NewCertPool(), x509.NewCertPool()
	trust.AppendCertsFromPEM(data)
	leaf, err := runningOf(r.srv).Leaf(host)
	if err != nil {
		t.Fatal(err)
	}
	for _, der := range leaf.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		between.AddCert(c)
	}
	_, err = leaf.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: trust, Intermediates: between})
	return err
}

func TestOneTouchSignsTheCAOfEachGatewayForANewHost(t *testing.T) {
	p := newRootPair(t)
	p.signFirst()
	trust := map[*rig][]byte{}
	for _, r := range []*rig{p.mac, p.hz} {
		trust[r], _ = os.ReadFile(filepath.Join(r.public, gatewayca.TrustFile))
	}
	doc := withHost(p.next, "weather")
	p.mac.stage(map[string]string{"all.yaml": doc})
	s := p.mac.open(p.mac.owner, "policy.approve", nil)
	s.challenge()
	got := p.phone.pull(p.macURL, p.macKey.Public(), approve.PullRequest{Roster: p.phone.now.Hash()})
	offer := got.Requests[0].Policy
	if len(offer.CAs) != 2 || !slices.Contains(offer.CAs[0].Hosts, "weather.example.com") || strings.Contains(strings.Join(offer.Here, "\n"), "ca trust") {
		t.Fatalf("%d CAs, %q", len(offer.CAs), offer.Here)
	}
	approval := approve.Approval{Signed: p.phone.version(1, offer.Files), Nonce: got.Requests[0].Nonce}
	// An app that does not sign the CAs, such as the one on a Mac, cannot approve.
	if refused := p.approveWith(approval); !strings.Contains(refused, "only an iPhone or iPad") {
		t.Fatalf("%q", refused)
	}
	p.bringCAs(p.phone.signCAs(got.CAs.Roots, offer.CAs))
	if refused := p.approveWith(approval); refused != "" {
		t.Fatal(refused)
	}
	if res := result[StageResult](t, s); !res.Applied || res.CA != nil {
		t.Fatalf("%+v", res)
	}
	eventually(t, "hetzner-workbench covers the new host", func() bool {
		return len(runningOf(p.hz.srv).Uncovered([]string{"weather.example.com"})) == 0
	})
	for r, before := range trust {
		file := filepath.Join(r.public, gatewayca.TrustFile)
		if now, _ := os.ReadFile(file); !bytes.HasSuffix(now, before[bytes.LastIndex(before, []byte("-----BEGIN")):]) {
			t.Errorf("the root that programs trust changed")
		}
		// A program that started before the change goes on.
		old := filepath.Join(t.TempDir(), "old.pem")
		os.WriteFile(old, before, 0o600)
		if err := reaches(t, r, old, "weather.example.com"); err != nil {
			t.Error(err)
		}
	}
	if st := p.mac.status(); st.NextCA != nil || st.CABy != "iphone" || st.CALacks != nil {
		t.Fatalf("%+v", st)
	}
	if st := p.phone.caState(p.macURL, p.macKey.Public()); len(st.Needs) != 0 {
		t.Fatalf("the Mac still asks for %+v", st.Needs)
	}
}

// An older vakhter knows only the files of its own CA. It starts on Linux only when
// that CA covers the policy, and a Mac then makes one that waits.
func TestTheCAThatTheGatewayMadeStaysForTheWayBack(t *testing.T) {
	p := newRootPair(t)
	macCA := diskCA(t, p.mac.state, p.mac.public).SHA1()
	p.signFirst()
	doc := withHost(p.next, "weather")
	p.bringCAs(p.phone.signCAs(p.mac.srv.roots.held.Load().Bundle.Roots, must(p.mac.srv.caNeeds(files(doc)))))
	p.mustApprove(1, doc)
	if now := diskCA(t, p.mac.state, p.mac.public).SHA1(); now != macCA {
		t.Error("the CA of the Mac changed, and its keychain trusts only the old one")
	}
	if err := diskCA(t, p.hz.state, p.hz.public).Covers([]string{"weather.example.com"}); err != nil {
		t.Errorf("an older vakhter does not start: %v", err)
	}
	if runningOf(p.hz.srv).SelfSigned() {
		t.Error("hetzner-workbench uses the CA for the way back")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// The phone reaches one gateway, and the other one is off.
func TestTheCAOfAGatewayThatWasOffWaitsForIt(t *testing.T) {
	p := newRootPair(t)
	st := p.phone.caState(p.macURL, p.macKey.Public())
	hz := p.urls["hetzner-workbench"]
	p.mu.Lock()
	p.urls["hetzner-workbench"] = "https://127.0.0.1:1"
	p.mu.Unlock()
	p.bringCAs(p.phone.signCAs(st.Roots, st.Needs))
	time.Sleep(100 * time.Millisecond)
	if !runningOf(p.hz.srv).SelfSigned() {
		t.Fatal("it was not off")
	}
	p.mu.Lock()
	p.urls["hetzner-workbench"] = hz
	p.mu.Unlock()
	eventually(t, "it gets its CA", func() bool { return !runningOf(p.hz.srv).SelfSigned() })
}

func TestALostPhoneTakesItsRootWithItAndTheIPadGoesOn(t *testing.T) {
	p := newRootPair(t)
	pad := newApp(p.signedPair)
	next := p.phone.now
	next.Version, next.Prev = next.Version+1, []approval.Hash{next.Hash()}
	next.Approvers = append(slices.Clone(next.Approvers), roster.Approver{Name: "ipad", Kind: roster.Phone, Approve: pad.approve.Public(), Read: pad.read.Public()})
	with := p.phone.approve.Sign(approval.KindRoster, next)
	p.phone.versions = append(p.phone.versions, with)
	p.phone.now = must(roster.Open(p.phone.versions))
	take := func(v approval.Signed) {
		t.Helper()
		for _, r := range []*rig{p.mac, p.hz} {
			if err := r.srv.TakeRoster([]approval.Signed{v}); err != nil {
				t.Fatal(err)
			}
		}
	}
	take(with)
	pad.versions, pad.now = p.phone.versions, p.phone.now
	p.signFirst()
	before := runningCA(p.mac.srv)

	gone := pad.now
	gone.Version, gone.Prev = gone.Version+1, []approval.Hash{pad.now.Hash()}
	gone.Approvers = gone.Approvers[1:]
	without := pad.approve.Sign(approval.KindRoster, gone)
	take(without)
	pad.versions = append(pad.versions, without)
	pad.now = must(roster.Open(pad.versions))
	eventually(t, "the root of the lost phone goes", func() bool { return len(p.mac.srv.roots.held.Load().set.Roots) == 0 })
	if runningCA(p.mac.srv) != before || p.mac.status().Roots[0].State != RootGone {
		t.Fatal("the calls of the Mac stop, or nobody hears of the old root")
	}
	sha := p.mac.status().Roots[0].SHA1
	if msg := p.mac.open(p.mac.owner, "ca.roots", CARootsArgs{Removed: sha}).errorText(); !strings.Contains(msg, "sign a new one") {
		t.Fatalf("%q", msg)
	}

	st := pad.caState(p.macURL, p.macKey.Public())
	if len(st.Needs) != 2 {
		t.Fatalf("%+v", st)
	}
	if ans, _ := pad.call(p.macURL, p.macKey.Public(), approve.AppCAs, pad.signCAs(st.Roots, st.Needs)); ans.Error != "" {
		t.Fatal(ans.Error)
	}
	for _, r := range p.mac.status().Roots {
		if r.State == RootWaits {
			result[struct{}](t, p.mac.open(p.mac.owner, "ca.roots", CARootsArgs{Trusted: r.SHA1}))
		}
	}
	if p.mac.status().CABy != "ipad" {
		t.Fatalf("%+v", p.mac.status())
	}
	result[struct{}](t, p.mac.open(p.mac.owner, "ca.roots", CARootsArgs{Removed: sha}))
	if roots := p.mac.status().Roots; len(roots) != 1 || roots[0].State != RootTrusted {
		t.Fatalf("%+v", roots)
	}
}

func TestAGatewayTakesNoCAOfAnybodyElse(t *testing.T) {
	p := newRootPair(t)
	st := p.phone.caState(p.macURL, p.macKey.Public())
	thief := newApp(p.signedPair)
	thief.approve = approvaltest.NewKey(t)
	b := thief.signCAs(nil, st.Needs)
	if ans, _ := p.phone.call(p.macURL, p.macKey.Public(), approve.AppCAs, b); !strings.Contains(ans.Error, "on the roster") {
		t.Fatalf("%+v", ans)
	}
	payload, _ := json.Marshal(relayMessage{Kind: casKind, From: "hetzner-workbench", To: "macbook-tds-1", Time: time.Now(), CAs: &phoneroot.Bundle{Roots: b.Roots, CAs: b.CAs}})
	if status, _ := p.phone.post(p.macURL+"/relay/cas", p.hzKey.Sign(payload)); status != http.StatusForbidden {
		t.Fatalf("HTTP %d", status)
	}
	if set := p.mac.srv.roots.held.Load().set; len(set.Roots)+len(set.CAs) != 0 {
		t.Fatalf("%+v", set)
	}
}

// After a reset nobody can sign for the gateway, so it makes its own CAs again.
func TestAResetGoesBackToTheCAOfTheGateway(t *testing.T) {
	p := newRootPair(t)
	p.signFirst()
	for _, r := range []*rig{p.mac, p.hz} {
		result[ResetResult](t, r.open(0, "reset", nil))
		eventually(t, "its own CA runs", func() bool { return runningOf(r.srv).SelfSigned() })
		if st := r.status(); st.CABy != "" {
			t.Fatalf("%+v", st)
		}
	}
	if st := p.mac.status(); len(st.Roots) != 1 || st.Roots[0].State != RootGone {
		t.Fatalf("%+v", st.Roots)
	}
}

func TestAStartRunsTheCAOfThePhoneAgain(t *testing.T) {
	p := newRootPair(t)
	p.signFirst()
	for _, r := range []*rig{p.mac, p.hz} {
		want := runningCA(r.srv)
		again, err := New(r.srv.cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := again.Load(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := runningCA(again); got != want || again.nextCA.Load() != nil {
			t.Errorf("%s runs after a start, want %s", got, want)
		}
	}
}

// The phone answers a pull with the tag only once a gateway gave one.
func TestAPullEndsWhenTheCAsChange(t *testing.T) {
	p := newRootPair(t)
	first := p.phone.pull(p.macURL, p.macKey.Public(), approve.PullRequest{Roster: p.phone.now.Hash()})
	same := p.phone.pull(p.macURL, p.macKey.Public(), approve.PullRequest{Roster: p.phone.now.Hash(), Policy: first.Policy.Tag, CAs: first.CAs.Tag})
	if same.CAs != nil {
		t.Fatalf("%+v", same.CAs)
	}
	p.bringCAs(p.phone.signCAs(nil, first.CAs.Needs))
	now := p.phone.pull(p.macURL, p.macKey.Public(), approve.PullRequest{Roster: p.phone.now.Hash(), Policy: first.Policy.Tag, CAs: first.CAs.Tag})
	if now.CAs == nil || len(now.CAs.Roots) != 1 || len(now.CAs.Needs) != 0 {
		t.Fatalf("%+v", now.CAs)
	}
}
