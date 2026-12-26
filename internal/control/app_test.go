package control

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/roster"
)

// app is a vakhter app on an iPhone: its two keys, and the versions of the
// roster that it signed.
type app struct {
	t             *testing.T
	client        *http.Client
	approve, read approvaltest.Key
	versions      []approval.Signed
	now           roster.Roster
	nonce         atomic.Int64
}

func newApp(p *signedPair) *app {
	return &app{t: p.t, client: p.client, approve: approvaltest.NewKey(p.t), read: approvaltest.NewKey(p.t)}
}

// sign makes the next version of the roster with these gateways.
func (a *app) sign(gateways ...roster.Gateway) approval.Signed {
	a.t.Helper()
	r := roster.Roster{Version: 1, Approvers: []roster.Approver{{
		Name: "iphone", Kind: roster.Phone, Approve: a.approve.Public(), Read: a.read.Public(),
	}}, Gateways: gateways}
	if n := len(a.versions); n > 0 {
		r.Version, r.Prev = a.now.Version+1, []approval.Hash{a.versions[n-1].Hash()}
	}
	s := a.approve.Sign(approval.KindRoster, r)
	a.versions = append(a.versions, s)
	a.now = r
	if opened, err := roster.Open(a.versions); err == nil { // not for a stranger
		a.now = opened
	}
	return s
}

// post sends v and gives the status and the body.
func (a *app) post(url string, v any) (int, []byte) {
	a.t.Helper()
	b, _ := json.Marshal(v)
	res, err := a.client.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		a.t.Error(err)
		return 0, nil
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out
}

// call makes a signed call and opens the signed answer.
func (a *app) call(url string, gw gatewaykey.PublicKey, route string, body any) (approval.Answer, int) {
	a.t.Helper()
	b, _ := json.Marshal(body)
	c := approval.Call{Gateway: gw, Route: route, Time: time.Now().Unix(), Nonce: fmt.Sprint(a.nonce.Add(1)), Body: b}
	status, out := a.post(url+route, a.read.Call(c))
	if status != http.StatusOK {
		return approval.Answer{}, status
	}
	ans := openAnswer(a.t, gw, out)
	if ans.Nonce != c.Nonce {
		a.t.Errorf("the answer is for the call %q, want %q", ans.Nonce, c.Nonce)
	}
	return ans, status
}

func openAnswer(t *testing.T, gw gatewaykey.PublicKey, body []byte) approval.Answer {
	t.Helper()
	var s gatewaykey.Signed
	var ans approval.Answer
	if err := json.Unmarshal(body, &s); err != nil {
		t.Fatal(err)
	}
	payload, err := s.Open(gw)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(payload, &ans); err != nil || ans.Kind != approval.AnswerKind {
		t.Fatalf("answer %s: %v", payload, err)
	}
	return ans
}

func (a *app) pull(url string, gw gatewaykey.PublicKey, has approve.PullRequest) approve.PullAnswer {
	a.t.Helper()
	ans, status := a.call(url, gw, approve.AppPull, has)
	var out approve.PullAnswer
	if status != 200 || ans.Error != "" || json.Unmarshal(ans.Body, &out) != nil {
		a.t.Fatalf("pull: %d %+v", status, ans)
	}
	return out
}

func noPasskey(c *Config) {
	os.Remove(filepath.Join(c.State, "proof-keys.json"))
	os.Remove(filepath.Join(c.State, "approvers.json"))
	c.UseWait, c.ProofWait = 3*time.Second, 3*time.Second
}

// startWithApps starts a gateway and gives its address.
func (p *signedPair) startWithApps(name string, tweak ...func(*Config)) (*rig, string) {
	r := p.start(name, "", tweak...)
	page := approve.Handler(r.srv)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		req.RemoteAddr = "100.100.1.2:40000"
		page.ServeHTTP(w, req)
	}))
	p.t.Cleanup(srv.Close)
	p.mu.Lock()
	p.urls[name] = srv.URL
	p.mu.Unlock()
	return r, srv.URL
}

func (p *signedPair) listed(name string) roster.Gateway {
	if name == "macbook-tds-1" {
		return roster.Gateway{Name: name, Key: p.macKey.Public()}
	}
	return roster.Gateway{Name: name, Key: p.hzKey.Public()}
}

func welcome(i approval.Invite, versions []approval.Signed) approval.Welcome {
	return approval.Welcome{Roster: versions, Check: i.WelcomeCheck(versions)}
}

// pairWith pairs the gateway r with the newest roster of a.
func (a *app) pairWith(r *rig, url string) {
	a.t.Helper()
	p, err := r.srv.startPairing(false)
	if err != nil {
		a.t.Fatal(err)
	}
	status, body := a.post(url+"/app/pair", welcome(p.invite, a.versions))
	if status != 200 {
		a.t.Fatalf("pair: %d %s", status, body)
	}
	if ans := openAnswer(a.t, p.invite.Key, body); ans.Nonce != a.now.Hash().String() {
		a.t.Fatalf("the gateway took %s, want %s", ans.Nonce, a.now.Hash())
	}
	<-p.offered
	if _, err := r.srv.confirmPairing(p, a.now.Hash().Digits()); err != nil {
		a.t.Fatal(err)
	}
}

func pairedMac(t *testing.T, tweak ...func(*Config)) (*signedPair, *rig, string, *app) {
	t.Helper()
	p := newSignedPair(t)
	r, url := p.startWithApps("macbook-tds-1", tweak...)
	a := newApp(p)
	a.sign(p.listed("macbook-tds-1"))
	a.pairWith(r, url)
	return p, r, url, a
}

func TestAPairingKeepsTheRosterOnlyAfterItsDigits(t *testing.T) {
	p := newSignedPair(t)
	r, url := p.startWithApps("macbook-tds-1")
	a, thief := newApp(p), newApp(p)
	a.sign(p.listed("macbook-tds-1"))
	thief.sign(p.listed("macbook-tds-1"))
	unpaired := func(when string) {
		t.Helper()
		if _, err := os.Stat(filepath.Join(r.state, "roster.json")); !errors.Is(err, os.ErrNotExist) || r.srv.rosterNow().Version != 0 {
			t.Fatalf("%s: the gateway kept a roster (%v)", when, err)
		}
	}
	if status, _ := a.post(url+"/app/pair", welcome(approval.Invite{}, a.versions)); status != http.StatusForbidden {
		t.Errorf("no invite is open: %d", status)
	}

	// An agent that read the terminal answers first.
	pr, err := r.srv.startPairing(false)
	if err != nil {
		t.Fatal(err)
	}
	wrong := pr.invite
	wrong.Secret[0]++
	if status, _ := thief.post(url+"/app/pair", welcome(wrong, thief.versions)); status != http.StatusForbidden {
		t.Errorf("a wrong secret: %d", status)
	}
	if status, _ := thief.post(url+"/app/pair", welcome(pr.invite, thief.versions)); status != 200 {
		t.Errorf("a wrong secret must leave the invite open: %d", status)
	}
	if status, _ := a.post(url+"/app/pair", welcome(pr.invite, a.versions)); status != http.StatusForbidden {
		t.Errorf("a second answer: %d", status)
	}
	if _, err := r.srv.confirmPairing(pr, a.now.Hash().Digits()); err == nil {
		t.Error("the digits of another roster were taken")
	}
	unpaired("wrong digits")
	if _, err := r.srv.confirmPairing(pr, thief.now.Hash().Digits()); err == nil {
		t.Error("a second try was given")
	}
	unpaired("a second try")

	// A roster for another gateway.
	b := newApp(p)
	b.sign(p.listed("hetzner-workbench"))
	pr, _ = r.srv.startPairing(false)
	if status, _ := b.post(url+"/app/pair", welcome(pr.invite, b.versions)); status != http.StatusForbidden {
		t.Errorf("a roster without this gateway: %d", status)
	}
	r.srv.endPairing(pr)
	if status, _ := a.post(url+"/app/pair", welcome(pr.invite, a.versions)); status != http.StatusForbidden {
		t.Errorf("a closed invite: %d", status)
	}

	a.pairWith(r, url)
	if r.srv.rosterNow().Hash() != a.now.Hash() {
		t.Error("the gateway has another roster")
	}
	if _, err := r.srv.startPairing(false); err == nil {
		t.Error("a paired gateway opened an invite")
	}
	if pr, err = r.srv.startPairing(true); err != nil {
		t.Fatal(err)
	}
	thief.post(url+"/app/pair", welcome(pr.invite, thief.versions))
	if r.srv.rosterNow().Hash() != a.now.Hash() {
		t.Error("the old roster went away before the digits")
	}
}

func TestAnInviteEnds(t *testing.T) {
	var late atomic.Int64
	p := newSignedPair(t)
	r, url := p.startWithApps("macbook-tds-1", func(c *Config) {
		c.Now = func() time.Time { return time.Now().Add(time.Duration(late.Load())) }
	})
	a := newApp(p)
	a.sign(p.listed("macbook-tds-1"))
	pr, _ := r.srv.startPairing(false)
	a.post(url+"/app/pair", welcome(pr.invite, a.versions))
	late.Store(int64(3 * time.Second))
	if _, err := r.srv.confirmPairing(pr, a.now.Hash().Digits()); err == nil || r.srv.rosterNow().Version != 0 {
		t.Errorf("digits after the end: %v", err)
	}
}

func TestAnAppApprovesACallWithNoPasskey(t *testing.T) {
	p, r, url, a := pairedMac(t, noPasskey)
	mac := p.macKey.Public()
	if got := a.pull(url, mac, approve.PullRequest{}); len(got.Roster) != 1 || len(got.Requests) != 0 {
		t.Fatalf("first pull: %+v", got)
	}
	// This pull is open before the request comes.
	has := approve.PullRequest{Roster: a.now.Hash()}
	pulled := make(chan approve.PullAnswer, 1)
	go func() { pulled <- a.pull(url, mac, has) }()
	select {
	case got := <-pulled:
		t.Fatalf("a pull with nothing new answered: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	used := make(chan error, 1)
	go func() {
		used <- r.srv.Require(context.Background(), useRequest("tok-aaaa", policy.ApprovalFor(10*time.Minute)))
	}()
	got := <-pulled
	if len(got.Requests) != 1 || !strings.Contains(got.Requests[0].Text, "coding asks for openai/work") {
		t.Fatalf("pull: %+v", got)
	}
	req := got.Requests[0]

	stranger := approvaltest.NewKey(t)
	good := approval.Request{Gateway: mac, Nonce: req.Nonce, Text: req.Text}
	other, words := good, good
	other.Gateway, words.Text = p.hzKey.Public(), "coding asks for nothing"
	for name, s := range map[string]approval.Signed{
		"the read key":     a.read.Sign(approval.KindRequest, good),
		"a stranger":       stranger.Sign(approval.KindRequest, good),
		"another gateway":  a.approve.Sign(approval.KindRequest, other),
		"other words":      a.approve.Sign(approval.KindRequest, words),
		"a policy":         a.approve.Sign(approval.KindPolicy, good),
		"an unknown nonce": a.approve.Sign(approval.KindRequest, approval.Request{Gateway: mac, Nonce: "x", Text: req.Text}),
	} {
		if ans, status := a.call(url, mac, approve.AppApprove, s); status != 200 || ans.Error == "" {
			t.Errorf("%s: %d %+v", name, status, ans)
		}
	}
	select {
	case err := <-used:
		t.Fatalf("the call went on: %v", err)
	default:
	}
	if ans, status := a.call(url, mac, approve.AppApprove, a.approve.Sign(approval.KindRequest, good)); status != 200 || ans.Error != "" {
		t.Fatalf("approve: %d %+v", status, ans)
	}
	if err := <-used; err != nil {
		t.Errorf("the approved call: %v", err)
	}
	log, _ := os.ReadFile(filepath.Join(r.state, "audit.log"))
	if !strings.Contains(string(log), "approved by iphone") {
		t.Error("the audit log does not say who approved")
	}
}

func TestACallOfAnAppWorksOnceOnOneGatewayAndRoute(t *testing.T) {
	p, _, url, a := pairedMac(t)
	mac, now := p.macKey.Public(), time.Now().Unix()
	good := approval.Call{Gateway: mac, Route: approve.AppPull, Time: now, Nonce: "n1", Body: json.RawMessage(`{"requests":[]}`)}
	change := func(f func(*approval.Call)) approval.Call { c := good; c.Nonce = "n2"; f(&c); return c }
	forged := a.read.Call(good)
	forged.Payload = bytes.Replace(forged.Payload, []byte("n1"), []byte("n3"), 1)
	for _, c := range []struct {
		name   string
		signed approval.SignedCall
		want   int
	}{
		{"a changed call", forged, 403},
		{"a stranger", approvaltest.NewKey(t).Call(good), 403},
		{"the approve key", a.approve.Call(good), 403},
		{"another gateway", a.read.Call(change(func(c *approval.Call) { c.Gateway = p.hzKey.Public() })), 403},
		{"another route", a.read.Call(change(func(c *approval.Call) { c.Route = approve.AppApprove })), 403},
		{"an old call", a.read.Call(change(func(c *approval.Call) { c.Time = now - 600 })), 403},
		{"a call from the future", a.read.Call(change(func(c *approval.Call) { c.Time = now + 600 })), 403},
		{"no nonce", a.read.Call(change(func(c *approval.Call) { c.Nonce = "" })), 403},
		{"a good call", a.read.Call(good), 200},
		{"the same call again", a.read.Call(good), 403},
	} {
		if got, body := a.post(url+approve.AppPull, c.signed); got != c.want || got == 403 && len(body) > 0 {
			t.Errorf("%s: %d %s, want %d", c.name, got, body, c.want)
		}
	}
}

func TestAnAppCannotApproveAPolicyYet(t *testing.T) {
	p, r, url, a := pairedMac(t, func(c *Config) { c.ProofWait = 3 * time.Second })
	r.stage(map[string]string{"all.yaml": p.next})
	s := r.open(r.owner, "policy.approve", nil)
	ch := s.challenge()
	for _, k := range ch.Accepts {
		if k == policy.App {
			t.Error("the text of a policy accepts an app")
		}
	}
	if got := a.pull(url, p.macKey.Public(), approve.PullRequest{}); len(got.Requests) != 0 {
		t.Errorf("the app shows it: %+v", got.Requests)
	}
	ans, _ := a.call(url, p.macKey.Public(), approve.AppApprove,
		a.approve.Sign(approval.KindRequest, approval.Request{Gateway: p.macKey.Public(), Nonce: ch.Nonce, Text: ch.Text}))
	if ans.Error == "" {
		t.Error("an app approved a policy")
	}
}

func TestTheRosterReachesTheOtherGatewayAndARemovalCutsIt(t *testing.T) {
	p, mac, macURL, a := pairedMac(t)
	hz, hzURL := p.startWithApps("hetzner-workbench")
	macGW, hzGW := p.listed("macbook-tds-1"), p.listed("hetzner-workbench")

	// The phone reaches only hetzner-workbench, which tells the Mac.
	a.sign(macGW, hzGW)
	a.pairWith(hz, hzURL)
	eventually(t, "the Mac has version 2", func() bool { return mac.srv.rosterNow().Version == 2 })

	// Taken off the roster, hetzner-workbench is gone for the Mac, though the
	// policy still has its key.
	last := a.sign(macGW)
	if ans, _ := a.call(macURL, macGW.Key, approve.AppApprove, last); ans.Error != "" {
		t.Fatal(ans.Error)
	}
	if _, ok := mac.srv.gateway("hetzner-workbench"); ok {
		t.Error("the removed gateway is still known")
	}
	if _, ok := mac.srv.gateway("macbook-tds-1"); !ok {
		t.Error("the Mac does not know itself")
	}
	// And no app counts on it, once it hears of that.
	if status, _ := a.post(hzURL+"/relay/roster", a.versions); status != http.StatusNoContent {
		t.Fatalf("roster: %d", status)
	}
	if hz.srv.appsReady() {
		t.Error("an app still counts on the removed gateway")
	}

	// A version of somebody else changes nothing.
	thief := newApp(p)
	thief.versions, thief.now = a.versions[:2:2], a.now
	bad := thief.sign(macGW, hzGW)
	if status, _ := thief.post(macURL+"/relay/roster", []approval.Signed{bad}); status != http.StatusForbidden || mac.srv.rosterNow().Hash() != a.now.Hash() {
		t.Errorf("a stranger changed the roster: %d", status)
	}
}

func TestTheRosterComesBackAfterAStartAndABadFileStopsIt(t *testing.T) {
	_, r, _, a := pairedMac(t)
	again, err := New(r.srv.cfg)
	if err != nil || again.rosterNow().Hash() != a.now.Hash() {
		t.Fatalf("after a start: %v", err)
	}
	info, _ := os.Stat(r.srv.rosterPath())
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	data, _ := os.ReadFile(r.srv.rosterPath())
	os.WriteFile(r.srv.rosterPath(), bytes.Replace(data, []byte(`"sig":"M`), []byte(`"sig":"N`), 1), 0o600)
	if _, err := New(r.srv.cfg); err == nil {
		t.Error("a changed file was taken")
	}
}

func TestARemovedAppGetsNothing(t *testing.T) {
	p, r, url, a := pairedMac(t)
	old := a.read
	a.read = approvaltest.NewKey(t) // the next version has another read key
	last := a.sign(p.listed("macbook-tds-1"))
	mac, now := p.macKey.Public(), time.Now().Unix()
	body, _ := json.Marshal(approve.PullRequest{Roster: r.srv.rosterNow().Hash()})
	status := make(chan int, 1)
	go func() {
		got, _ := a.post(url+approve.AppPull, old.Call(approval.Call{Gateway: mac, Route: approve.AppPull, Time: now, Nonce: "open", Body: body}))
		status <- got
	}()
	time.Sleep(50 * time.Millisecond)
	if err := r.srv.TakeRoster([]approval.Signed{last}); err != nil {
		t.Fatal(err)
	}
	if got := <-status; got != http.StatusForbidden {
		t.Errorf("the open pull of a removed app: %d", got)
	}
}

func TestAPullWithNothingNewAnswersInTime(t *testing.T) {
	p, _, url, a := pairedMac(t, func(c *Config) { c.PullWait = 20 * time.Millisecond })
	if got := a.pull(url, p.macKey.Public(), approve.PullRequest{Roster: a.now.Hash()}); len(got.Roster)+len(got.Requests) != 0 {
		t.Errorf("pull: %+v", got)
	}
}

func TestTheAppRoutesAreForTheTailnetOnly(t *testing.T) {
	r := newRig(t, defaultFiles())
	for _, route := range []string{approve.AppPull, approve.AppApprove, "/app/invite", "/app/pair", "/relay/roster"} {
		req := httptest.NewRequest("POST", route, strings.NewReader("{}"))
		req.RemoteAddr = "192.168.1.5:40000"
		w := httptest.NewRecorder()
		approve.Handler(r.srv).ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", route, w.Code)
		}
	}
}

func TestSudoVakhterPairOverTheSocket(t *testing.T) {
	p := newSignedPair(t)
	r, url := p.startWithApps("macbook-tds-1")
	a := newApp(p)
	a.sign(p.listed("macbook-tds-1"))
	if got := r.open(r.owner, "pair.start", nil).errorText(); !strings.Contains(got, "sudo") {
		t.Errorf("the owner without root: %q", got)
	}
	s := r.open(0, "pair.start", nil)
	inv := s.challenge().Invite
	if inv == nil {
		t.Fatal("no invite")
	}
	// The phone reads the code, or the owner types the host and the secret.
	f := strings.Fields(inv.Code)
	if len(f) != 4 || f[0] != "VAKHTER-GATEWAY/1" || f[1] != inv.Host || f[2] != p.macKey.Public().String() || f[3] != inv.Secret || len(inv.Secret) != 26 {
		t.Fatalf("the code: %q", inv.Code)
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(inv.Secret)
	if err != nil {
		t.Fatal(err)
	}
	seen := approval.Invite{Host: inv.Host, Key: p.macKey.Public(), Secret: [16]byte(raw)}
	status, body := a.post(url+"/app/invite", struct{}{})
	var offer approval.KeyOffer
	if err := json.Unmarshal(body, &offer); err != nil || status != 200 || !bytes.Equal(offer.Check, seen.Offer().Check) {
		t.Errorf("the key for a typed secret: %d %s", status, body)
	}
	if status, _ := a.post(url+"/app/pair", welcome(seen, a.versions)); status != 200 {
		t.Fatalf("pair: %d", status)
	}
	result[PairOffer](t, s)
	got := result[RosterStatus](t, r.open(0, "pair.confirm", PairConfirmArgs{Digits: a.now.Hash().Digits()}))
	if got.Version != 1 || !got.Listed || len(got.Approvers) != 1 {
		t.Errorf("paired: %+v", got)
	}
	if status, _ := a.post(url+"/app/invite", struct{}{}); status != http.StatusForbidden {
		t.Errorf("the key with no invite: %d", status)
	}
}

func TestALeftPairCommandClosesItsInvite(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.Name = "macbook-tds-1" })
	s := r.open(0, "pair.start", nil)
	s.challenge()
	s.conn.Close()
	eventually(t, "the invite is closed", func() bool { _, err := r.srv.OfferKey(); return err != nil })
}

func TestStatusSaysWhenAnAppStops(t *testing.T) {
	p, r, url, a := pairedMac(t)
	ends := time.Now().Add(20 * 24 * time.Hour).Unix()
	a.pull(url, p.macKey.Public(), approve.PullRequest{Requests: []string{}, Ends: ends})
	st := result[Status](t, r.open(r.owner, "status", nil))
	if st.Roster == nil || len(st.Roster.Approvers) != 1 || st.Roster.Approvers[0].Ends.Unix() != ends {
		t.Errorf("roster: %+v", st.Roster)
	}
}
