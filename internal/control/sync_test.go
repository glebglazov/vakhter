package control

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/apns/apnstest"
	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/secrets"
	"golang.org/x/crypto/nacl/box"
)

var githubYou = secrets.ID{Tool: "github", Name: "you"}

// newSyncPair is a paired pair where hetzner-workbench gets its owner secrets
// from the Mac, and holds them already.
func newSyncPair(t *testing.T, more ...func(*Config)) *pairedPair {
	t.Helper()
	p := &pairedPair{signedPair: newSignedPair(t)}
	p.before = relayPolicy(t, p.macKey.Public().String(), p.hzKey.Public().String())
	tweak := func(c *Config) { c.PullWait, c.ProofWait = 300*time.Millisecond, 5*time.Second }
	p.mac, p.macURL = p.startWithApps("macbook-tds-1", append(more, tweak)...)
	p.phone = newApp(p.signedPair)
	p.phone.sign(p.listed("macbook-tds-1"))
	p.phone.pairWith(p.mac, p.macURL)
	p.loadOnMac("owner-you-token")
	p.hz, p.hzURL = p.startWithApps("hetzner-workbench", append(more, tweak)...)
	p.phone.sign(p.listed("macbook-tds-1"), p.listed("hetzner-workbench"))
	p.phone.pairWith(p.hz, p.hzURL)
	eventually(t, "the Mac has both gateways", func() bool { return p.mac.srv.rosterNow().Version == 2 })
	p.approve(p.waiting("Send "))
	p.holds("owner-you-token")
	return p
}

// waiting gives the request on the Mac whose text starts with prefix.
func (p *pairedPair) waiting(prefix string) approve.AppRequest {
	p.t.Helper()
	var got approve.AppRequest
	eventually(p.t, prefix+"waits on the Mac", func() bool {
		for _, r := range p.phone.pull(p.macURL, p.macKey.Public(), approve.PullRequest{Roster: p.phone.now.Hash()}).Requests {
			if strings.HasPrefix(r.Text, prefix) {
				got = r
				return true
			}
		}
		return false
	})
	return got
}

func (p *pairedPair) approve(r approve.AppRequest) {
	p.t.Helper()
	mac := p.macKey.Public()
	signed := p.phone.approve.Sign(approval.KindRequest, approval.Request{Gateway: mac, Nonce: r.Nonce, Text: r.Text})
	if ans, status := p.phone.call(p.macURL, mac, approve.AppApprove, signed); status != 200 || ans.Error != "" {
		p.t.Fatalf("approve: %d %+v", status, ans)
	}
}

// loadOnMac loads the owner secrets on the Mac again, as after a rotation.
func (p *pairedPair) loadOnMac(you string) {
	p.t.Helper()
	values := []LoadValue{ownerValues[0], {Source: "personal", Reference: ownerValues[1].Reference, Value: you}}
	s := p.mac.open(p.mac.owner, "secrets.load", LoadArgs{Sources: []string{"personal"}, Refresh: true, Values: values})
	ch := s.challenge()
	p.approve(approve.AppRequest{Nonce: ch.Nonce, Text: ch.Text})
	if res := result[LoadResult](p.t, s); res.Loaded["personal"] != 2 {
		p.t.Fatalf("load: %+v", res)
	}
}

func (p *pairedPair) sync() SyncResult {
	p.t.Helper()
	return result[SyncResult](p.t, p.mac.open(p.mac.owner, "secrets.sync", nil))
}

func (p *pairedPair) holds(want string) {
	p.t.Helper()
	eventually(p.t, "hetzner-workbench holds "+want, func() bool { v, _ := p.hz.held(githubYou); return v == want })
}

func lastReason(t *testing.T, r *rig, op string) string {
	t.Helper()
	why := ""
	for _, l := range auditLines(t, r.state) {
		if l["op"] == op {
			why, _ = l["reason"].(string)
		}
	}
	return why
}

func TestASyncReplacesARotatedSecretAfterOneApproval(t *testing.T) {
	p := newSyncPair(t)
	p.loadOnMac("rotated-token")
	if v, _ := p.hz.held(githubYou); v != "owner-you-token" {
		t.Fatalf("a load on the Mac alone changed hetzner-workbench: %q", v)
	}
	if res := p.sync(); len(res.Waiting) != 1 || res.Waiting[0] != "hetzner-workbench" || len(res.Failed) != 0 {
		t.Fatalf("%+v", res)
	}
	first := p.waiting("Send 2 secrets: personal 2 to hetzner-workbench.")
	if v, _ := p.hz.held(githubYou); v != "owner-you-token" {
		t.Fatal("the value came before the approval")
	}
	// A second sync keeps the send that waits, so the phone gets no more notices.
	p.sync()
	if again := p.waiting("Send "); again.Nonce != first.Nonce {
		t.Error("a second sync made a new request")
	}
	p.approve(first)
	p.holds("rotated-token")
	eventually(t, "the audit log has the count", func() bool {
		return lastReason(t, p.hz, "relay.take") == "received 2 secrets from macbook-tds-1, refused 0, replaced 1"
	})
	if served := p.hz.srv.cfg.Gateway.State(); served.Vault[githubYou].Value() != "rotated-token" {
		t.Error("hetzner-workbench does not serve the new value")
	}
}

// openAskOnHetzner makes hetzner-workbench ask, and gives the ask that waits.
func (p *pairedPair) openAskOnHetzner() (string, openAsk) {
	p.t.Helper()
	p.sync()
	p.hz.srv.rmu.Lock()
	defer p.hz.srv.rmu.Unlock()
	if n := len(p.hz.srv.relay.asks); n != 1 {
		p.t.Fatalf("%d asks are open, want one", n)
	}
	for nonce, ask := range p.hz.srv.relay.asks {
		key := *ask.key // the gateway clears its own when the ask closes
		return nonce, openAsk{until: ask.until, pub: ask.pub, key: &key}
	}
	return "", openAsk{}
}

// The Mac has the gateway key and can seal any value. Without an approval that
// hetzner-workbench finds good, it replaces nothing there.
func TestHetznerChecksTheApprovalItselfBeforeItReplacesASecret(t *testing.T) {
	p := newSyncPair(t)
	mac, hz := p.macKey.Public(), p.hzKey.Public()
	values := []HandoffValue{
		{ID: "github/agent", Source: "personal", Reference: "op://Gateway/github-agent/token", Value: "made-up"},
		{ID: "github/you", Source: "personal", Reference: "op://Private/github-you/token", Value: "made-up"},
	}
	text := sendText(values, "hetzner-workbench")
	send := func(signed func(good approval.Request) *approval.Signed) {
		t.Helper()
		nonce, ask := p.openAskOnHetzner()
		sealed, err := sealValues(values, ask.pub)
		if err != nil {
			t.Fatal(err)
		}
		good := approval.Request{Gateway: mac, Nonce: base64.RawURLEncoding.EncodeToString(sendChallenge(nonce, ask.pub)), Text: text}
		b, _ := json.Marshal(relayMessage{Kind: relayValuesKind, From: "macbook-tds-1", To: "hetzner-workbench", Nonce: nonce, Time: time.Now(), Sealed: sealed, Approval: signed(good)})
		if err := p.hz.srv.RelayValues(p.macKey.Sign(b)); err != nil {
			t.Fatal(err)
		}
		// The Mac still shows its own request for the ask that is closed now.
		p.mac.srv.rmu.Lock()
		if rs := p.mac.srv.relay.sends["hetzner-workbench"]; rs != nil {
			delete(p.mac.srv.relay.sends, "hetzner-workbench")
			close(rs.replaced)
			p.mac.srv.dropPending(rs.p)
		}
		p.mac.srv.rmu.Unlock()
	}
	by := func(key approvaltest.Key, edit func(*approval.Request)) func(approval.Request) *approval.Signed {
		return func(r approval.Request) *approval.Signed {
			edit(&r)
			s := key.Sign(approval.KindRequest, r)
			return &s
		}
	}
	same := func(*approval.Request) {}
	_, otherAskKey, _ := box.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		signed func(approval.Request) *approval.Signed
		why    string
	}{
		"no approval":     {func(approval.Request) *approval.Signed { return nil }, "no approval"},
		"a stranger":      {by(approvaltest.NewKey(t), same), "not an approver"},
		"the read key":    {by(p.phone.read, same), "not an approver"},
		"another gateway": {by(p.phone.approve, func(r *approval.Request) { r.Gateway = hz }), "another gateway"},
		"an older ask":    {by(p.phone.approve, func(r *approval.Request) { r.Nonce = "x" }), "not for this ask"},
		"another ask key": {by(p.phone.approve, func(r *approval.Request) {
			r.Nonce = base64.RawURLEncoding.EncodeToString(sendChallenge("n", otherAskKey))
		}), "not for this ask"},
		"other words": {by(p.phone.approve, func(r *approval.Request) { r.Text = "Test: this approves nothing." }), "other words"},
		"a changed body": {func(r approval.Request) *approval.Signed {
			s := p.phone.approve.Sign(approval.KindRequest, r)
			s.Body = []byte(strings.Replace(string(s.Body), "personal 2", "personal 9", 1))
			return &s
		}, approval.ErrSignature.Error()},
	} {
		send(c.signed)
		if v, _ := p.hz.held(githubYou); v != "owner-you-token" {
			t.Fatalf("%s: the send replaced a secret with %q", name, v)
		}
		if got := lastReason(t, p.hz, "relay.take"); !strings.Contains(got, "it replaces no secret, because ") || !strings.Contains(got, c.why) {
			t.Errorf("%s: audit %q", name, got)
		}
	}
	send(by(p.phone.approve, same))
	if v, _ := p.hz.held(githubYou); v != "made-up" {
		t.Fatalf("the good approval replaced nothing: %q", v)
	}
}

func TestANewAskTakesTheApprovalOfTheOldOneAway(t *testing.T) {
	p := newSyncPair(t)
	p.sync()
	old := p.waiting("Send ")
	if err := p.hz.srv.ask(context.Background(), "macbook-tds-1", nil, "", false); err != nil {
		t.Fatal(err)
	}
	signed := p.phone.approve.Sign(approval.KindRequest, approval.Request{Gateway: p.macKey.Public(), Nonce: old.Nonce, Text: old.Text})
	if ans, _ := p.phone.call(p.macURL, p.macKey.Public(), approve.AppApprove, signed); ans.Error == "" {
		t.Error("the approval of the old ask was taken")
	}
	if now := p.waiting("Send "); now.Nonce == old.Nonce {
		t.Error("the old request still waits")
	}
}

func TestOnlyTheSourceCanStartASync(t *testing.T) {
	p := newSyncPair(t)
	msg := func(key gatewaykey.Key, from, to, nonce string) gatewaykey.Signed {
		b, _ := json.Marshal(relayMessage{Kind: relaySyncKind, From: from, To: to, Nonce: nonce, Time: time.Now()})
		return key.Sign(b)
	}
	if p.hz.srv.RelaySync(msg(p.hzKey, "macbook-tds-1", "hetzner-workbench", "1")) == nil {
		t.Error("a sync signed with another key was taken")
	}
	if p.mac.srv.RelaySync(msg(p.hzKey, "hetzner-workbench", "macbook-tds-1", "2")) == nil {
		t.Error("the Mac took a sync from a gateway that is not its source")
	}
	good := msg(p.macKey, "macbook-tds-1", "hetzner-workbench", "3")
	if err := p.hz.srv.RelaySync(good); err != nil {
		t.Fatal(err)
	}
	if p.hz.srv.RelaySync(good) == nil {
		t.Error("the same sync was taken twice")
	}
	s := p.hz.open(p.hz.owner, "secrets.sync", nil)
	if got := s.errorText(); !strings.Contains(got, "no gateway has secrets_from: hetzner-workbench") {
		t.Errorf("a sync on a gateway that is no source: %q", got)
	}
}

func TestASyncSaysWhichGatewayFailedAndWhy(t *testing.T) {
	p := newSyncPair(t)
	p.mu.Lock()
	p.urls["hetzner-workbench"] = p.urls["macbook-tds-1"] + "/not-there" // as a vakhter with no /relay/sync
	p.mu.Unlock()
	if res := p.sync(); len(res.Waiting) != 0 || len(res.Failed) != 1 || !strings.Contains(res.Failed[0], "hetzner-workbench: ") || !strings.Contains(res.Failed[0], "upgrade it") {
		t.Errorf("%+v", res)
	}
}

func TestAGatewayWithPasskeysMakesNoSync(t *testing.T) {
	p := newPair(t, "")
	if got := p.mac.open(p.mac.owner, "secrets.sync", nil).errorText(); !strings.Contains(got, "vakhter app") {
		t.Errorf("%q", got)
	}
}

func TestTheOwnerGetsANoticeWhenSecretsAreReplaced(t *testing.T) {
	apple := apnstest.New()
	p := newSyncPair(t, func(c *Config) { c.AppleClient = apple.Client() })
	key, _ := apnstest.NewKey(t)
	if err := p.hz.srv.apple.setKey(key); err != nil {
		t.Fatal(err)
	}
	if ans, status := p.phone.call(p.hzURL, p.hzKey.Public(), approve.AppPush, iphoneAddress); status != 200 || ans.Error != "" {
		t.Fatalf("register: %d %+v", status, ans)
	}
	// The same values again change nothing, so there is nothing to tell.
	p.sync()
	p.approve(p.waiting("Send "))
	eventually(t, "the second send is taken", func() bool {
		n := 0
		for _, l := range auditLines(t, p.hz.state) {
			if l["op"] == "relay.take" {
				n++
			}
		}
		return n == 2
	})
	apple.None(t)

	p.loadOnMac("rotated-token")
	p.sync()
	p.approve(p.waiting("Send "))
	if got := open(t, apple.Next(t)); got.Kind != secretsChanged || got.Gateway != "hetzner-workbench" || got.APS.Alert.Body != "1 loaded secret has a new value from macbook-tds-1." {
		t.Errorf("%+v", got)
	}
}
