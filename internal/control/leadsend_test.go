package control

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/roster"
	"github.com/glebglazov/vakhter/internal/secrets"
	"golang.org/x/crypto/nacl/box"
)

const (
	leadA  = "macbook-tds-1"
	leadB  = "macbook-tds-2"
	server = "hetzner-workbench"
)

// trio is two lead gateways and a server, paired with one app. A gateway that
// is not started, or that off names, does not answer.
type trio struct {
	*signedPair
	app   *app
	keys  map[string]gatewaykey.Key
	rigs  map[string]*rig
	late  atomic.Int64 // added to the clock of each gateway
	retry time.Duration
}

func newTrio(t *testing.T) *trio {
	t.Helper()
	p := &trio{signedPair: newSignedPair(t), keys: map[string]gatewaykey.Key{}, rigs: map[string]*rig{}, retry: 50 * time.Millisecond}
	doc := "gateways:\n"
	for _, name := range []string{leadA, leadB, server} {
		key, err := gatewaykey.LoadOrCreate(filepath.Join(p.signedPair.keys, name+".pem"))
		if err != nil {
			t.Fatal(err)
		}
		p.keys[name] = key
		role := ", role: lead"
		if name == server {
			role = ""
		}
		doc += "  " + name + ": {key: " + key.Public().String() + role + "}\n"
	}
	// github/you is only on the server, so a lead holds it only to send it.
	p.before = doc + strings.Replace(sourcesPolicy, "github-you/token}", "github-you/token, gateways: ["+server+"]}", 1)
	p.app = newApp(p.signedPair)
	p.app.late = &p.late
	var all []roster.Gateway
	for _, name := range []string{leadA, leadB, server} {
		all = append(all, roster.Gateway{Name: name, Key: p.keys[name].Public()})
	}
	p.app.sign(all...)
	return p
}

func (p *trio) up(names ...string) {
	p.t.Helper()
	for _, name := range names {
		r, url := p.startWithApps(name, func(c *Config) {
			c.PullWait, c.ProofWait, c.RelayRetry = 50*time.Millisecond, 5*time.Second, p.retry
			c.Now = func() time.Time { return time.Now().Add(time.Duration(p.late.Load())) }
		})
		p.rigs[name] = r
		p.app.pairWith(r, url)
	}
}

func (p *trio) off(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.urls[name] = "http://127.0.0.1:1"
}

func (p *trio) url(name string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.urls[name]
}

// load is vakhter secrets load on a lead, with one approval.
func (p *trio) load(name, you string) {
	p.t.Helper()
	values := []LoadValue{ownerValues[0], {Source: "personal", Reference: ownerValues[1].Reference, Value: you}}
	r := p.rigs[name]
	s := r.open(r.owner, "secrets.load", LoadArgs{Sources: []string{"personal"}, Refresh: true, Values: values})
	ch := s.challenge()
	key := p.keys[name].Public()
	signed := p.app.approve.Sign(approval.KindRequest, approval.Request{Gateway: key, Nonce: ch.Nonce, Text: ch.Text})
	if ans, status := p.app.call(r.srvURL(p), key, approve.AppApprove, signed); status != 200 || ans.Error != "" {
		p.t.Fatalf("approve the load: %d %+v", status, ans)
	}
	result[LoadResult](p.t, s)
}

func (r *rig) srvURL(p *trio) string { return p.url(r.srv.cfg.Name) }

func (p *trio) sends(name string) []approve.AppRequest {
	p.t.Helper()
	all := p.app.pull(p.url(name), p.keys[name].Public(), approve.PullRequest{Roster: p.app.now.Hash()}).Requests
	return slices.DeleteFunc(all, func(r approve.AppRequest) bool { return r.Send == nil })
}

// send gives the one send that waits on the lead.
func (p *trio) send(name string) approve.AppRequest {
	p.t.Helper()
	var got []approve.AppRequest
	eventually(p.t, "a send waits on "+name, func() bool { got = p.sends(name); return len(got) == 1 })
	return got[0]
}

func (p *trio) approve(name string, r approve.AppRequest) approval.Signed {
	p.t.Helper()
	signed := p.app.approve.Sign(approval.KindSend, *r.Send)
	if err := p.tryApprove(name, r.Nonce, signed); err != "" {
		p.t.Fatal(err)
	}
	return signed
}

func (p *trio) tryApprove(name, nonce string, signed approval.Signed) string {
	p.t.Helper()
	ans, status := p.app.call(p.url(name), p.keys[name].Public(), approve.AppApprove, approve.Approval{Nonce: nonce, Signed: signed})
	if status != 200 {
		return http.StatusText(status)
	}
	return ans.Error
}

func (p *trio) has(name, you string) {
	p.t.Helper()
	eventually(p.t, name+" holds "+you, func() bool { v, _ := p.rigs[name].held(githubYou); return v == you })
}

// put changes the value that a gateway holds, with no load; empty: it holds none.
func (p *trio) put(name, you string) {
	srv := p.rigs[name].srv
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.cur.Vault = maps.Clone(srv.cur.Vault)
	if you == "" {
		delete(srv.cur.Vault, githubYou)
	} else {
		srv.cur.Vault[githubYou] = secrets.NewSecret(you)
	}
}

func (p *trio) lacks(name string) {
	p.t.Helper()
	time.Sleep(300 * time.Millisecond) // six tries
	if v, ok := p.rigs[name].held(githubYou); ok {
		p.t.Fatalf("%s holds %q", name, v)
	}
}

func (p *trio) sync(name string) SyncResult {
	p.t.Helper()
	r := p.rigs[name]
	return result[SyncResult](p.t, r.open(r.owner, "secrets.sync", nil))
}

// The M5 is off and the server restarts: the M2 sends the secrets.
func TestEitherLeadSendsTheSecretsOfTheServer(t *testing.T) {
	for _, off := range []string{leadA, leadB} {
		t.Run(off+" is off", func(t *testing.T) {
			p := newTrio(t)
			on := leadA
			if off == leadA {
				on = leadB
			}
			p.off(off)
			p.up(on)
			p.load(on, "you-token")
			p.up(server)
			r := p.send(on)
			if got := r.Send.For(p.keys[server].Public()); !slices.Equal(got, []string{"github/agent", "github/you"}) || len(r.Send.To) != 1 {
				t.Fatalf("the send names %+v", r.Send)
			}
			if _, ok := p.rigs[server].held(githubYou); ok {
				t.Fatal("the value came before the approval")
			}
			p.approve(on, r)
			p.has(server, "you-token")
		})
	}
}

func TestTheServerGoesToTheOtherLeadWhenTheFirstGoesOff(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	p.up(server)
	p.send(leadA)
	p.up(leadB)
	p.load(leadB, "you-token")
	p.off(leadA)
	p.approve(leadB, p.send(leadB))
	p.has(server, "you-token")
}

// A request goes away when its asker does not ask any more.
func TestARequestOfAnAskGoesAwayWithItsAsker(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	p.up(server)
	p.send(leadA)
	p.off(leadA) // only the server cannot reach it
	p.rigs[leadA].srv.rmu.Lock()
	n := len(p.rigs[leadA].srv.relay.requests)
	p.rigs[leadA].srv.rmu.Unlock()
	if n != 1 {
		t.Fatalf("%d requests", n)
	}
	eventually(t, "the request went away", func() bool {
		p.rigs[leadA].srv.rmu.Lock()
		defer p.rigs[leadA].srv.rmu.Unlock()
		return len(p.rigs[leadA].srv.relay.requests) == 0
	})
}

func TestOneApprovalOfASyncReachesEachGatewayAlsoOneThatIsOff(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, leadB)
	p.load(leadA, "old-token")
	p.load(leadB, "old-token")
	p.load(leadA, "rotated-token")
	if res := p.sync(leadA); !res.Lead || !slices.Equal(res.Waiting, []string{server, leadB}) || len(res.Failed) != 0 {
		t.Fatalf("%+v", res)
	}
	r := p.send(leadA)
	p.sync(leadA)
	if again := p.send(leadA); again.Nonce != r.Nonce {
		t.Error("a second sync made a new request")
	}
	p.approve(leadA, r)
	p.has(leadB, "rotated-token") // replaced

	// It comes back hours later, and its owner touches nothing.
	p.late.Store(int64(20 * time.Hour))
	p.up(server)
	p.has(server, "rotated-token")
	if left := p.sends(leadA); len(left) != 0 {
		t.Errorf("another request waits: %+v", left)
	}
}

// The gateway that comes back asks the leads in the order of their names, and
// the first one knows nothing of what the owner signed on the other.
func TestASendOfTheSecondLeadNeedsNoSecondApproval(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, leadB)
	p.load(leadA, "old-token")
	p.load(leadB, "rotated-token")
	p.sync(leadB)
	p.approve(leadB, p.send(leadB))
	p.has(leadA, "rotated-token")
	p.up(server)
	p.has(server, "rotated-token")
	log, err := os.ReadFile(filepath.Join(p.rigs[leadA].srv.cfg.State, "audit.log"))
	if err != nil || !strings.Contains(string(log), "relay.take") {
		t.Fatalf("the audit log of the first lead: %v", err)
	}
	if strings.Contains(string(log), server+" asks for") {
		t.Error("the first lead asked the owner again")
	}
}

// A receiver takes a send once, so a lead that lost a part of the secrets must
// not use it up.
func TestALeadSendsAllOfASendOrNothing(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	p.sync(leadA)
	p.approve(leadA, p.send(leadA))
	p.put(leadA, "")
	p.up(server)
	if r := p.send(leadA); !slices.Equal(r.Send.For(p.keys[server].Public()), []string{"github/agent"}) {
		t.Fatalf("the lead asks to send %+v", r.Send.To)
	}
	p.lacks(server)
	p.load(leadA, "you-token")
	p.has(server, "you-token") // with the first approval
}

// wakes gives a lead the value from before its sleep, and waits until it has no
// send left for the gateway to.
func (p *trio) wakes(name, you, to string) {
	p.t.Helper()
	p.put(name, you)
	srv := p.rigs[name].srv
	srv.wakeDeliver()
	eventually(p.t, name+" has no send left for "+to, func() bool {
		srv.rmu.Lock()
		defer srv.rmu.Unlock()
		return !slices.ContainsFunc(srv.relay.Approved, func(a *signedSend) bool { return slices.Contains(a.Left, to) })
	})
}

func (p *trio) still(you string, names ...string) {
	p.t.Helper()
	for _, name := range names {
		if v, _ := p.rigs[name].held(githubYou); v != you {
			p.t.Errorf("%s holds %q", name, v)
		}
	}
}

// A lead that was asleep since its own send wakes after a rotation on the other.
func TestAnOlderSendBringsNoOldValueBack(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		t.Run(fmt.Sprintf("the server lost its secrets: %t", restarted), func(t *testing.T) {
			p := newTrio(t)
			p.up(leadA)
			p.load(leadA, "old-token")
			p.sync(leadA)
			p.approve(leadA, p.send(leadA))
			p.put(leadA, "") // a lead that lacks a secret sends nothing: it sleeps
			awake := p.url(leadA)
			p.off(leadA)
			p.late.Add(int64(time.Minute))
			p.up(leadB)
			p.load(leadB, "rotated-token")
			p.sync(leadB)
			p.approve(leadB, p.send(leadB))
			p.up(server)
			p.has(server, "rotated-token")

			b := p.rigs[leadB].srv
			b.rmu.Lock()
			b.relay.Approved = nil // or it can bring the new value to the first lead in time
			b.rmu.Unlock()
			p.late.Add(int64(time.Minute))
			if restarted {
				p.off(leadB)
				p.put(server, "")
				if err := p.rigs[server].srv.loadSends(); err != nil {
					t.Fatal(err)
				}
			}
			p.mu.Lock()
			p.urls[leadA] = awake
			p.mu.Unlock()
			p.wakes(leadA, "old-token", server)
			if !restarted {
				p.wakes(leadA, "old-token", leadB)
			}
			p.still("rotated-token", leadB)
			if !restarted {
				p.still("rotated-token", server)
				return
			}
			p.lacks(server)
			p.approve(leadA, p.send(leadA)) // the owner can take it all the same
			p.has(server, "old-token")
		})
	}
}

// The newest value can come with the older one of two approvals.
func TestTheNewestValueStaysWhenItCameWithAnOlderSend(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, leadB)
	p.load(leadA, "old-token")
	p.sync(leadA)
	p.approve(leadA, p.send(leadA))
	p.has(leadB, "old-token")
	p.late.Add(int64(time.Minute))
	p.load(leadB, "old-token")
	p.sync(leadB)
	p.approve(leadB, p.send(leadB))
	p.put(leadB, "") // it sleeps
	p.late.Add(int64(time.Minute))
	p.load(leadA, "rotated-token")
	p.up(server)
	p.has(server, "rotated-token")
	p.wakes(leadB, "old-token", server)
	p.still("rotated-token", leadA, server)
}

// A sync finds the request of an earlier sync, which is older than what the
// others got since.
func TestASyncWithAWaitingRequestSendsTheRotatedValue(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, leadB)
	p.load(leadA, "old-token")
	p.sync(leadA)
	p.late.Add(int64(time.Minute))
	p.load(leadB, "old-token")
	p.late.Add(int64(time.Minute))
	p.load(leadA, "rotated-token")
	p.sync(leadA)
	p.approve(leadA, p.send(leadA))
	p.has(leadB, "rotated-token")
	p.up(server)
	p.has(server, "rotated-token")
}

// An age from a clock that was far ahead must not keep each later value out.
func TestAWrongClockAtALoadKeepsNoValueOut(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, leadB)
	p.late.Store(int64(72 * time.Hour))
	p.load(leadB, "old-token")
	p.late.Store(0)
	p.load(leadA, "rotated-token")
	p.sync(leadA)
	p.approve(leadA, p.send(leadA))
	p.has(leadB, "rotated-token")
}

// The next try can be minutes away.
func TestALoadSendsWhatWaitsForItAtOnce(t *testing.T) {
	p := newTrio(t)
	p.retry = time.Hour
	p.up(leadA, leadB)
	p.load(leadA, "you-token")
	p.sync(leadA)
	r := p.send(leadA)
	p.put(leadA, "")
	p.approve(leadA, r)
	p.lacks(leadB)
	p.load(leadA, "you-token")
	p.has(leadB, "you-token")
}

func TestALeadAsksAgainWhenTheSignerIsNoApproverAnyMore(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	p.sync(leadA)
	p.approve(leadA, p.send(leadA))
	srv := p.rigs[leadA].srv
	srv.rmu.Lock()
	kept := srv.relay.Approved[0]
	kept.Signed = approvaltest.NewKey(t).Sign(approval.KindSend, kept.send)
	srv.rmu.Unlock()
	p.up(server)
	p.approve(leadA, p.send(leadA))
	p.has(server, "you-token")
}

func TestASyncLeavesOutAGatewayThatTheAppDoesNotKnow(t *testing.T) {
	p := newTrio(t)
	p.app.versions = nil // a first roster with no server
	p.app.sign(roster.Gateway{Name: leadA, Key: p.keys[leadA].Public()}, roster.Gateway{Name: leadB, Key: p.keys[leadB].Public()})
	p.up(leadA, leadB)
	p.load(leadA, "you-token")
	res := p.sync(leadA)
	if !slices.Equal(res.Waiting, []string{leadB}) || len(res.Failed) != 1 || !strings.Contains(res.Failed[0], server+": it is not paired") {
		t.Fatalf("%+v", res)
	}
	p.approve(leadA, p.send(leadA))
	p.has(leadB, "you-token")
	// The server does not know it yet, and asks. The app could not sign that.
	if _, err := p.rigs[leadA].srv.takeLeadAsk(relayMessage{From: server, Nonce: "n", Time: time.Now(), Key: make([]byte, 32)}, false); err == nil || !strings.Contains(err.Error(), "not paired") {
		t.Errorf("an ask of a gateway that is not paired: %v", err)
	}
}

func TestASendIsGoodFor24Hours(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	p.sync(leadA)
	p.approve(leadA, p.send(leadA))
	p.late.Store(int64(25 * time.Hour))
	p.up(server)
	p.lacks(server)
	p.approve(leadA, p.send(leadA)) // it asks the owner again
	p.has(server, "you-token")
}

func TestASignedSendOutlivesARestartOfTheLead(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	p.sync(leadA)
	p.approve(leadA, p.send(leadA))
	srv := p.rigs[leadA].srv
	eventually(t, "the lead keeps the send", func() bool {
		srv.rmu.Lock()
		defer srv.rmu.Unlock()
		return len(srv.relay.Approved) == 1
	})
	srv.rmu.Lock()
	before := slices.Clone(srv.relay.Approved[0].Left)
	srv.relay.sendsFile = sendsFile{}
	srv.rmu.Unlock()
	if err := srv.loadSends(); err != nil {
		t.Fatal(err)
	}
	srv.rmu.Lock()
	after := srv.relay.Approved
	srv.rmu.Unlock()
	if len(after) != 1 || !slices.Equal(after[0].Left, before) || after[0].send.ID == "" {
		t.Fatalf("after a restart: %+v", after)
	}
}

// bring posts values to the server as the gateway from would. An ask of the
// server itself can close the ask of a try, and then it tries again, as a lead.
func (p *trio) bring(from string, signed *approval.Signed, values ...HandoffValue) error {
	p.t.Helper()
	var err error
	for range 20 {
		if err = p.bringOnce(from, signed, values...); err == nil || !strings.Contains(err.Error(), "no open ask") {
			break
		}
	}
	return err
}

// bringOnce makes an open ask on the server for the values.
func (p *trio) bringOnce(from string, signed *approval.Signed, values ...HandoffValue) error {
	p.t.Helper()
	srv := p.rigs[server].srv
	nonce, _ := newNonce()
	pub, key, _ := box.GenerateKey(rand.Reader)
	srv.rmu.Lock()
	srv.relay.asks[nonce] = openAsk{until: srv.cfg.Now().Add(time.Minute), pub: pub, key: key, to: from}
	srv.rmu.Unlock()
	sealed, err := sealValues(values, pub)
	if err != nil {
		p.t.Fatal(err)
	}
	payload, _ := json.Marshal(relayMessage{Kind: relayValuesKind, From: from, To: server, Nonce: nonce, Time: srv.cfg.Now(), Sealed: sealed, Approval: signed})
	return srv.RelayValues(p.keys[from].Sign(payload))
}

func TestTheServerChecksASendItself(t *testing.T) {
	p := newTrio(t)
	p.off(leadA)
	p.off(leadB)
	p.up(server)
	you := HandoffValue{ID: "github/you", Source: "personal", Reference: ownerValues[1].Reference, Value: "sent-token"}
	agent := HandoffValue{ID: "github/agent", Source: "personal", Reference: ownerValues[0].Reference, Value: "sent-agent"}
	send := func(edit func(*approval.Send)) approval.Send {
		id, _ := newNonce()
		s := approval.Send{ID: id, Ends: time.Now().Add(time.Hour).Unix(), To: []approval.Receiver{{Gateway: p.keys[server].Public(), Secrets: []string{"github/you"}}}}
		if edit != nil {
			edit(&s)
		}
		return s
	}
	sign := func(s approval.Send) *approval.Signed { x := p.app.approve.Sign(approval.KindSend, s); return &x }
	stranger := approvaltest.NewKey(t).Sign(approval.KindSend, send(nil))
	changed := *sign(send(nil))
	changed.Body = sign(send(nil)).Body
	text := p.app.approve.Sign(approval.KindRequest, approval.Request{Gateway: p.keys[leadA].Public(), Nonce: "n", Text: "Send 1 secret"})
	for name, c := range map[string]struct {
		signed *approval.Signed
		values []HandoffValue
		want   string
	}{
		"no approval":       {nil, []HandoffValue{you}, "no approval"},
		"a stranger":        {&stranger, []HandoffValue{you}, "not an approver"},
		"a changed body":    {&changed, []HandoffValue{you}, "signature"},
		"a text request":    {&text, []HandoffValue{you}, "request"},
		"another gateway":   {sign(send(func(s *approval.Send) { s.To[0].Gateway = p.keys[leadB].Public() })), []HandoffValue{you}, "other gateways"},
		"one secret more":   {sign(send(nil)), []HandoffValue{agent, you}, "other secrets"},
		"too old":           {sign(send(func(s *approval.Send) { s.Ends = time.Now().Add(-time.Second).Unix() })), []HandoffValue{you}, "too old"},
		"good for too long": {sign(send(func(s *approval.Send) { s.Ends = time.Now().Add(25 * time.Hour).Unix() })), []HandoffValue{you}, "more than"},
	} {
		if err := p.bring(leadA, c.signed, c.values...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		if _, ok := p.rigs[server].held(githubYou); ok {
			t.Fatalf("%s: the server took the value", name)
		}
	}

	good := sign(send(nil))
	if err := p.bring(leadB, good, you); err != nil {
		t.Fatal(err) // any lead may bring it
	}
	p.has(server, "sent-token")
	you.Value = "old-token"
	if err := p.bring(leadB, good, you); err != nil {
		t.Errorf("a lead that did not hear the answer must stop: %v", err)
	}
	if v, _ := p.rigs[server].held(githubYou); v != "sent-token" {
		t.Errorf("the send worked twice: %q", v)
	}
	// Also after a restart.
	if err := p.rigs[server].srv.loadSends(); err != nil {
		t.Fatal(err)
	}
	p.bring(leadA, good, you)
	if v, _ := p.rigs[server].held(githubYou); v != "sent-token" {
		t.Errorf("the send worked again after a restart: %q", v)
	}
}

func TestAGatewayThatIsNoLeadSendsNothing(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, server)
	p.load(leadA, "you-token")
	srv := p.rigs[leadA].srv
	nonce, _ := newNonce()
	payload, _ := json.Marshal(relayMessage{Kind: relaySyncKind, From: server, To: leadA, Nonce: nonce, Time: srv.cfg.Now(), Send: "x"})
	if err := srv.RelaySync(p.keys[server].Sign(payload)); err == nil {
		t.Error("a lead asks a gateway that is no lead")
	}
	r := p.rigs[server]
	if why := r.open(r.owner, "secrets.sync", nil).errorText(); !strings.Contains(why, "has no role: lead") {
		t.Errorf("secrets sync on the server: %q", why)
	}
	status := result[Status](t, r.open(r.owner, "status", nil))
	if len(status.NotLoaded) == 0 || !strings.Contains(status.NotLoaded[0], "run vakhter secrets load on "+leadA+" or "+leadB) {
		t.Errorf("the status of the server: %q", status.NotLoaded)
	}
	if why := r.open(r.owner, "secrets.load", LoadArgs{Values: ownerValues}).errorText(); !strings.Contains(why, leadA+" or "+leadB) {
		t.Errorf("secrets load on the server: %q", why)
	}
}

func TestOnlyTheAppSignsASend(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	p.sync(leadA)
	r := p.send(leadA)
	old := p.app.approve.Sign(approval.KindRequest, approval.Request{Gateway: p.keys[leadA].Public(), Nonce: r.Nonce, Text: r.Text})
	ans, _ := p.app.call(p.url(leadA), p.keys[leadA].Public(), approve.AppApprove, old)
	if !strings.Contains(ans.Error, "install its new version") {
		t.Errorf("the approval of an older app: %q", ans.Error)
	}
	other := *r.Send
	other.Ends++
	if err := p.tryApprove(leadA, r.Nonce, p.app.approve.Sign(approval.KindSend, other)); !strings.Contains(err, "another send") {
		t.Errorf("another send: %q", err)
	}
	stranger := approvaltest.NewKey(t)
	if err := p.tryApprove(leadA, r.Nonce, stranger.Sign(approval.KindSend, *r.Send)); err == "" {
		t.Error("the send of a stranger was taken")
	}
	p.approve(leadA, r)
}

func TestTheServerComparesWithEachLead(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, leadB)
	p.load(leadA, "you-token")
	p.load(leadB, "you-token")
	p.up(server)
	p.approve(leadA, p.send(leadA))
	p.has(server, "you-token")
	if _, same := p.rigs[server].srv.compareWithSource(context.Background()); same == nil || !*same {
		t.Fatalf("both hold the same: %v", same)
	}
	p.load(leadB, "rotated-token")
	if from, same := p.rigs[server].srv.compareWithSource(context.Background()); from != leadB || same == nil || *same {
		t.Errorf("only %s holds others: %s %v", leadB, from, same)
	}
}
