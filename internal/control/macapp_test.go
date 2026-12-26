package control

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/prompt"
	"github.com/glebglazov/vakhter/internal/roster"
)

// addMac signs the roster with a Mac app on it, and gives that app and what the
// phone sends to the gateway of the Mac.
func (a *app) addMac() (*app, approval.MacWelcome) {
	a.t.Helper()
	m := &app{t: a.t, client: a.client, approve: approvaltest.NewKey(a.t), read: approvaltest.NewKey(a.t)}
	next := a.now
	next.Version, next.Prev = a.now.Version+1, []approval.Hash{a.now.Hash()}
	next.Approvers = append(next.Approvers[:1:1], roster.Approver{Name: "macbook", Kind: roster.Mac, Approve: m.approve.Public(), Read: m.read.Public()})
	a.versions = append(a.versions, a.approve.Sign(approval.KindRoster, next))
	var err error
	if a.now, err = roster.Open(a.versions); err != nil {
		a.t.Fatal(err)
	}
	return m, approval.MacWelcome{App: m.read.Public().ID(), Roster: a.versions, Check: []byte("of the secret")}
}

func (a *app) socketArgs(gw gatewaykey.PublicKey, route string, body any) AppCallArgs {
	b, _ := json.Marshal(body)
	return AppCallArgs{Route: route, Call: a.read.Call(approval.Call{
		Gateway: gw, Route: route, Time: time.Now().Unix(), Nonce: fmt.Sprint("socket ", a.nonce.Add(1)), Body: b,
	})}
}

// overSocket makes a call as the Mac app of the computer of r does.
func (a *app) overSocket(r *rig, gw gatewaykey.PublicKey, route string, body any) approval.Answer {
	a.t.Helper()
	signed, _ := json.Marshal(result[gatewaykey.Signed](a.t, r.open(r.owner, "app.call", a.socketArgs(gw, route, body))))
	return openAnswer(a.t, gw, signed)
}

func (a *app) pullOverSocket(r *rig, gw gatewaykey.PublicKey, has approve.PullRequest) approve.PullAnswer {
	a.t.Helper()
	var out approve.PullAnswer
	if ans := a.overSocket(r, gw, approve.AppPull, has); ans.Error != "" || json.Unmarshal(ans.Body, &out) != nil {
		a.t.Fatalf("pull: %+v", ans)
	}
	return out
}

func TestAMacAppJoinsAndApprovesThroughTheControlSocket(t *testing.T) {
	p, r, url, a := pairedMac(t, noPasskey)
	gw := p.macKey.Public()
	m, welcome := a.addMac()
	if why := r.open(r.owner, "app.call", m.socketArgs(gw, approve.AppPull, approve.PullRequest{})).errorText(); why != "refused" {
		t.Errorf("a Mac app that nobody added: %q", why)
	}
	if ans, status := a.call(url, gw, approve.AppWelcome, welcome); status != 200 || ans.Error != "" {
		t.Fatalf("welcome: %d %+v", status, ans)
	}

	first := m.pullOverSocket(r, gw, approve.PullRequest{})
	if first.Welcome == nil || string(first.Welcome.Check) != string(welcome.Check) || len(first.Welcome.Roster) != 2 {
		t.Fatalf("the first pull has no welcome: %+v", first)
	}
	if other := a.pull(url, gw, approve.PullRequest{}); other.Welcome != nil {
		t.Error("the phone got the welcome of the Mac")
	}

	used := make(chan error, 1)
	go func() {
		used <- r.srv.Require(context.Background(), useRequest("tok-aaaa", policy.ApprovalFor(10*time.Minute)))
	}()
	got := m.pullOverSocket(r, gw, approve.PullRequest{Roster: a.now.Hash()})
	if len(got.Requests) != 1 {
		t.Fatalf("pull: %+v", got)
	}
	req := approval.Request{Gateway: gw, Nonce: got.Requests[0].Nonce, Text: got.Requests[0].Text}
	if ans := m.overSocket(r, gw, approve.AppApprove, m.approve.Sign(approval.KindRequest, req)); ans.Error != "" {
		t.Fatal(ans.Error)
	}
	if err := <-used; err != nil {
		t.Error(err)
	}
	if again := m.pullOverSocket(r, gw, approve.PullRequest{}); again.Welcome != nil {
		t.Error("the welcome stays after the app has the roster")
	}

	// A Mac may not change the roster, nor bring a welcome.
	taken := m.approve.Sign(approval.KindRoster, roster.Roster{Version: 3, Prev: []approval.Hash{a.now.Hash()}, Approvers: a.now.Approvers[1:], Gateways: a.now.Gateways})
	if ans := m.overSocket(r, gw, approve.AppApprove, taken); ans.Error == "" {
		t.Error("a Mac changed the roster")
	}
	if ans := m.overSocket(r, gw, approve.AppWelcome, welcome); !strings.Contains(ans.Error, "only an iPhone or iPad") {
		t.Errorf("a Mac brought a welcome: %+v", ans)
	}
	log := r.auditText()
	if strings.Contains(log, "app.call") || !strings.Contains(log, "approved by macbook") {
		t.Errorf("the audit log:\n%s", log)
	}
}

func TestAWelcomeNeedsARosterThatAddsTheMac(t *testing.T) {
	p, _, url, a := pairedMac(t)
	_, welcome := a.addMac()
	welcome.App = a.read.Public().ID()
	if ans, _ := a.call(url, p.macKey.Public(), approve.AppWelcome, welcome); ans.Error == "" {
		t.Error("a welcome for a phone was taken")
	}
}

func TestTheTouchIDProgramStaysQuietWhileTheMacAppListens(t *testing.T) {
	p := newSignedPair(t)
	p.before = "gateway: {proofs: [passkey, touch_id]}\n" + p.before
	r, url := p.startWithApps("macbook-tds-1", promptProgram(t))
	a, gw := newApp(p), p.macKey.Public()
	a.sign(p.listed("macbook-tds-1"))
	a.pairWith(r, url)
	m, welcome := a.addMac()
	a.call(url, gw, approve.AppWelcome, welcome)
	program := r.attach(t, r.enrollMac(t))

	open := r.open(r.owner, "app.call", m.socketArgs(gw, approve.AppPull, approve.PullRequest{Roster: a.now.Hash()}))
	waitFor(t, func() bool { return r.srv.apps.macListens(time.Now()) })
	go r.srv.Require(context.Background(), useRequest("tok-aaaa", policy.ApprovalFor(10*time.Minute)))
	result[gatewaykey.Signed](t, open) // the app has the request
	if !r.srv.apps.macListens(time.Now()) {
		t.Error("the app counts as gone between two pulls")
	}

	first := r.srv.appRequests()[0].Nonce

	// The app quits: its open pull ends with no answer.
	quit := r.open(r.owner, "app.call", m.socketArgs(gw, approve.AppPull, approve.PullRequest{Roster: a.now.Hash(), Requests: []string{first}}))
	time.Sleep(50 * time.Millisecond)
	quit.conn.Close()
	waitFor(t, func() bool { return !r.srv.apps.macListens(time.Now()) })
	go r.srv.Require(context.Background(), useRequest("tok-bbbb", policy.ApprovalFor(10*time.Minute)))
	if got := program.next(); got.Type != prompt.Ask || len(r.srv.appRequests()) != 2 {
		t.Errorf("the program got %+v, want the second request only", got)
	} else if got.Nonce == first {
		t.Error("the program asked for the request that the app shows")
	}
}
