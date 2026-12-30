package control

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proc"
	"github.com/glebglazov/vakhter/internal/proxy"
)

func (a *app) open(url string, gw gatewaykey.PublicKey, route string, body any) []approve.Access {
	a.t.Helper()
	ans, status := a.call(url, gw, route, body)
	var out approve.OpenAnswer
	if status != 200 || ans.Error != "" || json.Unmarshal(ans.Body, &out) != nil {
		a.t.Fatalf("%s: %d %+v", route, status, ans)
	}
	return out.Open
}

// openRig is a gateway with an app, and a token of gleb, whose grant of
// aws-admin/tds has the mark 15m, and one of coding, whose grant of
// aws-state/agent has the mark command.
type openRig struct {
	*rig
	t       *testing.T
	app     *app
	url     string
	gw      gatewaykey.PublicKey
	timed   proxy.UseRequest
	command proxy.UseRequest
}

func newOpenRig(t *testing.T) *openRig {
	p := newSignedPair(t)
	p.before = strings.Replace(p.next, "grants: {aws-state: agent}", "grants: {aws-state: agent}, ask: {aws-state/agent: command}", 1)
	r, url := p.startWithApps("macbook-tds-1", noPasskey, func(c *Config) { c.UseWait = 3 * time.Second })
	a := newApp(p)
	a.sign(p.listed("macbook-tds-1"))
	a.pairWith(r, url)
	o := &openRig{rig: r, t: t, app: a, url: url, gw: p.macKey.Public()}
	request := func(caller string, kind policy.Kind, tool, secret string) proxy.UseRequest {
		token, err := r.srv.cfg.Gateway.Callers.Issue(caller, "", "", time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		who, _ := r.srv.cfg.Gateway.Callers.Identify(token, time.Now())
		id := policy.SecretID{Tool: tool, Name: secret}
		q := proxy.UseRequest{Caller: caller, CallerKind: kind, Token: who.Key, TokenID: callers.TokenID(token), TokenEnds: who.Expires, Secret: id, Method: "AssumeRole", Host: "sts"}
		if q.Approval = markOf(r.srv.view.Load().approved, q); !q.Approval.Needed() {
			t.Fatalf("no mark for %s", id)
		}
		return q
	}
	o.timed = request("gleb", policy.Human, "aws-admin", "tds")
	o.command = request("coding", policy.Agent, "aws-state", "agent")
	return o
}

// use makes one call. asked: it must wait for the app, which approves it.
func (o *openRig) use(q proxy.UseRequest, asked bool) {
	o.t.Helper()
	done := make(chan error, 1)
	go func() { done <- requireErr(o.srv, context.Background(), q) }()
	if asked {
		waits := o.app.pull(o.url, o.gw, approve.PullRequest{Roster: o.app.now.Hash()}).Requests
		if len(waits) != 1 {
			o.t.Fatalf("%d requests wait, want 1", len(waits))
		}
		r := waits[0]
		ans, _ := o.app.call(o.url, o.gw, approve.AppApprove, o.app.approve.Sign(approval.KindRequest, approval.Request{Gateway: o.gw, Nonce: r.Nonce, Ask: r.Ask}))
		if ans.Error != "" {
			o.t.Fatal(ans.Error)
		}
	}
	select {
	case err := <-done:
		if err != nil {
			o.t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		o.t.Fatal("the call waits")
	}
}

func (o *openRig) list() []approve.Access {
	o.t.Helper()
	return o.app.open(o.url, o.gw, approve.AppOpen, struct{}{})
}

func TestTheAppsListTheOpenAccessesAndCloseThem(t *testing.T) {
	o := newOpenRig(t)
	if got := o.list(); len(got) != 0 {
		t.Fatalf("at the start: %+v", got)
	}
	before := time.Now()
	o.use(o.timed, true)
	o.use(o.timed, false)
	got := o.list()
	if len(got) != 1 || got[0].Uses != 2 || got[0].Ask.Secret != "tds" || got[0].Text != got[0].Ask.Text() {
		t.Fatalf("open: %+v", got)
	}
	if ends := time.Unix(got[0].Ends, 0); ends.Before(before.Add(14*time.Minute)) || ends.After(before.Add(16*time.Minute)) {
		t.Errorf("ends %s, want 15 minutes after %s", ends, before)
	}

	if after := o.app.open(o.url, o.gw, approve.AppClose, approve.CloseRequest{ID: "other"}); len(after) != 1 {
		t.Errorf("closed another access: %+v", after)
	}
	for range 2 { // the second one has nothing to close, and that is no error
		if after := o.app.open(o.url, o.gw, approve.AppClose, approve.CloseRequest{ID: got[0].ID}); len(after) != 0 {
			t.Errorf("after the close: %+v", after)
		}
	}
	if a := o.auditText(); strings.Count(a, `"outcome":"closed"`) != 1 || !strings.Contains(a, `closed by iphone`) {
		t.Error("the audit log does not name the device that closed, once")
	}
	o.use(o.timed, true) // it asks again
}

func TestAnAccessIsOpenOnlyWhileACallCanUseIt(t *testing.T) {
	o := newOpenRig(t)
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	process, err := proc.Find(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	o.command.Intent, _ = o.srv.intents.add(intent{token: o.command.Token, command: "tofu plan", reason: "look", process: process}, time.Now())
	o.use(o.command, true)
	if got := o.list(); len(got) != 1 || got[0].Ends != 0 || got[0].Ask.Command != "tofu plan" {
		t.Fatalf("while the command runs: %+v", got)
	}
	cmd.Process.Kill()
	cmd.Wait()
	if got := o.list(); len(got) != 0 {
		t.Errorf("after the command: %+v", got)
	}

	o.use(o.timed, true)
	if _, err := o.srv.cfg.Gateway.Callers.Revoke(func(k callers.Token) bool { return k.ID == o.timed.TokenID }); err != nil {
		t.Fatal(err)
	}
	if got := o.list(); len(got) != 0 {
		t.Errorf("after the end of its token: %+v", got)
	}
}

func TestOnlyAnAppOnTheRosterListsAndCloses(t *testing.T) {
	o := newOpenRig(t)
	o.use(o.timed, true)
	id := o.list()[0].ID
	o.app.read = newApp(newSignedPair(t)).read
	if _, status := o.app.call(o.url, o.gw, approve.AppOpen, struct{}{}); status != 403 {
		t.Errorf("a stranger lists: %d", status)
	}
	if _, status := o.app.call(o.url, o.gw, approve.AppClose, approve.CloseRequest{ID: id}); status != 403 {
		t.Errorf("a stranger closes: %d", status)
	}
	o.use(o.timed, false)
}
