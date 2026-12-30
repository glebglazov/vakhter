package control

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/roster"
)

func (a *app) history(url string, gw gatewaykey.PublicKey) []approve.Past {
	a.t.Helper()
	ans, status := a.call(url, gw, approve.AppHistory, struct{}{})
	var out approve.HistoryAnswer
	if status != 200 || ans.Error != "" || json.Unmarshal(ans.Body, &out) != nil {
		a.t.Fatalf("history: %d %+v", status, ans)
	}
	return out.Past
}

func TestTheHistoryTellsARenameFromARemoval(t *testing.T) {
	device := func(name string) roster.Approver {
		return roster.Approver{Name: name, Kind: roster.Phone, Approve: approvaltest.NewKey(t).Public(), Read: approvaltest.NewKey(t).Public()}
	}
	phone, pad := device("iPhone"), device("iPhone 2")
	renamed := pad
	renamed.Name = "iPhone"
	before := roster.Roster{Version: 2, Approvers: []roster.Approver{phone, pad}}
	after := roster.Roster{Version: 3, Approvers: []roster.Approver{renamed}}
	want := "List version 3\n\nRenamed the device iPhone 2 to iPhone\nTook off the device iPhone"
	if got := rosterChange(before, after); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestTheHistoryTellsWhoApprovedAndWhatEnded(t *testing.T) {
	p, r, url, a := pairedMac(t, noPasskey, func(c *Config) { c.UseWait, c.AskWait = 400*time.Millisecond, 400*time.Millisecond })
	mac := p.macKey.Public()
	first := a.history(url, mac)
	if len(first) != 1 || first[0].Kind != approve.PastRoster || first[0].By != "iphone" || first[0].ID != a.now.Hash().String() ||
		first[0].Text != "List version 1\n\nAdded the device iphone\nAdded the computer macbook-tds-1" {
		t.Fatalf("after the pairing: %+v", first)
	}

	ask := func(token string) (approve.AppRequest, chan error) {
		t.Helper()
		used := make(chan error, 1)
		go func() {
			used <- requireErr(r.srv, context.Background(), useRequest(token, policy.ApprovalFor(10*time.Minute)))
		}()
		got := a.pull(url, mac, approve.PullRequest{Roster: a.now.Hash()})
		if len(got.Requests) != 1 {
			t.Fatalf("pull: %+v", got)
		}
		return got.Requests[0], used
	}
	req, used := ask("tok-aaaa")
	if got := a.history(url, mac); len(got) != 1 {
		t.Errorf("a request that waits is no history yet: %+v", got)
	}
	a.call(url, mac, approve.AppApprove, a.approve.Sign(approval.KindRequest, approval.Request{Gateway: mac, Nonce: req.Nonce, Text: req.Text}))
	if err := <-used; err != nil {
		t.Fatal(err)
	}
	late, used := ask("tok-bbbb")
	<-used

	var got []approve.Past
	eventually(t, "both are in the history", func() bool { got = a.history(url, mac); return len(got) == 3 })
	if g := got[0]; g.ID != late.Nonce || g.Outcome != approve.PastExpired || g.By != "" {
		t.Errorf("no answer: %+v", g)
	}
	if g := got[1]; g.ID != req.Nonce || g.Kind != approve.PastRequest || g.Outcome != approve.PastApproved || g.By != "iphone" ||
		g.Text != req.Text || g.Ask == nil || *g.Ask != *req.Ask || g.Asked == 0 || g.Ended < g.Asked {
		t.Errorf("approved: %+v", g)
	}

	// Only an app on the list reads it, and it stays after a start.
	call := approval.Call{Gateway: mac, Route: approve.AppHistory, Time: time.Now().Unix(), Nonce: "h", Body: json.RawMessage(`{}`)}
	if status, body := a.post(url+approve.AppHistory, approvaltest.NewKey(t).Call(call)); status != 403 || len(body) > 0 {
		t.Errorf("a stranger: %d %s", status, body)
	}
	if info, err := os.Stat(r.srv.historyPath()); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file: %v %v", info, err)
	}
	again, err := New(r.srv.cfg)
	if err != nil || len(again.pastAnswer().Past) != 3 {
		t.Errorf("after a start: %v %+v", err, again.pastAnswer())
	}
	os.WriteFile(r.srv.historyPath(), []byte("{broken"), 0o600)
	if again, err = New(r.srv.cfg); err != nil || len(again.pastAnswer().Past) != 0 {
		t.Errorf("a broken history must not stop the gateway: %v", err)
	}
}

func TestAPolicyVersionHasOneIDInTheHistoryOfEachGateway(t *testing.T) {
	p := newPairedPair(t)
	signed := p.mustApprove(1, p.next)
	find := func(url string, gw gatewaykey.PublicKey) (out []approve.Past) {
		for _, g := range p.phone.history(url, gw) {
			if g.Kind == approve.PastPolicy {
				out = append(out, g)
			}
		}
		return out
	}
	var here, there []approve.Past
	eventually(t, "both keep the version", func() bool {
		here, there = find(p.macURL, p.macKey.Public()), find(p.hzURL, p.hzKey.Public())
		return len(here) > 0 && len(there) > 0
	})
	for name, g := range map[string][]approve.Past{"the Mac": here, "hetzner-workbench": there} {
		if len(g) != 1 || g[0].ID != signed.Hash().String() || g[0].By != "iphone" || g[0].Outcome != approve.PastApproved || !strings.Contains(g[0].Text, "coding") {
			t.Errorf("%s: %+v", name, g)
		}
	}
	if here[0].Asked == 0 || there[0].Asked != 0 {
		t.Error("only the Mac asked for it")
	}

	// A closed command is no expired one.
	p.mac.stage(map[string]string{"all.yaml": p.before})
	s := p.mac.open(p.mac.owner, "policy.approve", nil)
	s.challenge()
	s.conn.Close()
	eventually(t, "the cancelled one", func() bool {
		got := p.phone.history(p.macURL, p.macKey.Public())
		return got[0].Outcome == approve.PastCancelled && got[0].Kind == approve.PastPolicy
	})
}

func TestLongCommandsLeaveTheHistoryWithFewerEntries(t *testing.T) {
	_, r, _, _ := pairedMac(t)
	long := &approval.Ask{Command: strings.Repeat("é", commandLen)}
	for i := range maxHistory {
		r.srv.history.past = append(r.srv.history.past, approve.Past{ID: fmt.Sprint(i), Ask: long})
	}
	r.srv.remember(approve.Past{ID: "new", Ask: long})
	past := r.srv.pastAnswer()
	answer, err := json.Marshal(past)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(past.Past); n < 50 || past.Past[0].ID != "new" || len(answer) > maxHistorySize*11/10 {
		t.Errorf("%d entries in %d bytes", n, len(answer))
	}
	if !strings.Contains(past.Past[0].Text, long.Command) {
		t.Error("the history does not have the whole command")
	}
}

func TestTheHistoryHasALimit(t *testing.T) {
	_, r, _, _ := pairedMac(t)
	r.srv.history.past = make([]approve.Past, maxHistory)
	r.srv.remember(approve.Past{ID: "new", Text: strings.Repeat("é", maxHistoryText)})
	r.srv.remember(approve.Past{ID: "new"})
	got := r.srv.pastAnswer().Past
	if len(got) != maxHistory || got[0].ID != "new" || got[1].ID != "" {
		t.Errorf("%d kept", len(got))
	}
	if text := got[0].Text; len(text) > maxHistoryText+20 || !strings.HasSuffix(text, "é\n(cut here)") {
		t.Errorf("a long text: %d bytes", len(text))
	}
}
