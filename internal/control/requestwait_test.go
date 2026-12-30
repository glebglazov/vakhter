package control

import (
	"context"
	"errors"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proxy"
)

// longPull is a pull wait that no test reaches: a pull that ends sooner ended
// because of a change.
func longPull(c *Config) {
	noPasskey(c)
	c.PullWait, c.AskWait = 20*time.Second, time.Minute
}

func TestAnAppHearsIfACommandWaits(t *testing.T) {
	t.Parallel()
	p, r, url, a := pairedMac(t, longPull, func(c *Config) { c.UseWait = 1500 * time.Millisecond })
	mac, use := p.macKey.Public(), useRequest("tok-aaaa", policy.ApprovalFor(time.Hour))
	got := make(chan error, 1)
	call := func() { got <- requireErr(r.srv, context.Background(), use) }
	// next is the answer that comes when the app shows what the last one said.
	last := approve.PullAnswer{}
	next := func() approve.AppRequest {
		t.Helper()
		has := approve.PullRequest{Roster: a.now.Hash(), Waits: last.Waits}
		for _, q := range last.Requests {
			has.Requests = append(has.Requests, q.Nonce)
		}
		start := time.Now()
		last = a.pull(url, mac, has)
		if time.Since(start) > 10*time.Second || len(last.Requests) != 1 || last.Requests[0].Wait == nil || last.Waits == "" {
			t.Fatalf("after %s: %+v", time.Since(start), last)
		}
		return last.Requests[0]
	}

	start := time.Now().Unix()
	go call()
	waits := next()
	if waits.Wait.Calls != 1 || waits.Wait.Tried < start {
		t.Errorf("a call that waits: %+v", waits.Wait)
	}
	refused := next()
	if err := <-got; !errors.Is(err, proxy.ErrWaiting) {
		t.Fatal(err)
	}
	if refused.Wait.Calls != 0 || refused.Wait.Tried != waits.Wait.Tried {
		t.Errorf("after the 403: %+v, and before it %+v", refused.Wait, waits.Wait)
	}
	time.Sleep(1100 * time.Millisecond) // Tried counts seconds
	go call()
	retry := next()
	if retry.Nonce != waits.Nonce || retry.Wait.Calls != 1 || retry.Wait.Tried <= waits.Wait.Tried {
		t.Errorf("a retry: %+v %+v", retry, retry.Wait)
	}

	// Who waits is no part of what the app signs, so what it read first still counts.
	if retry.Text != waits.Text || !reflect.DeepEqual(retry.Ask, waits.Ask) {
		t.Error("the words or the facts of the request changed")
	}
	signed := a.approve.Sign(approval.KindRequest, approval.Request{Gateway: mac, Nonce: waits.Nonce, Ask: waits.Ask})
	if ans, status := a.call(url, mac, approve.AppApprove, signed); status != 200 || ans.Error != "" {
		t.Fatalf("approve: %d %+v", status, ans)
	}
	if err := <-got; err != nil {
		t.Errorf("the approved retry: %v", err)
	}
}

func TestAChangeOfWhoWaitsLeavesThePullOfAnOldAppOpen(t *testing.T) {
	t.Parallel()
	const wait = 2500 * time.Millisecond
	p, r, url, a := pairedMac(t, longPull, func(c *Config) { c.PullWait, c.UseWait = wait, 200*time.Millisecond })
	use := useRequest("tok-aaaa", policy.ApprovalFor(time.Hour))
	r.srv.Require(context.Background(), use)
	first := a.pull(url, p.macKey.Public(), approve.PullRequest{Roster: a.now.Hash()})
	go func() {
		for range 4 {
			r.srv.Require(context.Background(), use)
			time.Sleep(200 * time.Millisecond)
		}
	}()
	start := time.Now()
	a.pull(url, p.macKey.Public(), approve.PullRequest{Roster: a.now.Hash(), Requests: []string{first.Requests[0].Nonce}})
	if d := time.Since(start); d < wait {
		t.Errorf("the pull ended after %s", d)
	}
}

func TestAnOperationThatIsNoApprovalOnUseSaysNothingAboutCalls(t *testing.T) {
	t.Parallel()
	p, r, url, a := pairedMac(t, longPull)
	if _, err := r.srv.newPending("a test", []policy.ProofKind{policy.App}, time.Minute); err != nil {
		t.Fatal(err)
	}
	got := a.pull(url, p.macKey.Public(), approve.PullRequest{Roster: a.now.Hash()})
	if len(got.Requests) != 1 || got.Requests[0].Wait != nil || got.Waits != "" {
		t.Errorf("%+v", got)
	}
}

func TestACommandThatCallsAndLeavesAllTheTimeDoesNotMakeTheAppPullAllTheTime(t *testing.T) {
	t.Parallel()
	p, r, url, a := pairedMac(t, longPull, func(c *Config) { c.UseWait = 10 * time.Millisecond })
	use := useRequest("tok-aaaa", policy.ApprovalFor(time.Hour))
	r.srv.Require(context.Background(), use)
	var stop atomic.Bool
	defer stop.Store(true)
	go func() {
		for !stop.Load() {
			r.srv.Require(context.Background(), use)
			time.Sleep(10 * time.Millisecond)
		}
	}()
	has, pulls := approve.PullRequest{Roster: a.now.Hash()}, 0
	for start := time.Now(); time.Since(start) < 4*time.Second; pulls++ {
		ans := a.pull(url, p.macKey.Public(), has)
		has.Requests, has.Waits = []string{ans.Requests[0].Nonce}, ans.Waits
	}
	if pulls < 3 || pulls > 6 {
		t.Errorf("%d pulls in 4 seconds, want about one each second", pulls)
	}
}

func TestAChangeOfWhoWaitsSendsNoNotice(t *testing.T) {
	t.Parallel()
	h := newAppleHub(t, noPasskey, func(c *Config) { c.UseWait, c.AskWait = 50*time.Millisecond, time.Minute })
	use := useRequest("tok-aaaa", policy.ApprovalFor(time.Hour))
	for range 3 {
		if err := requireErr(h.mac.srv, context.Background(), use); !errors.Is(err, proxy.ErrWaiting) {
			t.Fatal(err)
		}
	}
	if p := open(t, h.apple.Next(t)); p.Kind != requestWaits {
		t.Errorf("%+v", p)
	}
	time.Sleep(300 * time.Millisecond)
	h.apple.None(t)
	h.web.none(t)
}

func TestTheApprovalPageSaysIfACommandWaits(t *testing.T) {
	t.Parallel()
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait, c.AskWait = 20*time.Second, time.Minute })
	page := httptest.NewServer(tailnetPeer(approve.Handler(r.srv), phoneIP.String()))
	defer page.Close()
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	done := make(chan error, 1)
	go func() { done <- requireErr(r.srv, ctx, useRequest("tok-aaaa", policy.ApprovalFor(time.Hour))) }()
	nonce := r.onePending().Nonce
	says := func(want string) {
		t.Helper()
		for _, path := range []string{"/", "/op/" + nonce} {
			if got := get(t, page.URL+path); !strings.Contains(got, want) {
				t.Errorf("%s lacks %q: %s", path, want, got)
			}
		}
	}
	says("A command waits for you now.")
	leave()
	<-done
	says("No command waits now. Your tap lets the next try in. The last try was less than a minute ago.")
}
