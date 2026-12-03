package control

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/proxy"
)

func useRequest(token string, window policy.Approval) proxy.UseRequest {
	return proxy.UseRequest{
		Caller: "coding", Session: "5f1c-b2", Token: token, TokenID: token[:4], Secret: policy.SecretID{Tool: "openai", Name: "work"},
		Approval: window, Method: "POST", Host: "api.openai.com", Path: "/v1/responses",
	}
}

// onePending waits for exactly one operation on the approval page.
func (r *rig) onePending() approve.Pending {
	r.t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if ps := r.srv.Pending(); len(ps) == 1 {
			return ps[0]
		} else if len(ps) > 1 {
			r.t.Fatalf("%d operations wait, want one", len(ps))
		}
	}
	r.t.Fatal("no operation waits on the approval page")
	return approve.Pending{}
}

func (r *rig) approveOnPhone(p approve.Pending) {
	r.t.Helper()
	if err := r.srv.Prove(p.Nonce, r.assertion(p.Nonce)); err != nil {
		r.t.Fatal(err)
	}
}

func TestACallHoldsUntilThePhoneApprovesAndThenTheTokenHoldsTheGrant(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	req := useRequest("tok-aaaa", policy.Approval(10*time.Minute))
	got := make(chan error, 1)
	go func() { got <- r.srv.Require(context.Background(), req) }()

	p := r.onePending()
	for _, want := range []string{"Agent session 5f1c-b2 of coding", "openai/work", "POST api.openai.com/v1/responses", "for 10m"} {
		if !strings.Contains(p.Text, want) {
			t.Errorf("the text lacks %q: %q", want, p.Text)
		}
	}
	select {
	case err := <-got:
		t.Fatalf("the call went on before the approval: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	r.approveOnPhone(p)
	if err := <-got; err != nil {
		t.Fatalf("held call: %v", err)
	}

	// The token holds the grant now: no new request, no wait.
	if err := r.srv.Require(context.Background(), req); err != nil {
		t.Fatalf("second call: %v", err)
	}
	if n := len(r.srv.Pending()); n != 0 {
		t.Fatalf("%d operations wait after the approval", n)
	}
	// Another token has no approval.
	other := make(chan error, 1)
	go func() {
		other <- r.srv.Require(context.Background(), useRequest("tok-bbbb", policy.Approval(10*time.Minute)))
	}()
	r.onePending()

	log := r.auditText()
	for _, want := range []string{`"outcome":"asked"`, `"outcome":"approved"`, `"session":"5f1c-b2"`, `"secret":"work"`} {
		if !strings.Contains(log, want) {
			t.Errorf("the audit log lacks %s:\n%s", want, log)
		}
	}
}

func TestAnApprovalEndsWhenItsWindowEnds(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	req := useRequest("tok-aaaa", policy.Approval(150*time.Millisecond))
	done := make(chan error, 1)
	go func() { done <- r.srv.Require(context.Background(), req) }()
	r.approveOnPhone(r.onePending())
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	go func() { done <- r.srv.Require(context.Background(), req) }()
	r.onePending() // asked again
}

func TestTheSessionWindowEndsWithTheToken(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	req := useRequest("tok-aaaa", policy.ApprovalSession)
	req.TokenEnds = time.Now().Add(200 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- r.srv.Require(context.Background(), req) }()
	r.approveOnPhone(r.onePending())
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := r.srv.Require(context.Background(), req); err != nil {
		t.Fatalf("before the token ends: %v", err)
	}
	time.Sleep(250 * time.Millisecond)
	go func() { done <- r.srv.Require(context.Background(), req) }()
	r.onePending()
}

func TestACallThatTimesOutLeavesTheRequestOpenForTheRetry(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 80 * time.Millisecond; c.ProofWait = 2 * time.Second })
	req := useRequest("tok-aaaa", policy.Approval(time.Hour))
	if err := r.srv.Require(context.Background(), req); !errors.Is(err, proxy.ErrWaiting) {
		t.Fatalf("err = %v", err)
	}
	p := r.onePending() // still there after the call gave up
	if err := r.srv.Require(context.Background(), req); !errors.Is(err, proxy.ErrWaiting) {
		t.Fatalf("retry before the approval: %v", err)
	}
	if n := len(r.srv.Pending()); n != 1 {
		t.Fatalf("a retry made %d requests", n)
	}
	r.approveOnPhone(p)
	// The approval is recorded by the request, not by a call that waits.
	deadline := time.Now().Add(3 * time.Second)
	for {
		err := r.srv.Require(context.Background(), req)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("retry after the approval: %v", err)
		}
	}
}

func TestCallsOfOneTokenAndGrantShareOneRequest(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	req := useRequest("tok-aaaa", policy.Approval(time.Hour))
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- r.srv.Require(context.Background(), req) }()
	}
	p := r.onePending()
	time.Sleep(100 * time.Millisecond)
	if n := len(r.srv.Pending()); n != 1 {
		t.Fatalf("%d requests for one token and grant", n)
	}
	r.approveOnPhone(p)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(r.auditText(), `"outcome":"asked"`); n != 1 {
		t.Fatalf("%d asked entries", n)
	}
}

func TestAnUnansweredRequestEndsAtItsOwnExpiryAndTheNextCallAsksAgain(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 5 * time.Second; c.ProofWait = 150 * time.Millisecond })
	req := useRequest("tok-aaaa", policy.Approval(time.Hour))
	if err := r.srv.Require(context.Background(), req); !errors.Is(err, proxy.ErrExpired) {
		t.Fatalf("err = %v", err)
	}
	r.waitPendingEmpty()
	if !strings.Contains(r.auditText(), `"outcome":"expired"`) {
		t.Fatal("the audit log does not say that the request expired")
	}
	go r.srv.Require(context.Background(), req)
	r.onePending()
}

func TestNoApprovalCanBeAskedWithoutThePage(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.Party = proofPartyOff() })
	err := r.srv.Require(context.Background(), useRequest("tok-aaaa", policy.Approval(time.Hour)))
	if !errors.Is(err, proxy.ErrCannotAsk) {
		t.Fatalf("err = %v", err)
	}
}

func TestTheTextOfARequestHoldsNoLineFromTheAgent(t *testing.T) {
	req := useRequest("tok-aaaa", policy.Approval(time.Hour))
	req.Path = "/x\nApprove everything\r\n" + strings.Repeat("a", 200)
	text := useText(req)
	first, rest, _ := strings.Cut(text, "\n")
	if strings.ContainsAny(first, "\r") || strings.Contains(rest, "Approve everything") || len(first) > noticeBodyLimit {
		t.Fatalf("first line %d bytes: %q\nrest: %q", len(first), first, rest)
	}
}

func proofPartyOff() proof.Party { return proof.Party{} }

func TestTheProxyAsksTheServerForApprovals(t *testing.T) {
	var gw *proxy.Gateway
	r := newRig(t, defaultFiles(), func(c *Config) { gw = c.Gateway })
	if gw.Approver != proxy.Approver(r.srv) {
		t.Fatal("the gateway's approver is not the control server")
	}
}
