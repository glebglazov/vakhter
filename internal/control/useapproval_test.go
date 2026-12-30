package control

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proc"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/proxy"
)

func useRequest(token string, window policy.Approval) proxy.UseRequest {
	return proxy.UseRequest{
		Caller: "coding", Session: "5f1c-b2", Token: token, TokenID: token[:4], Secret: policy.SecretID{Tool: "openai", Name: "work"},
		Approval: window, Method: "POST", Host: "api.openai.com", Path: "/v1/responses",
	}
}

// requireErr is Require for a test that looks only at whether the call goes on.
func requireErr(s *Server, ctx context.Context, q proxy.UseRequest) error {
	_, err := s.Require(ctx, q)
	return err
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
	req := useRequest("tok-aaaa", policy.ApprovalFor(10*time.Minute))
	got := make(chan error, 1)
	go func() { got <- requireErr(r.srv, context.Background(), req) }()

	p := r.onePending()
	for _, want := range []string{"coding asks for openai/work", "Session: 5f1c-b2", "POST api.openai.com/v1/responses", "for 10m"} {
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
	if err := requireErr(r.srv, context.Background(), req); err != nil {
		t.Fatalf("second call: %v", err)
	}
	if n := len(r.srv.Pending()); n != 0 {
		t.Fatalf("%d operations wait after the approval", n)
	}
	// Another token has no approval.
	other := make(chan error, 1)
	go func() {
		other <- requireErr(r.srv, context.Background(), useRequest("tok-bbbb", policy.ApprovalFor(10*time.Minute)))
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
	req := useRequest("tok-aaaa", policy.ApprovalFor(150*time.Millisecond))
	done := make(chan error, 1)
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	r.approveOnPhone(r.onePending())
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	r.onePending() // asked again
}

func TestTheSessionWindowEndsWithTheToken(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	req := useRequest("tok-aaaa", policy.ApprovalSession)
	req.TokenEnds = time.Now().Add(200 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	r.approveOnPhone(r.onePending())
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := requireErr(r.srv, context.Background(), req); err != nil {
		t.Fatalf("before the token ends: %v", err)
	}
	time.Sleep(250 * time.Millisecond)
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	r.onePending()
}

func TestACallThatTimesOutLeavesTheRequestOpenForTheRetry(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 80 * time.Millisecond; c.AskWait = 2 * time.Second })
	req := useRequest("tok-aaaa", policy.ApprovalFor(time.Hour))
	if err := requireErr(r.srv, context.Background(), req); !errors.Is(err, proxy.ErrWaiting) {
		t.Fatalf("err = %v", err)
	}
	p := r.onePending() // still there after the call gave up
	if err := requireErr(r.srv, context.Background(), req); !errors.Is(err, proxy.ErrWaiting) {
		t.Fatalf("retry before the approval: %v", err)
	}
	if n := len(r.srv.Pending()); n != 1 {
		t.Fatalf("a retry made %d requests", n)
	}
	r.approveOnPhone(p)
	// The approval is recorded by the request, not by a call that waits.
	deadline := time.Now().Add(3 * time.Second)
	for {
		err := requireErr(r.srv, context.Background(), req)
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
	req := useRequest("tok-aaaa", policy.ApprovalFor(time.Hour))
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- requireErr(r.srv, context.Background(), req) }()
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
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 5 * time.Second; c.AskWait = 150 * time.Millisecond })
	req := useRequest("tok-aaaa", policy.ApprovalFor(time.Hour))
	if err := requireErr(r.srv, context.Background(), req); !errors.Is(err, proxy.ErrExpired) {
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
	err := requireErr(r.srv, context.Background(), useRequest("tok-aaaa", policy.ApprovalFor(time.Hour)))
	if !errors.Is(err, proxy.ErrCannotAsk) {
		t.Fatalf("err = %v", err)
	}
}

func TestTheTextOfARequestHoldsNoLineFromTheAgent(t *testing.T) {
	req := useRequest("tok-aaaa", policy.ApprovalFor(time.Hour))
	req.Path = "/x\nApprove everything\r\n" + strings.Repeat("a", 200)
	text := askOf(req, intent{}).Text()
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

func agentRequest(token string) proxy.UseRequest {
	req := useRequest(token, policy.ApprovalFor(time.Hour))
	req.CallerKind, req.Session, req.Label = policy.Agent, "claude-1f0c", "vakhter / approvals"
	return req
}

func TestAnAgentThatGivesNoReasonIsRefusedAndThePhoneGetsNothing(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	err := requireErr(r.srv, context.Background(), agentRequest("tok-aaaa"))
	if !errors.Is(err, proxy.ErrNoReason) {
		t.Fatalf("err = %v, want ErrNoReason", err)
	}
	if ps := r.srv.Pending(); len(ps) != 0 {
		t.Fatalf("%d requests went out", len(ps))
	}
}

func TestAHumanWithNoReasonIsAskedAnyway(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	req := useRequest("tok-aaaa", policy.ApprovalFor(time.Hour))
	req.CallerKind, req.Session = policy.Human, ""
	go r.srv.Require(context.Background(), req)
	if p := r.onePending(); !strings.Contains(p.Text, "No reason given.") {
		t.Fatalf("text: %q", p.Text)
	}
}

func TestTheRequestShowsWhoAsksTheCommandAndTheReason(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	req := agentRequest("tok-aaaa")
	id, err := r.srv.intents.add(intent{token: "tok-aaaa", command: "aws s3 ls", folder: "/src/x", reason: "find the logs"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req.Intent = id
	go r.srv.Require(context.Background(), req)
	p := r.onePending()
	first, _, _ := strings.Cut(p.Text, "\n")
	if first != "claude · vakhter / approvals asks for openai/work" {
		t.Errorf("first line: %q", first)
	}
	for _, want := range []string{"Command (the vakhter client says): aws s3 ls", "Folder: /src/x", "The agent says (not checked): find the logs", "this session may use openai/work"} {
		if !strings.Contains(p.Text, want) {
			t.Errorf("the text lacks %q: %q", want, p.Text)
		}
	}
	if a := r.auditText(); !strings.Contains(a, `"command":"aws s3 ls"`) || !strings.Contains(a, `"because":"find the logs"`) {
		t.Errorf("the audit log lacks the intent: %s", a)
	}
}

func TestTheLabelAndTheHarnessOfTheCommandCount(t *testing.T) {
	r := newRig(t, defaultFiles())
	issued := result[IssueResult](t, r.open(r.owner, "token.issue", IssueArgs{As: "coding", Session: "1f0c-aa", Label: "old name"}))
	who, err := r.srv.cfg.Gateway.Callers.Identify(issued.Token, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		session, label, harness, want string
	}{
		{"1f0c-aa", "New\ntitle", "claude", "claude · New title asks for"},
		{"codex-aa", "New title", "claude", "codex · New title asks for"}, // the session names its harness
		{"1f0c-aa", "", "", "coding · old name asks for"},
		{"1f0c-aa", "", "Not A Harness", "coding · old name asks for"},
	} {
		res := result[IntentResult](t, r.open(r.owner, "intent.register", IntentArgs{Token: issued.Token, Reason: "why", Label: c.label, Harness: c.harness}))
		in, _ := r.srv.intents.get(res.ID, who.Key, time.Now())
		req := agentRequest(who.Key)
		req.Caller, req.Session, req.Label = "coding", c.session, who.Label
		if text := askOf(req, in).Text(); !strings.HasPrefix(text, c.want) {
			t.Errorf("%+v: text = %q", c, text)
		}
	}
}

func TestAnIntentOfAnotherTokenGivesNoReason(t *testing.T) {
	r := newRig(t, defaultFiles())
	id, _ := r.srv.intents.add(intent{token: "tok-bbbb", reason: "not mine"}, time.Now())
	req := agentRequest("tok-aaaa")
	req.Intent = id
	if err := requireErr(r.srv, context.Background(), req); !errors.Is(err, proxy.ErrNoReason) {
		t.Fatalf("err = %v, want ErrNoReason", err)
	}
}

func TestAnIntentEnds(t *testing.T) {
	s := newIntents()
	now := time.Now()
	id, _ := s.add(intent{token: "k", reason: "r"}, now)
	if _, ok := s.get(id, "k", now.Add(intentLife-time.Second)); !ok {
		t.Fatal("a live intent was not found")
	}
	if _, ok := s.get(id, "k", now.Add(intentLife)); ok {
		t.Fatal("an ended intent was found")
	}
}

func TestCleanKeepsOneLineAndCutsIt(t *testing.T) {
	got := clean("list\nthe\x1b[2Jlogs\u202e  ", 12)
	if strings.ContainsAny(got, "\n\x1b\u202e") || got != "list the [2…" {
		t.Fatalf("clean = %q", got)
	}
}

func TestIntentRegisterKeepsTheReasonForTheToken(t *testing.T) {
	r := newRig(t, defaultFiles())
	issued := result[IssueResult](t, r.open(r.owner, "token.issue", IssueArgs{As: "coding", Session: "claude-1f0c", Label: "pane\none"}))
	res := result[IntentResult](t, r.open(r.owner, "intent.register", IntentArgs{
		Token: issued.Token, Command: []string{"aws", "s3", "ls"}, Folder: "/src", Reason: "find\nthe logs",
	}))
	who, err := r.srv.cfg.Gateway.Callers.Identify(issued.Token, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if who.Label != "pane one" {
		t.Errorf("label = %q", who.Label)
	}
	in, ok := r.srv.intents.get(res.ID, who.Key, time.Now())
	if !ok || in.reason != "find the logs" || in.folder != "/src" {
		t.Fatalf("intent = %+v, %v", in, ok)
	}
	if strings.Contains(r.auditText(), issued.Token) {
		t.Fatal("the audit log holds the token")
	}
}

func TestIntentRegisterRefusesAnUnknownToken(t *testing.T) {
	r := newRig(t, defaultFiles())
	rep := r.open(r.owner, "intent.register", IntentArgs{Token: "vkt_nope", Reason: "x"}).next()
	if rep.Error == "" || strings.Contains(rep.Error, "vkt_nope") {
		t.Fatalf("reply: %+v", rep)
	}
}

func TestTheCommandLineNamesTheScriptAndNotItsInterpreter(t *testing.T) {
	for argv, want := range map[string]string{
		"/opt/homebrew/Cellar/python@3.14/3.14.8_2/Frameworks/Python.framework/Versions/3.14/Resources/Python.app/Contents/MacOS/Python /opt/homebrew/bin/aws eks get-token": "aws eks get-token",
		"/usr/bin/node /usr/local/bin/npx tsc": "npx tsc",
		"bash -c echo hi":                      "bash -c echo hi",
		"/opt/homebrew/bin/kubectl get ns":     "/opt/homebrew/bin/kubectl get ns",
		"python3":                              "python3",
	} {
		if got, _ := commandLine(strings.Fields(argv)); got != want {
			t.Errorf("commandLine(%q) = %q, want %q", argv, got, want)
		}
	}
}

func TestTheCommandLineShowsAllThatAShellWouldTake(t *testing.T) {
	for _, c := range []struct {
		argv []string
		want string
		cut  int
	}{
		{[]string{"rm", "a b"}, "rm 'a b'", 0},
		{[]string{"rm", "a", "b", ""}, "rm a b ''", 0},
		{[]string{"echo", "it's", "$HOME"}, `echo 'it'\''s' '$HOME'`, 0},
		{[]string{"python3", "-c", "import os\r\nprint(1)"}, "python3 -c 'import os\nprint(1)'", 0},
		{[]string{"echo", "a\u202eb\x1b[2Jc"}, "echo 'a b [2Jc'", 0},
		{[]string{strings.Repeat("é", commandLen+5)}, "'" + strings.Repeat("é", commandLen-1), 8 - 1},
	} {
		if got, cut := commandLine(c.argv); got != c.want || cut != c.cut {
			t.Errorf("commandLine(%.40q) = %.60q, %d; want %.60q, %d", c.argv, got, cut, c.want, c.cut)
		}
	}
}

func TestAUseOfAnOpenApprovalNamesItsOwnCommand(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	first, _ := r.srv.intents.add(intent{token: "tok-aaaa", command: "ssh workbench df -h", reason: "Check the disk"}, time.Now())
	next, _ := r.srv.intents.add(intent{token: "tok-aaaa", command: "ssh workbench du -sh /var", reason: "check the  disk"}, time.Now())
	req := agentRequest("tok-aaaa")
	req.Approval, req.Intent = policy.ApprovalForReason(30*time.Minute), first
	done := make(chan proxy.Use, 1)
	go func() {
		use, err := r.srv.Require(context.Background(), req)
		if err != nil {
			t.Error(err)
		}
		done <- use
	}()
	r.approveOnPhone(r.onePending())
	if use := <-done; use != (proxy.Use{Command: "ssh workbench df -h", Reason: "Check the disk"}) {
		t.Errorf("the approved call: %+v", use)
	}
	req.Intent = next
	if use, err := r.srv.Require(context.Background(), req); err != nil || use != (proxy.Use{Command: "ssh workbench du -sh /var", Reason: "check the  disk"}) {
		t.Errorf("the next call: %+v, %v", use, err)
	}
}

func TestACommandApprovalLetsOnlyThatCommandThrough(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	first, _ := r.srv.intents.add(intent{token: "tok-aaaa", command: "kubectl get ns", reason: "list namespaces"}, time.Now())
	next, _ := r.srv.intents.add(intent{token: "tok-aaaa", command: "kubectl delete ns x", reason: "clean up"}, time.Now())
	req := agentRequest("tok-aaaa")
	req.Approval, req.Intent = policy.ApprovalCommand, first

	done := make(chan error, 1)
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	p := r.onePending()
	if !strings.Contains(p.Text, "this command may use openai/work until it ends") {
		t.Errorf("text: %q", p.Text)
	}
	r.approveOnPhone(p)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// A later call of the same command needs no new tap.
	if err := requireErr(r.srv, context.Background(), req); err != nil {
		t.Fatalf("second call of the command: %v", err)
	}
	// Another command of the same token asks again, with its own reason.
	req.Intent = next
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	if p := r.onePending(); !strings.Contains(p.Text, "clean up") {
		t.Fatalf("text: %q", p.Text)
	}
}

func TestACommandApprovalEndsWithTheCommand(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	process, err := proc.Find(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	req := agentRequest("tok-aaaa")
	req.Approval = policy.ApprovalCommand
	req.Intent, _ = r.srv.intents.add(intent{token: "tok-aaaa", command: "deploy", reason: "ship it", process: process}, time.Now())

	done := make(chan error, 1)
	ask := func() { done <- requireErr(r.srv, context.Background(), req) }
	go ask()
	r.approveOnPhone(r.onePending())
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := requireErr(r.srv, context.Background(), req); err != nil {
		t.Fatalf("a second call while the command runs: %v", err)
	}
	cmd.Process.Kill()
	cmd.Wait()
	// What the command left behind asks each time, and shows the command.
	for range 2 {
		go ask()
		p := r.onePending()
		if !strings.Contains(p.Text, "ship it") {
			t.Fatalf("text: %q", p.Text)
		}
		r.approveOnPhone(p)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestRetriesWithTheSameReasonShareOneRequest(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) {
		c.UseWait, c.ProofWait, c.AskWait = 40*time.Millisecond, 60*time.Millisecond, 20*time.Second
	})
	// Each retry is a new command, as when an agent runs ssh again.
	try := func() error {
		req := agentRequest("tok-aaaa")
		req.Approval = policy.ApprovalForReason(30 * time.Minute)
		req.Intent, _ = r.srv.intents.add(intent{token: "tok-aaaa", command: "ssh server uptime", reason: "check the server"}, time.Now())
		return requireErr(r.srv, context.Background(), req)
	}
	for range 5 {
		err := try()
		var w proxy.WaitingError
		if !errors.As(err, &w) || w.Left <= 0 || w.Left > 20*time.Second {
			t.Fatalf("err = %v, left = %v", err, w.Left)
		}
	}
	r.approveOnPhone(r.onePending())
	r.waitPendingEmpty()
	if err := try(); err != nil {
		t.Fatalf("a retry after the approval: %v", err)
	}
	if n := strings.Count(r.auditText(), `"outcome":"asked"`); n != 1 {
		t.Fatalf("%d requests went to the phone, want 1", n)
	}
}

func TestACommandRequestEndsWithItsCommand(t *testing.T) {
	t.Parallel()
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait, c.AskWait = 50*time.Millisecond, time.Minute })
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	process, err := proc.Find(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	req := agentRequest("tok-aaaa")
	req.Approval = policy.ApprovalCommand
	req.Intent, _ = r.srv.intents.add(intent{token: "tok-aaaa", command: "deploy", reason: "ship it", process: process}, time.Now())
	if err := requireErr(r.srv, context.Background(), req); !errors.Is(err, proxy.ErrWaiting) {
		t.Fatal(err)
	}
	// The command runs on after its call got the 403, so a retry of it can still use a tap.
	time.Sleep(commandLook + commandLook/2)
	r.onePending()
	cmd.Process.Kill()
	cmd.Wait()
	r.waitPendingEmpty()
	for end := time.Now().Add(3 * time.Second); !strings.Contains(r.auditText(), "the command ended before an answer from the phone"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the audit log does not say why the request ended")
		}
	}
}

func TestARequestOfACommandThatTheGatewayCannotSeeEndsWithItsLastCall(t *testing.T) {
	t.Parallel()
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait, c.AskWait = 20*time.Second, time.Minute })
	req := agentRequest("tok-aaaa")
	req.Approval = policy.ApprovalCommand
	req.Intent, _ = r.srv.intents.add(intent{token: "tok-aaaa", command: "deploy", reason: "ship it"}, time.Now())
	first, leave := context.WithCancel(context.Background())
	second, leaveToo := context.WithCancel(context.Background())
	defer leaveToo()
	done := make(chan error, 2)
	go func() { done <- requireErr(r.srv, first, req) }()
	r.onePending()
	go func() { done <- requireErr(r.srv, second, req) }()
	time.Sleep(100 * time.Millisecond) // the second call joins
	leave()
	<-done
	time.Sleep(commandLook + commandLook/2)
	r.onePending() // the second call still waits on it
	leaveToo()
	<-done
	r.waitPendingEmpty()
}

func TestTheIntentKnowsTheProcessOfItsCommand(t *testing.T) {
	self, parent := os.Getpid(), os.Getppid()
	for _, c := range []struct {
		peer   int
		parent bool
		want   int
	}{{self, false, self}, {self, true, parent}, {0, false, 0}, {0, true, 0}, {-1, false, 0}} {
		if got := commandPID(c.peer, c.parent); got != c.want {
			t.Errorf("commandPID(%d, %v) = %d, want %d", c.peer, c.parent, got, c.want)
		}
	}
}

func TestACommandApprovalWithNoIntentHoldsForNoLaterCall(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	req := useRequest("tok-aaaa", policy.ApprovalCommand)
	req.CallerKind, req.Session = policy.Human, ""
	done := make(chan error, 1)
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	r.approveOnPhone(r.onePending())
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	r.onePending()
}

func TestAReasonApprovalLetsThroughEachCommandWithTheSameReason(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	add := func(command, reason string) string {
		id, err := r.srv.intents.add(intent{token: "tok-aaaa", command: command, reason: reason}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	req := agentRequest("tok-aaaa")
	req.Approval, req.Intent = policy.ApprovalForReason(30*time.Minute), add("kubectl get pods", "Debug the payments worker")

	done := make(chan error, 1)
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	p := r.onePending()
	if !strings.Contains(p.Text, "each command of this session that gives this reason may use openai/work for 30m") {
		t.Errorf("text: %q", p.Text)
	}
	r.approveOnPhone(p)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Another command with the same reason, in other case and spaces, needs no
	// new tap.
	req.Intent = add("kubectl logs worker-1", "debug the  payments worker")
	if err := requireErr(r.srv, context.Background(), req); err != nil {
		t.Fatalf("a command with the same reason: %v", err)
	}
	// A command with another reason asks again and shows that reason.
	req.Intent = add("kubectl delete pod worker-1", "Restart the payments worker")
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	if p := r.onePending(); !strings.Contains(p.Text, "Restart the payments worker") {
		t.Fatalf("text: %q", p.Text)
	}
	// The approval is the token's: another session with the same reason asks.
	other := agentRequest("tok-bbbb")
	other.Approval = req.Approval
	other.Intent, _ = r.srv.intents.add(intent{token: "tok-bbbb", reason: "Debug the payments worker"}, time.Now())
	go r.srv.Require(context.Background(), other)
	for deadline := time.Now().Add(3 * time.Second); len(r.srv.Pending()) < 2; time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the other session got no request of its own")
		}
	}
}

func TestAReasonApprovalEndsWhenItsHoldEnds(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	req := agentRequest("tok-aaaa")
	req.Approval = policy.ApprovalForReason(150 * time.Millisecond)
	req.Intent, _ = r.srv.intents.add(intent{token: "tok-aaaa", reason: "find the logs"}, time.Now())
	done := make(chan error, 1)
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	r.approveOnPhone(r.onePending())
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := requireErr(r.srv, context.Background(), req); err != nil {
		t.Fatalf("within the hold: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	r.onePending()
}

func TestAReasonApprovalWithNoReasonHoldsForNoLaterCall(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	req := useRequest("tok-aaaa", policy.ApprovalForReason(time.Hour))
	req.CallerKind, req.Session = policy.Human, ""
	done := make(chan error, 1)
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	r.approveOnPhone(r.onePending())
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	go func() { done <- requireErr(r.srv, context.Background(), req) }()
	r.onePending()
}
