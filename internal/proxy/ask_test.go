package proxy

import (
	"errors"
	"strings"
	"testing"
)

// askPolicy gives coding the ask rules that hold the making of a GitHub
// repository for the phone, and a deny rule for the transfer of one.
var askPolicy = strings.NewReplacer(
	"  coding:\n    kind: agent\n    grants: {github: agent}\n", `  coding:
    kind: agent
    grants: {github: agent}
    ask:
      github/agent:
        POST /orgs/*/repos: command
        POST /repos/*/*/forks: 15m
        POST /graphql createRepository: command
        POST /*/*/*/*: reason
    deny:
      github/agent:
        - POST /repos/*/*/transfer
`,
).Replace(policyFile)

func TestAnAskRuleAsksBeforeItsCallsAndLetsTheRestGo(t *testing.T) {
	r := newRigWith(t, askPolicy, resolve(t), bodyEcho)
	ap := &fakeApprover{}
	r.gw.Approver = ap
	coding := r.issue(t, "coding")
	if resp, body := r.call(t, "POST", "https://api.github.com/orgs/tripledotstudios/repos", coding, `{"name":"x"}`); resp.StatusCode != 200 || body != `{"name":"x"}` {
		t.Fatalf("POST /orgs/x/repos: %d %q", resp.StatusCode, body)
	}
	if len(ap.seen) != 1 || ap.seen[0].Rule != "POST /orgs/*/repos" || ap.seen[0].Approval.String() != "command" || ap.seen[0].Secret.String() != "github/agent" {
		t.Fatalf("asked %+v", ap.seen)
	}
	for _, c := range []struct{ method, path string }{{"GET", "/orgs/tripledotstudios/repos"}, {"POST", "/repos/o/r/issues/1/comments"}} {
		if resp, _ := r.call(t, c.method, "https://api.github.com"+c.path, coding, `{}`); resp.StatusCode != 200 {
			t.Fatalf("%s %s: %d", c.method, c.path, resp.StatusCode)
		}
	}
	if len(ap.seen) != 1 {
		t.Fatalf("calls that no rule names asked: %+v", ap.seen[1:])
	}
	entries := readAudit(t, r.auditLog)
	if entries[0]["reason"] != "approval on use for ask rule POST /orgs/*/repos" || entries[1]["reason"] != nil {
		t.Fatalf("audit %v", entries)
	}
}

func TestOfTwoMatchingAskRulesTheStricterMarkAsks(t *testing.T) {
	r := newRigWith(t, askPolicy, resolve(t), bodyEcho)
	ap := &fakeApprover{}
	r.gw.Approver = ap
	// POST /repos/o/r/forks matches the forks rule (15m) and POST /*/*/*/*
	// (reason): the reason mark lets through less.
	if resp, _ := r.call(t, "POST", "https://api.github.com/repos/o/r/forks", r.issue(t, "coding"), `{}`); resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
	if len(ap.seen) != 1 || ap.seen[0].Rule != "POST /*/*/*/*" {
		t.Fatalf("asked %+v", ap.seen)
	}
}

func TestAnAskRuleRefusesTheCallUntilTheOwnerApproves(t *testing.T) {
	r := newRigWith(t, askPolicy, resolve(t), bodyEcho)
	r.gw.Approver = &fakeApprover{err: ErrWaiting}
	resp, body := r.call(t, "POST", "https://api.github.com/orgs/o/repos", r.issue(t, "coding"), `{}`)
	if resp.StatusCode != 403 || !strings.Contains(body, "github/agent (ask rule POST /orgs/*/repos) needs an approval, and nobody gave it in time. The request ends with this command.") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if got := r.upstream.all(); len(got) != 0 {
		t.Fatalf("upstream got %q", got)
	}
}

func TestADenyRuleWinsOverAnAskRule(t *testing.T) {
	r := newRigWith(t, askPolicy, resolve(t), bodyEcho)
	ap := &fakeApprover{}
	r.gw.Approver = ap
	// POST /repos/o/r/transfer matches the deny rule and POST /*/*/*/*.
	resp, body := r.call(t, "POST", "https://api.github.com/repos/o/r/transfer", r.issue(t, "coding"), `{}`)
	if resp.StatusCode != 403 || !strings.Contains(body, "deny rule POST /repos/*/*/transfer") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if len(ap.seen) != 0 {
		t.Fatalf("a denied call asked the phone: %+v", ap.seen)
	}
	if e := readAudit(t, r.auditLog)[0]; e["outcome"] != "refused" {
		t.Fatalf("audit %v", e)
	}
}

func TestAGraphQLAskRuleAsksAlsoWhenTheBodyCannotBeRead(t *testing.T) {
	r := newRigWith(t, askPolicy, resolve(t), bodyEcho)
	ap := &fakeApprover{}
	r.gw.Approver = ap
	coding := r.issue(t, "coding")
	create := `{"query":"mutation { createRepository(input: {}) { clientMutationId } }"}`
	if resp, body := r.call(t, "POST", "https://api.github.com/graphql", coding, create); resp.StatusCode != 200 || body != create {
		t.Fatalf("create: %d %q", resp.StatusCode, body)
	}
	if resp, _ := r.call(t, "POST", "https://api.github.com/graphql", coding, `not json`); resp.StatusCode != 200 {
		t.Fatalf("not JSON: %d", resp.StatusCode)
	}
	if resp, _ := r.call(t, "POST", "https://api.github.com/graphql", coding, `{"query":"mutation{createRepository}"}`, "Content-Encoding", "gzip"); resp.StatusCode != 200 {
		t.Fatalf("gzip: %d", resp.StatusCode)
	}
	if len(ap.seen) != 3 {
		t.Fatalf("asked %d times, want 3", len(ap.seen))
	}
	for _, s := range ap.seen {
		if s.Rule != "POST /graphql createRepository" {
			t.Fatalf("asked for %q", s.Rule)
		}
	}
	query := `{"query":"query { viewer { login } }"}`
	if resp, body := r.call(t, "POST", "https://api.github.com/graphql", coding, query); resp.StatusCode != 200 || body != query {
		t.Fatalf("query: %d %q", resp.StatusCode, body)
	}
	if len(ap.seen) != 3 {
		t.Fatal("a query with no createRepository asked")
	}
}

func TestAWholeGrantAskStillAsksBeforeEachCall(t *testing.T) {
	r := newRigWith(t, askPolicy, resolve(t), bodyEcho)
	ap := &fakeApprover{err: errors.New("no")}
	r.gw.Approver = ap
	resp, body := r.call(t, "GET", "https://api.github.com/user", r.issue(t, "metered"), "")
	if resp.StatusCode != 403 || !strings.Contains(body, "vakhter: github/agent needs your approval") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if len(ap.seen) != 1 || ap.seen[0].Rule != "" || ap.seen[0].Approval.String() != "15m" {
		t.Fatalf("asked %+v", ap.seen)
	}
}
