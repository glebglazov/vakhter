package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// denyPolicy gives the agents coding and metered the deny rules that stop
// them from making a GitHub repository, and gives gleb none.
var denyPolicy = strings.NewReplacer(
	"  coding:\n    kind: agent\n    grants: {github: agent}\n", `  coding:
    kind: agent
    grants: {github: agent}
    operations:
      github/agent:
        deny:
          - POST /orgs/*/repos
          - POST /user/repos
          - POST /graphql createRepository
`,
	"    approvals: {github/agent: 15m}\n", "    approvals: {github/agent: 15m}\n    operations: {github/agent: {deny: [POST /orgs/*/repos]}}\n",
).Replace(policyFile)

// bodyEcho answers with the body that it got, so a test sees that a checked
// body goes on whole.
func bodyEcho(w http.ResponseWriter, r *http.Request, seen *upstreamSeen) {
	seen.record(r.Header.Get("Authorization"))
	b, _ := io.ReadAll(r.Body)
	w.Write(b)
}

func (r *rig) call(t *testing.T, method, url, token, body string, header ...string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	req.Header.Set("Authorization", "token "+token)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestADenyRuleRefusesTheCallAndNothingGoesUpstream(t *testing.T) {
	r := newRigWith(t, denyPolicy, resolve(t), bodyEcho)
	coding := r.issue(t, "coding")
	for _, path := range []string{"/orgs/tripledotstudios/repos", "/orgs/TripleDotStudios/Repos/", "/user/repos", "//orgs/x/repos"} {
		resp, body := r.call(t, "POST", "https://api.github.com"+path, coding, `{"name":"new"}`)
		if resp.StatusCode != 403 || !strings.Contains(body, "deny rule POST /") {
			t.Fatalf("%s: %d %q", path, resp.StatusCode, body)
		}
	}
	if got := r.upstream.all(); len(got) != 0 {
		t.Fatalf("upstream got %q", got)
	}
	entries := readAudit(t, r.auditLog)
	if len(entries) != 4 || entries[0]["outcome"] != "refused" || entries[0]["caller"] != "coding" ||
		entries[0]["reason"] != "deny rule POST /orgs/*/repos" || entries[0]["status"] != float64(403) || entries[0]["path"] != "/orgs/tripledotstudios/repos" {
		t.Fatalf("audit %v", entries)
	}
}

func TestADenyRuleLetsOtherCallsOfTheGrantGo(t *testing.T) {
	r := newRigWith(t, denyPolicy, resolve(t), bodyEcho)
	coding := r.issue(t, "coding")
	for _, c := range []struct{ method, path string }{
		{"GET", "/orgs/tripledotstudios/repos"},
		{"POST", "/repos/o/r/pulls"},
		{"POST", "/orgs/tripledotstudios/repos/extra"},
	} {
		resp, body := r.call(t, c.method, "https://api.github.com"+c.path, coding, `{"title":"x"}`)
		if resp.StatusCode != 200 || body != `{"title":"x"}` {
			t.Fatalf("%s %s: %d %q", c.method, c.path, resp.StatusCode, body)
		}
	}
	// The rules are coding's; gleb holds another grant with none.
	if resp, _ := r.call(t, "POST", "https://api.github.com/orgs/tripledotstudios/repos", r.token, `{}`); resp.StatusCode != 200 {
		t.Fatalf("gleb: %d", resp.StatusCode)
	}
	if got := r.upstream.all(); len(got) != 4 || got[0] != "token "+agentSecret {
		t.Fatalf("upstream got %q", got)
	}
}

func TestAGraphQLDenyRuleReadsTheDocument(t *testing.T) {
	r := newRigWith(t, denyPolicy, resolve(t), bodyEcho)
	coding := r.issue(t, "coding")
	refused := map[string]string{
		"mutation":         `{"query":"mutation { createRepository(input: {name: \"x\", visibility: PRIVATE}) { repository { id } } }"}`,
		"alias":            `{"query":"mutation { r: createRepository(input: {}) { clientMutationId } }"}`,
		"fragment":         `{"query":"mutation { ...F } fragment F on Mutation { createRepository(input: {}) { clientMutationId } }"}`,
		"escaped in JSON":  `{"query":"mutation { \u0063reateRepository(input: {}) { clientMutationId } }"}`,
		"query twice":      `{"query":"query { viewer { login } }","query":"mutation { createRepository(input: {}) { clientMutationId } }"}`,
		"batch":            `[{"query":"query { viewer { login } }"},{"query":"mutation { createRepository(input: {}) { clientMutationId } }"}]`,
		"not JSON":         `mutation { createRepository(input: {}) { clientMutationId } }`,
		"string not ended": `{"query":"mutation { a(b: \"c) }"}`,
	}
	for name, body := range refused {
		resp, got := r.call(t, "POST", "https://api.github.com/graphql", coding, body)
		if resp.StatusCode != 403 || !strings.Contains(got, "deny rule POST /graphql createRepository") {
			t.Fatalf("%s: %d %q", name, resp.StatusCode, got)
		}
	}
	if resp, got := r.call(t, "POST", "https://api.github.com/graphql", coding, `{"query":"mutation{createRepository}"}`, "Content-Encoding", "gzip"); resp.StatusCode != 403 || !strings.Contains(got, "encoded") {
		t.Fatalf("gzip: %d %q", resp.StatusCode, got)
	}
	if resp, got := r.call(t, "POST", "https://api.github.com/graphql", coding, `{"query":"`+strings.Repeat("a", maxCheckedBody)+`"}`); resp.StatusCode != 403 || !strings.Contains(got, "too large") {
		t.Fatalf("large: %d %q", resp.StatusCode, got[:min(len(got), 200)])
	}
	passed := []string{
		`{"query":"query { viewer { login } }"}`,
		`{"query":"mutation { createIssue(input: {repositoryId: \"R\", title: \"createRepository is a word here\"}) { issue { id } } }"}`,
		`{"query":"# createRepository in a comment\nquery { viewer { login } }","variables":{"query":"createRepository"}}`,
		`{"query":"query { a(b: \"\"\"createRepository \\\"\"\" here\"\"\") }"}`,
	}
	for _, body := range passed {
		resp, got := r.call(t, "POST", "https://api.github.com/graphql", coding, body)
		if resp.StatusCode != 200 || got != body {
			t.Fatalf("%s: %d %q", body, resp.StatusCode, got)
		}
	}
	if got := r.upstream.all(); len(got) != len(passed) {
		t.Fatalf("upstream got %d calls, want %d", len(got), len(passed))
	}
}

func TestADeniedCallDoesNotAskForAnApproval(t *testing.T) {
	r := newRigWith(t, denyPolicy, resolve(t), bodyEcho)
	asked := &fakeApprover{}
	r.gw.Approver = asked
	resp, body := r.call(t, "POST", "https://api.github.com/orgs/o/repos", r.issue(t, "metered"), `{}`)
	if resp.StatusCode != 403 || !strings.Contains(body, "deny rule") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if len(asked.seen) != 0 {
		t.Fatalf("the phone was asked %d times", len(asked.seen))
	}
}
