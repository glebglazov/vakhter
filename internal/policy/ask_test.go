package policy

import (
	"reflect"
	"strings"
	"testing"
)

// askDoc gives the agent coding the ask given as YAML flow text, such as
// "{github/agent: 15m}".
func askDoc(t *testing.T, key, ask string) string {
	t.Helper()
	return edit(t, base, "grants: {github: agent}}", "grants: {github: agent}, "+key+": "+ask+"}")
}

// askPairs covers the ask rules of a grant. A new rule or a stricter mark
// takes a right away, so it applies at once; a dropped rule or a looser mark
// gives a right back, so it waits.
func askPairs(t *testing.T) []pair {
	rules := func(rules string) string { return askDoc(t, "ask", "{github/agent: {"+rules+"}}") }
	one := rules("POST /orgs/*/repos: command")
	two := rules("POST /orgs/*/repos: command, POST /graphql createRepository: reason 30m")
	whole := askDoc(t, "ask", "{github/agent: 15m}")
	return []pair{
		{name: "ask rules added", old: base, next: two, removes: true},
		{name: "ask rule added", old: one, next: two, removes: true},
		{name: "ask rule dropped", old: two, next: one, adds: true},
		{name: "ask rules dropped", old: two, next: base, adds: true},
		{name: "ask rule mark stricter", old: rules("POST /orgs/*/repos: 15m"), next: one, removes: true},
		{name: "ask rule mark looser", old: one, next: rules("POST /orgs/*/repos: 15m"), adds: true},
		{name: "ask rule changed", old: one, next: rules("POST /user/repos: command"), removes: true, adds: true},
		{name: "ask rules same", old: two, next: rules("POST /graphql createRepository: reason 30m, POST /orgs/*/repos: command")},
		// One file holds one form of an ask, so a grant that moves between
		// them keeps the ask it has until the owner approves the move.
		{name: "ask of the whole grant becomes ask rules", old: whole, next: two, adds: true},
		{name: "ask rules become an ask of the whole grant", old: two, next: whole, adds: true},
	}
}

func TestAnAskMapAsksWithAMarkForEachRule(t *testing.T) {
	p := parse(t, askDoc(t, "ask", "{github/agent: {POST /orgs/*/repos: command, POST /graphql createRepository: reason 30m}}"))
	c, _ := p.Caller("coding")
	id := SecretID{Tool: "github", Name: "agent"}
	if c.Grants[id].Approval.Needed() {
		t.Fatalf("a grant with ask rules asks before each call: %v", c.Grants[id].Approval)
	}
	var got []string
	for _, r := range c.Grants[id].AskRules {
		got = append(got, r.String())
	}
	want := []string{"POST /graphql createRepository: reason 30m", "POST /orgs/*/repos: command"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ask rules = %q, want %q", got, want)
	}
}

func TestApprovalsIsAnOldNameOfAskThatWarns(t *testing.T) {
	old := askDoc(t, "approvals", "{github/agent: reason 30m}")
	next := askDoc(t, "ask", "{github/agent: reason 30m}")
	if !Equal(parse(t, old), parse(t, next)) {
		t.Fatal("approvals and ask give two meanings")
	}
	if d := Deprecations(map[string][]byte{"p.yaml": []byte(old)}); len(d) != 1 || !strings.Contains(d[0], "policy p.yaml: caller coding: approvals is the old name of ask; rename it to ask") {
		t.Fatalf("deprecations of approvals = %q", d)
	}
	if d := Deprecations(map[string][]byte{"p.yaml": []byte(next)}); len(d) != 0 {
		t.Fatalf("ask is not deprecated: %q", d)
	}
	// What the gateway writes back uses the new name.
	files, err := Files(parse(t, old))
	if err != nil {
		t.Fatal(err)
	}
	if text := string(files["p.yaml"]); strings.Contains(text, "approvals") || !strings.Contains(text, "ask:") {
		t.Fatalf("Files writes:\n%s", text)
	}
}

func TestAnAskThatCannotBeReadIsAPolicyError(t *testing.T) {
	for _, c := range []struct{ doc, want string }{
		{edit(t, base, "grants: {github: agent}}", "grants: {github: agent}, ask: {github/agent: 15m}, approvals: {github/agent: 15m}}"),
			"caller coding: ask and approvals are one key with two names"},
		{askDoc(t, "approvals", "{github/agent: {POST /user/repos: command}}"), "cannot unmarshal"},
		{askDoc(t, "ask", "{github/agent: {}}"), "github/agent: the ask lists no rule"},
		{askDoc(t, "ask", "{github/agent: [POST /user/repos]}"), "an ask is a mark for the whole grant, such as 15m, or a map from rule to mark"},
		{askDoc(t, "ask", "{github/agent: {POST /user/repos: {x: y}}}"), "each rule of an ask maps to a mark"},
		{askDoc(t, "ask", "{github/agent: {POST /user/repos: soon}}"), `ask: github/agent: rule "POST /user/repos"`},
		{askDoc(t, "ask", "{github/agent: {post /user/repos: command}}"), "the method must be an HTTP method in capitals"},
		{askDoc(t, "ask", "{github/work: {POST /user/repos: command}}"), "ask: github/work is not a grant of this caller"},
		{askDoc(t, "approvals", "{github/work: 15m}"), "approvals: github/work is not a grant of this caller"},
		{edit(t, withAWS, "agent2: {kind: human, grants: {aws: tds}}", "agent2: {kind: human, grants: {aws: tds}, ask: {aws/tds: {POST /: command}}}"),
			"tool aws is of kind aws, and operation rules are for http tools only; give the whole grant a mark"},
	} {
		_, err := LoadFiles(map[string][]byte{"p.yaml": []byte(c.doc)})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s:\n got %v\nwant %q", c.doc[strings.Index(c.doc, "callers:"):], err, c.want)
		}
	}
}

func TestAStricterMarkLetsLessThrough(t *testing.T) {
	order := []string{"command", "reason 15m", "reason 1h", "reason", "15m", "1h", "session"}
	for i, s := range order {
		a, err := parseApproval(s)
		if err != nil {
			t.Fatal(err)
		}
		for j, o := range order {
			b, _ := parseApproval(o)
			if got := a.Stricter(b); got != (i < j) {
				t.Errorf("%s stricter than %s: got %v", s, o, got)
			}
		}
	}
}
