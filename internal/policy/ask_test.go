package policy

import (
	"reflect"
	"strings"
	"testing"
)

// ruleDoc gives the agent coding the rule given for its secret, such as "15m".
func ruleDoc(t *testing.T, rule string) string {
	t.Helper()
	return edit(t, base, "grants: {github/agent: free}}", "grants: {github/agent: "+rule+"}}")
}

// askPairs covers the ask rules of a grant. A new rule or a stricter mark
// takes a right away, so it applies at once; a dropped rule or a looser mark
// gives a right back, so it waits.
func askPairs(t *testing.T) []pair {
	rules := func(rules string) string { return ruleDoc(t, "{default: free, "+rules+"}") }
	one := rules("POST /orgs/*/repos: command")
	two := rules("POST /orgs/*/repos: command, POST /graphql createRepository: reason 30m")
	whole := ruleDoc(t, "15m")
	return []pair{
		{name: "ask rules added", old: base, next: two, removes: true},
		{name: "ask rule added", old: one, next: two, removes: true},
		{name: "ask rule dropped", old: two, next: one, adds: true},
		{name: "ask rules dropped", old: two, next: base, adds: true},
		{name: "ask rule mark stricter", old: rules("POST /orgs/*/repos: 15m"), next: one, removes: true},
		{name: "ask rule mark looser", old: one, next: rules("POST /orgs/*/repos: 15m"), adds: true},
		{name: "ask rule changed", old: one, next: rules("POST /user/repos: command"), removes: true, adds: true},
		{name: "ask rules same", old: two, next: rules("POST /graphql createRepository: reason 30m, POST /orgs/*/repos: command")},
		// A grant has a mark for every call or marks for some, so one that moves
		// between them keeps the ask it has until the owner approves the move.
		{name: "ask of the whole grant becomes ask rules", old: whole, next: two, adds: true},
		{name: "ask rules become an ask of the whole grant", old: two, next: whole, adds: true},
	}
}

func TestAnAskMapAsksWithAMarkForEachRule(t *testing.T) {
	p := parse(t, ruleDoc(t, "{default: free, POST /orgs/*/repos: command, POST /graphql createRepository: reason 30m}"))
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

func TestAGrantThatCannotBeReadIsAPolicyError(t *testing.T) {
	coding := func(rest string) string {
		return edit(t, base, "grants: {github/agent: free}}", rest+"}")
	}
	for _, c := range []struct{ doc, want string }{
		{ruleDoc(t, ""), "grants: github/agent: has no rule: write free"},
		{ruleDoc(t, "~"), "github/agent: has no rule"},
		{ruleDoc(t, `""`), "github/agent: has no rule"},
		{ruleDoc(t, "none"), `"none" must be command, reason, reason with a positive duration such as reason 30m, session, or a positive duration such as 15m, or free`},
		{ruleDoc(t, "deny"), "deny is for a rule only"},
		{ruleDoc(t, "[POST /user/repos]"), "the rule must be free, a mark such as 15m, or a map"},
		{ruleDoc(t, "{}"), "github/agent: has no default"},
		{ruleDoc(t, "{POST /user/repos: command}"), "github/agent: has no default"},
		{ruleDoc(t, "{default: , POST /user/repos: command}"), "github/agent: default: has no rule"},
		{ruleDoc(t, "{default: deny, POST /user/repos: command}"), "github/agent: default: deny is for a rule only"},
		{ruleDoc(t, "{default: free, default: 15m}"), "default is listed twice"},
		{ruleDoc(t, "{default: 15m, POST /user/repos: command}"), `default is 15m and rule "POST /user/repos" has a mark too: with a mark on a rule, default must be free`},
		{ruleDoc(t, "{default: free, POST /user/repos: free}"), `rule "POST /user/repos" cannot be free`},
		{ruleDoc(t, "{default: free, POST /user/repos: }"), `rule "POST /user/repos": "" must be command`},
		{ruleDoc(t, "{default: free, POST /user/repos: soon}"), `such as 15m, or deny`},
		{ruleDoc(t, "{default: free, POST /user/repos: {x: y}}"), `"POST /user/repos" must have a mark such as command, or deny`},
		{ruleDoc(t, "{default: free, post /user/repos: command}"), "the method must be an HTTP method in capitals"},
		{coding("grants: {github/agent: free, github/agent: 15m}"), "github/agent is listed twice"},
		{coding("grants: {github/agent: free, github: agent}"), `"github" is not a secret: write tool/secret`},
		{coding("grants: {github: agent}"), `"github" is not a secret: write tool/secret`},
		{coding("grants: [github/agent]"), "grants: must be a map from TOOL/SECRET to its rule"},
		{coding("grants: {github/agent: free}, ask: {github/agent: 15m}"), "field ask not found"},
		{coding("grants: {github/agent: free}, deny: {}"), "field deny not found"},
		{edit(t, withAWS, "aws/tds: free", "aws/tds: {default: free, POST /: command}"), "tool aws is of kind aws, and rules are for http tools only; give the secret one mark, such as aws/tds: 15m"},
	} {
		for name, load := range map[string]func(map[string][]byte) (Policy, error){"staged": LoadFiles, "approved": LoadApprovedFiles} {
			_, err := load(map[string][]byte{"p.yaml": []byte(c.doc)})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %s:\n got %v\nwant %q", name, c.doc[strings.Index(c.doc, "callers:"):], err, c.want)
			}
		}
	}
}

func TestAGrantReadsBackAsItIsWritten(t *testing.T) {
	doc := ruleDoc(t, `{POST /repos/*/*/transfer: deny, "* /user/keys": deny, POST /user/repos: command, default: free}`)
	doc = strings.Replace(doc, "github/work: free", "github/work: {default: 15m, DELETE /repos/*/*: deny}", 1)
	p := parse(t, doc)
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := LoadFiles(files); err != nil || !Equal(back, p) {
		t.Fatalf("%v\n%s", err, files["p.yaml"])
	}
	c, _ := p.Caller("coding")
	text, err := GrantsText(c)
	const want = `grants:
  github/agent:
    default: free
    POST /user/repos: command
    '* /user/keys': deny
    POST /repos/*/*/transfer: deny
`
	if err != nil || text != want {
		t.Fatalf("%v, got\n%s\nwant\n%s", err, text, want)
	}
	if text, _ := GrantsText(Caller{}); text != "grants: {}\n" {
		t.Fatalf("no grant: %q", text)
	}
}

// A new deny rule for a call that asks today is a removal. The old ask rule
// can never ask again, and a file has one line for a rule, so it goes.
func TestAnAskRuleThatBecomesADenyRuleAppliesAtOnce(t *testing.T) {
	old := parse(t, ruleDoc(t, "{default: free, POST /user/repos: command}"))
	next := parse(t, ruleDoc(t, "{default: free, POST /user/repos: deny}"))
	if !Equal(Meet(old, next), next) || !Equal(Meet(next, old), next) {
		t.Fatalf("%+v", Meet(old, next).Callers)
	}
	files, err := Files(Meet(old, next))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(files); err != nil {
		t.Fatal(err)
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
