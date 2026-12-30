package policy

import (
	"strings"
	"testing"
)

func TestADenyRuleThatCannotBeReadIsAPolicyError(t *testing.T) {
	deny := func(rules string) string {
		return edit(t, base, "grants: {github/agent: free}}", "grants: {github/agent: {default: free, "+rules+"}}}")
	}
	for _, c := range []struct{ doc, want string }{
		{deny("post /user/repos: deny"), `rule "post /user/repos": the method must be an HTTP method in capitals`},
		{deny("POST: deny"), `rule "POST" must be "METHOD /path" or "METHOD /path field"`},
		{deny("POST /a b c: deny"), `must be "METHOD /path"`},
		{deny("POST user/repos: deny"), `rule "POST user/repos": the path must start with /`},
		{deny("POST /orgs/o*/repos: deny"), "each part of the path must be a name or a whole *"},
		{deny("POST /orgs//repos: deny"), "each part of the path must be a name or a whole *"},
		{deny(`"POST /user/repos?x=1": deny`), "each part of the path must be a name or a whole *"},
		{deny("POST /graphql create-repository: deny"), `"create-repository" is not a GraphQL field name`},
		{deny("POST /user/repos: deny, POST  /user/repos: command"), `rule "POST /user/repos" is listed twice`},
		{edit(t, base, "grants: {github/agent: free}}", "grants: {github/agent: free}, operations: {github/agent: {deny: [POST /user/repos]}}}"), "field operations not found"},
		{edit(t, withAWS, "agent2: {kind: human, grants: {aws/tds: free}}", "agent2: {kind: human, grants: {aws/tds: {default: free, POST /: deny}}}"), "tool aws is of kind aws, and rules are for http tools only"},
	} {
		_, err := LoadFiles(map[string][]byte{"p.yaml": []byte(c.doc)})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s:\n got %v\nwant %q", c.doc[strings.Index(c.doc, "coding:"):], err, c.want)
		}
	}
}

func TestARuleMatchesItsMethodAndEachSegment(t *testing.T) {
	for _, c := range []struct {
		rule, method, path string
		want               bool
	}{
		{"POST /orgs/*/repos", "POST", "/orgs/tripledotstudios/repos", true},
		{"POST /orgs/*/repos", "post", "/ORGS/x/Repos", true},
		{"POST /orgs/*/repos", "POST", "/orgs/x/repos/", true},
		{"POST /orgs/*/repos", "POST", "//orgs/./x/repos", true},
		{"POST /orgs/*/repos", "POST", "/orgs/y/../x/repos", true},
		{"POST /orgs/*/repos", "GET", "/orgs/x/repos", false},
		{"POST /orgs/*/repos", "POST", "/orgs/repos", false},
		{"POST /orgs/*/repos", "POST", "/orgs/x/repos/y", false},
		{"POST /orgs/*/repos", "POST", "/api/v3/orgs/x/repos", false},
		{"* /user/repos", "PUT", "/user/repos", true},
		{"POST /", "POST", "/", true},
		{"POST /", "POST", "/x", false},
	} {
		r, err := ParseRule(c.rule)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.MatchesCall(c.method, c.path); got != c.want {
			t.Errorf("%s on %s %s: got %v", c.rule, c.method, c.path, got)
		}
		if r.String() != c.rule {
			t.Errorf("%q reads back as %q", c.rule, r.String())
		}
	}
}

func TestGraphQLNamesSkipsStringsAndComments(t *testing.T) {
	names, err := GraphQLNames(`
		# createRepository in a comment
		mutation M($n: String = "createRepository \" still a string") {
			r: createRepository(input: {name: $n, description: """
				deleteRepository \""" still a block string
			"""}) { repository { id } }
			...F
		}
		fragment F on Mutation { cloneTemplateRepository(input: {}) { clientMutationId } }`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mutation", "createRepository", "cloneTemplateRepository", "r", "n", "F", "repository"} {
		if !names[want] {
			t.Errorf("%s is not found", want)
		}
	}
	for _, not := range []string{"deleteRepository", "still", "in", "comment"} {
		if names[not] {
			t.Errorf("%s is found, but it is in a string or a comment", not)
		}
	}
	for _, bad := range []string{`{ a(b: "c) }`, "{ a(b: \"c\n\") }", `{ a(b: """c) }`} {
		if _, err := GraphQLNames(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}
