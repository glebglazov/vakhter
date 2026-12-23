package policy

import (
	"strings"
	"testing"
)

func TestADenyRuleThatCannotBeReadIsAPolicyError(t *testing.T) {
	deny := func(rules string) string {
		return edit(t, base, "grants: {github: agent}}", "grants: {github: agent}, operations: {github/agent: {deny: ["+rules+"]}}}")
	}
	for _, c := range []struct{ doc, want string }{
		{deny("post /user/repos"), `rule "post /user/repos": the method must be an HTTP method in capitals`},
		{deny("POST"), `rule "POST" must be "METHOD /path" or "METHOD /path field"`},
		{deny("POST /a b c"), `must be "METHOD /path"`},
		{deny("POST user/repos"), `rule "POST user/repos": the path must start with /`},
		{deny("POST /orgs/o*/repos"), "each part of the path must be a name or a whole *"},
		{deny("POST /orgs//repos"), "each part of the path must be a name or a whole *"},
		{deny(`"POST /user/repos?x=1"`), "each part of the path must be a name or a whole *"},
		{deny("POST /graphql create-repository"), `"create-repository" is not a GraphQL field name`},
		{deny(""), "deny lists no rule"},
		{deny("POST /user/repos, POST /user/repos"), `rule "POST /user/repos" is listed twice`},
		{edit(t, base, "grants: {github: agent}}", "grants: {github: agent}, operations: {github/work: {deny: [POST /user/repos]}}}"), "operations: github/work is not a grant of this caller"},
		{edit(t, base, "grants: {github: agent}}", "grants: {github: agent}, operations: {github/agent: {allow: [GET /user]}}}"), "allow"},
		{edit(t, withAWS, "agent2: {kind: human, grants: {aws: tds}}", "agent2: {kind: human, grants: {aws: tds}, operations: {aws/tds: {deny: [POST /]}}}"), "tool aws is of kind aws, and operation rules are for http tools only"},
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
