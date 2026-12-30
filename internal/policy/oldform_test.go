package policy

import (
	"strings"
	"testing"
)

const oldFormTools = `tools:
  github: {hosts: [api.github.com], header: Authorization, secrets: {work: op://a/b/c, you: op://a/b/d}}
  openai: {hosts: [api.openai.com], header: Authorization, secrets: {work: op://a/b/e}}
callers:
`

const oldFormCallers = `  coding:
    kind: agent
    grants: { github: [work, you], openai: work }
    ask:
      openai/work: reason 30m
      github/work:
        POST /user/repos: command
        POST /repos/*/*/transfer: command
    deny:
      github/work: [POST /repos/*/*/transfer]
      openai/work: ["* /v1/files"]
  gleb: {kind: human, grants: {github: you}, approvals: {github/you: 15m}}
  idle: {kind: human}
`

const newFormCallers = `  coding:
    kind: agent
    grants:
      github/work:
        default: free
        POST /user/repos: command
        POST /repos/*/*/transfer: deny
      github/you: free
      openai/work:
        default: reason 30m
        '* /v1/files': deny
  gleb: {kind: human, grants: {github/you: 15m}}
  idle: {kind: human}
`

func TestAnApprovedPolicyInTheOldFormGivesTheSameRights(t *testing.T) {
	old, err := LoadApprovedFiles(map[string][]byte{"p.yaml": []byte(oldFormTools + oldFormCallers)})
	if err != nil {
		t.Fatal(err)
	}
	next := parse(t, oldFormTools+newFormCallers)
	if !Equal(old, next) {
		t.Fatalf("the two forms differ:\n%+v\n%+v", old.Callers, next.Callers)
	}
	if diff, err := Changes(old, next); err != nil || len(diff) != 0 {
		t.Fatalf("%v %q", err, diff)
	}
}

// The refusal has the new text of each caller, and that text is the repair.
func TestAStagedPolicyInTheOldFormIsRefusedWithTheNewGrants(t *testing.T) {
	_, err := LoadFiles(map[string][]byte{"p.yaml": []byte(oldFormTools + oldFormCallers)})
	const want = `grants now has one entry for each secret with its whole rule, and ask, deny and approvals are gone

policy p.yaml: caller coding: put this in place of its grants, ask, deny and approvals:

    grants:
      github/work:
        default: free
        POST /user/repos: command
        POST /repos/*/*/transfer: deny
      github/you: free
      openai/work:
        default: reason 30m
        '* /v1/files': deny

policy p.yaml: caller gleb: put this in place of its grants, ask, deny and approvals:

    grants:
      github/you: 15m`
	if err == nil || err.Error() != want {
		t.Fatalf("got\n%v\nwant\n%s", err, want)
	}
}

func TestTheOldFormStillRefusesItsMistakes(t *testing.T) {
	for _, c := range []struct{ caller, want string }{
		{"{kind: human, grants: {github: []}}", "grant to tool github names no secret"},
		{"{kind: human, grants: {github: [you, you]}}", "names secret you twice"},
		{"{kind: human, grants: {github: you}, ask: {github/work: 15m}}", "ask: github/work is not a grant of this caller"},
		{"{kind: human, grants: {github: you}, deny: {github/work: [GET /x]}}", "deny: github/work is not a grant of this caller"},
		{"{kind: human, grants: {github: you}, ask: {github/you: {}}}", "the ask lists no rule"},
		{"{kind: human, grants: {github: you}, ask: {github/you: 15m}, approvals: {github/you: 15m}}", "one key with two names"},
	} {
		_, err := LoadApprovedFiles(map[string][]byte{"p.yaml": []byte(oldFormTools + "  gleb: " + c.caller + "\n")})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s:\n got %v\nwant %q", c.caller, err, c.want)
		}
	}
}
