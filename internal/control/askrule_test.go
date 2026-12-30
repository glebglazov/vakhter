package control

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/policy"
)

// The approval of one ask rule holds for that rule only: a call of another
// rule asks again, and so does a call that the ask of the whole grant covers.
func TestTheHoldOfAnAskRuleCoversOnlyThatRule(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.UseWait = 3 * time.Second })
	ruleA := useRequest("tok-aaaa", policy.ApprovalFor(10*time.Minute))
	ruleA.Rule, ruleA.Path = "POST /orgs/*/repos", "/orgs/x/repos"
	done := make(chan error, 1)
	go func() { done <- requireErr(r.srv, context.Background(), ruleA) }()
	p := r.onePending()
	for _, want := range []string{"Call: POST api.openai.com/orgs/x/repos\nAsk rule: POST /orgs/*/repos\n", "may use openai/work for the calls of this rule for 10m."} {
		if !strings.Contains(p.Text, want) {
			t.Errorf("the text lacks %q: %q", want, p.Text)
		}
	}
	r.approveOnPhone(p)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := requireErr(r.srv, context.Background(), ruleA); err != nil {
		t.Fatalf("rule A again: %v", err)
	}

	ruleB := ruleA
	ruleB.Rule = "POST /user/repos"
	go func() { done <- requireErr(r.srv, context.Background(), ruleB) }()
	r.approveOnPhone(r.onePending())
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	whole := ruleA
	whole.Rule = ""
	go func() { done <- requireErr(r.srv, context.Background(), whole) }()
	r.onePending()

	log := r.auditText()
	for _, want := range []string{`"reason":"approval on use asked: 10m for ask rule POST /orgs/*/repos"`, `"reason":"approved for 10m for ask rule POST /user/repos"`} {
		if !strings.Contains(log, want) {
			t.Errorf("the audit log lacks %s:\n%s", want, log)
		}
	}
}

func TestStageAndShowWarnOfApprovals(t *testing.T) {
	r := newRig(t, defaultFiles())
	old := strings.Replace(basePolicy, "grants: {github: agent}", "grants: {github: agent}\n    approvals: {github/agent: command}", 1)
	res := r.removeNow(map[string]string{"all.yaml": old})
	const want = "policy all.yaml: caller coding: approvals is the old name of ask"
	if len(res.Deprecations) != 1 || !strings.HasPrefix(res.Deprecations[0], want) {
		t.Fatalf("stage deprecations = %q", res.Deprecations)
	}
	if !res.Applied {
		t.Fatal("a new ask did not apply at once")
	}
	if d := r.show().Deprecations; len(d) != 1 || !strings.HasPrefix(d[0], want) {
		t.Fatalf("show deprecations = %q", d)
	}
	renamed := strings.Replace(old, "approvals:", "ask:", 1)
	// The change gives and takes nothing, but the owner signs each file as it is.
	if res := r.stage(map[string]string{"all.yaml": renamed}); len(res.Deprecations) != 0 || res.Applied || !hasLines(res.Additions, "-    approvals: {github/agent: command}", "+    ask: {github/agent: command}") {
		t.Fatalf("the rename: %+v", res)
	}
	r.approve(t, ApproveArgs{})
	if d := r.show().Deprecations; len(d) != 0 {
		t.Fatalf("show deprecations after the rename = %q", d)
	}
}
