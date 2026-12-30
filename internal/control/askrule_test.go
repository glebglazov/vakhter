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
