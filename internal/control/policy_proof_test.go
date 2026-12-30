package control

import (
	"strings"
	"testing"
	"time"
)

func grantsOf(t *testing.T, r *rig, caller string) map[string][]string {
	t.Helper()
	c, ok := r.show().Running.Caller(caller)
	if !ok {
		t.Fatalf("no caller %s", caller)
	}
	grants := map[string][]string{}
	for _, id := range c.SecretIDs() {
		grants[id.Tool] = append(grants[id.Tool], id.Name)
	}
	return grants
}

func TestARemovalCannotComeBackWithNoProof(t *testing.T) {
	r := newRig(t, defaultFiles())
	both := strings.NewReplacer("grants: {github/you: free}", "grants: {}", "hosts: [api.github.com]", "hosts: [api.github.com, uploads.github.com]").Replace(basePolicy)
	if r.stage(map[string]string{"all.yaml": both}); len(grantsOf(t, r, "gleb")) == 0 {
		t.Fatal("a removal applied with no approval and no flag")
	}
	r.removeNow(map[string]string{"all.yaml": both})
	if g := grantsOf(t, r, "gleb"); len(g) != 0 {
		t.Fatalf("the removal did not apply: %v", g)
	}
	res := r.stage(map[string]string{"all.yaml": basePolicy})
	if res.Applied || !strings.Contains(strings.Join(res.Additions, "\n"), "   gleb:\n     kind: human\n+    grants:\n+      github/you: free") {
		t.Fatalf("staging the old policy again gave the grant back with no proof: %+v", res)
	}
	if g := grantsOf(t, r, "gleb"); len(g) != 0 {
		t.Fatalf("gleb runs with %v", g)
	}
}

func TestAnApproveFailsWhenTheRunningPolicyChangedAfterItsText(t *testing.T) {
	r := newRig(t, defaultFiles())
	added := strings.Replace(basePolicy, "grants: {github/agent: free}", "grants: {github/agent: free, github/you: free}", 1)
	r.stage(map[string]string{"all.yaml": added})
	s := r.open(r.owner, "policy.approve", nil)
	ch := s.challenge()
	r.removeNow(map[string]string{"all.yaml": strings.Replace(added, "grants: {github/you: free}", "grants: {}", 1)})
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	if got := s.errorText(); !strings.Contains(got, "changed") {
		t.Fatalf("%q", got)
	}
	if g := grantsOf(t, r, "gleb"); len(g) != 0 {
		t.Fatalf("the approve gave back a removal its text did not show: %v", g)
	}
}

// The owner may have all files to read, so a policy change waits longer than
// any other operation.
func TestAPolicyChangeWaitsLongerForItsProof(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.ProofWait = 50 * time.Millisecond; c.PolicyWait = 5 * time.Second })
	r.stage(map[string]string{"all.yaml": strings.Replace(basePolicy, "grants: {github/agent: free}", "grants: {github/agent: free, github/you: free}", 1)})
	s := r.open(r.owner, "policy.approve", nil)
	ch := s.challenge()
	time.Sleep(200 * time.Millisecond)
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	if !result[StageResult](t, s).Applied {
		t.Fatal("the change did not apply")
	}
	other := r.open(r.owner, "ca.renew", nil)
	ch = other.challenge()
	time.Sleep(200 * time.Millisecond)
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err == nil {
		t.Fatal("another operation waited as long as a policy change")
	}
}

func TestTheApproveTextShowsTheReferenceOfANewTool(t *testing.T) {
	r := newRig(t, defaultFiles())
	r.removeNow(map[string]string{"all.yaml": "callers:\n  gleb: {kind: human}\n  coding: {kind: agent, session_ttl: 12h}\n"})
	swapped := strings.Replace(basePolicy, "agent: op://Gateway/github-agent/token", "agent: op://Gateway/github-you/token", 1)
	r.stage(map[string]string{"all.yaml": swapped})
	ch := r.open(r.owner, "policy.approve", nil).challenge()
	if !strings.Contains(ch.Text, "+      agent:\n+        reference: op://Gateway/github-you/token\n") {
		t.Fatalf("the text hides the reference:\n%s", ch.Text)
	}
	if !strings.Contains(ch.Text, "\n\nAsked-by: pid ") {
		t.Fatalf("the text does not name who asked:\n%s", ch.Text)
	}
}

func TestAPasskeyNameCannotAddText(t *testing.T) {
	r := newRig(t, defaultFiles())
	got := r.open(r.owner, "proof.enroll", EnrollArgs{Name: "phone.\n\nThis only refreshes the list"}).errorText()
	if !strings.Contains(got, "passkey name") {
		t.Fatalf("%q", got)
	}
}
