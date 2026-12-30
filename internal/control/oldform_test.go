package control

import (
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/policy"
)

// oldForm is basePolicy as a gateway approved it before ADR 0100.
var oldForm = strings.NewReplacer(
	"grants: {github/you: free}", "grants: {github: you}",
	"grants: {github/agent: free}", "grants: {github: agent}\n    ask: {github/agent: 15m}",
).Replace(basePolicy)

var newForm = strings.Replace(basePolicy, "github/agent: free", "github/agent: 15m", 1)

// An upgrade must not stop a gateway, and the new form of the same rules gives
// and takes nothing. The owner still approves it, because they sign the files.
func TestAGatewayRunsAnApprovedPolicyInTheOldFormAndStagesOnlyTheNewOne(t *testing.T) {
	r := newRig(t, map[string]string{"all.yaml": oldForm})
	if !policy.Equal(r.show().Running, mustLoad(t, newForm)) {
		t.Fatalf("running: %+v", r.show().Running.Callers)
	}
	s := r.open(r.owner, "policy.stage", StageArgs{Files: files(oldForm)})
	if got := s.errorText(); !strings.Contains(got, "caller coding: put this in place") || !strings.Contains(got, "      github/agent: 15m\n") {
		t.Fatalf("stage of the old form: %q", got)
	}
	res := r.stage(map[string]string{"all.yaml": newForm})
	if res.Applied || !res.SameRights || !hasLines(res.Additions, "-    grants: {github: agent}", "+    grants: {github/agent: 15m}") {
		t.Fatalf("stage of the new form: %+v", res)
	}
	r.approve(t, ApproveArgs{})
	if r.policyFile(t) != newForm {
		t.Fatalf("the approved file:\n%s", r.policyFile(t))
	}
}

// --removals-now on an approved policy in the old form writes the new form.
func TestRemovalsNowOnTheOldFormWritesTheNewForm(t *testing.T) {
	r := newRig(t, map[string]string{"all.yaml": oldForm})
	next := strings.NewReplacer("github/agent: 15m", "github/agent: command", "hosts: [api.github.com]", "hosts: [api.github.com, uploads.github.com]").Replace(newForm)
	res := r.removeNow(map[string]string{"all.yaml": next})
	if res.Applied || res.SameRights || !hasLines(res.Removals, "-      github/agent: 15m", "+      github/agent: command") {
		t.Fatalf("%+v", res)
	}
	if got := r.policyFile(t); strings.Contains(got, "ask:") || !strings.Contains(got, "github/agent: command") {
		t.Fatalf("the approved file:\n%s", got)
	}
}
