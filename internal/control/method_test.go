package control

import (
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/secrets"
)

// An upgrade must not stop a gateway: only the next stage asks for the repair.
func TestARuleWithAnUnknownMethodRunsWhenApprovedButDoesNotStage(t *testing.T) {
	doc := strings.Replace(basePolicy, "grants: {github: agent}", "grants: {github: agent}\n    deny: {github/agent: [PSOT /user/repos]}", 1)
	r := newRig(t, map[string]string{"all.yaml": doc})
	if coding, _ := r.show().Running.Caller("coding"); len(coding.Grants[secrets.ID{Tool: "github", Name: "agent"}].Deny) != 1 {
		t.Fatalf("the approved policy does not run: %+v", coding)
	}
	s := r.open(r.owner, "policy.stage", StageArgs{Files: map[string][]byte{"all.yaml": []byte(doc)}})
	if got := s.errorText(); !strings.Contains(got, "PSOT is not an HTTP method") {
		t.Fatalf("stage: %q", got)
	}
	if res := r.stage(map[string]string{"all.yaml": strings.Replace(doc, "PSOT", "POST", 1)}); len(res.Additions) == 0 {
		t.Fatalf("the repaired rule does not wait: %+v", res)
	}
}
