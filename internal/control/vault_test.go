package control

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/secrets"
)

var (
	idAgent = secrets.ID{Tool: "github", Name: "agent"}
	idYou   = secrets.ID{Tool: "github", Name: "you"}
)

func ownerRig(t *testing.T, policy string) *rig {
	return newRig(t, map[string]string{"all.yaml": policy}, func(c *Config) { c.Resolve = (&readLog{}).resolve })
}

func handoff(t *testing.T, r *rig) HandoffResult {
	t.Helper()
	return result[HandoffResult](t, r.open(0, "vault.handoff", nil))
}

func receive(t *testing.T, r *rig, values []HandoffValue) ReceiveResult {
	t.Helper()
	return result[ReceiveResult](t, r.open(0, "vault.receive", ReceiveArgs{Values: values}))
}

func TestARestartKeepsTheOwnersSecretsThroughTheRootProcess(t *testing.T) {
	old := ownerRig(t, sourcesPolicy)
	old.load(t, LoadArgs{Values: ownerValues})
	handed := handoff(t, old)
	// The source that the gateway reads is not handed off: the new daemon reads it itself.
	if len(handed.Values) != 2 || handed.Values[0].ID != "github/agent" || handed.Values[1].Value != "owner-you-token" {
		t.Fatalf("handoff: %+v", handed)
	}

	fresh := ownerRig(t, sourcesPolicy)
	if got := receive(t, fresh, handed.Values); got != (ReceiveResult{Accepted: 2}) {
		t.Fatalf("receive: %+v", got)
	}
	if v, ok := fresh.held(idYou); !ok || v != "owner-you-token" {
		t.Fatalf("the new daemon holds %q, %v", v, ok)
	}
	if st := result[Status](t, fresh.open(fresh.owner, "status", nil)); len(st.NotLoaded) != 0 {
		t.Fatalf("still not loaded: %v", st.NotLoaded)
	}

	// The audit logs of both daemons have counts, and no value is on disk.
	for _, r := range []*rig{old, fresh} {
		if text := r.auditText(); strings.Contains(text, "owner-you-token") || strings.Contains(text, "owner-agent-token") {
			t.Errorf("a value is in the audit log:\n%s", text)
		}
		filepath.WalkDir(r.state, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if data, _ := os.ReadFile(path); strings.Contains(string(data), "owner-you-token") {
					t.Errorf("a value is on disk in %s", path)
				}
			}
			return nil
		})
	}
	if text := fresh.auditText(); !strings.Contains(text, "received 2 secrets, refused 0") {
		t.Errorf("audit log of the new daemon:\n%s", text)
	}
	if text := old.auditText(); !strings.Contains(text, "handed off 2 secrets") {
		t.Errorf("audit log of the old daemon:\n%s", text)
	}
}

func TestOnlyRootMayHandOffOrReceive(t *testing.T) {
	r := ownerRig(t, sourcesPolicy)
	for _, op := range []string{"vault.handoff", "vault.receive"} {
		if got := r.open(r.owner, op, nil).errorText(); !strings.Contains(got, "for root") {
			t.Errorf("%s as the owner: %q", op, got)
		}
	}
}

func TestTheNewDaemonTakesOnlyValuesThatFitItsPolicyAndItDoesNotHold(t *testing.T) {
	r := ownerRig(t, sourcesPolicy)
	good := ownerValues
	cases := map[string]HandoffValue{
		"another reference than the policy grants": {ID: "github/agent", Source: "personal", Reference: "op://Private/other/token", Value: "x1"},
		"a secret the policy does not grant":       {ID: "github/nobody", Source: "personal", Reference: "op://Private/github-you/token", Value: "x2"},
		"another source":                           {ID: "github/agent", Source: "work", Reference: "op://Gateway/github-agent/token", Value: "x3"},
		"a source that the gateway reads":          {ID: "pagerduty/account", Source: "work", Reference: "op://Backend/pd/password", Value: "x4"},
		"an empty value":                           {ID: "github/agent", Source: "personal", Reference: "op://Gateway/github-agent/token"},
		"a bad id":                                 {ID: "github", Source: "personal", Reference: "op://Gateway/github-agent/token", Value: "x5"},
	}
	for name, v := range cases {
		if got := receive(t, r, []HandoffValue{v}); got != (ReceiveResult{Refused: 1}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if _, ok := r.held(idAgent); ok {
		t.Fatal("a refused value was loaded")
	}

	// One good value among bad ones is taken; a second value for the same secret is not.
	values := []HandoffValue{
		{ID: "github/agent", Source: "personal", Reference: good[0].Reference, Value: "first"},
		{ID: "github/agent", Source: "personal", Reference: good[0].Reference, Value: "second"},
		cases["a secret the policy does not grant"],
	}
	if got := receive(t, r, values); got != (ReceiveResult{Accepted: 1, Refused: 2}) {
		t.Fatalf("%+v", got)
	}
	if v, _ := r.held(idAgent); v != "first" {
		t.Fatalf("held %q", v)
	}

	// A value for a secret that the daemon holds already does not replace it.
	if got := receive(t, r, []HandoffValue{{ID: "github/agent", Source: "personal", Reference: good[0].Reference, Value: "replacement"}}); got.Refused != 1 {
		t.Fatalf("%+v", got)
	}
	if v, _ := r.held(idAgent); v != "first" {
		t.Fatalf("a held value was replaced by %q", v)
	}
}

func TestAHandoffWithNothingLoadedIsEmptyAndReceiveOfNothingChangesNothing(t *testing.T) {
	r := ownerRig(t, sourcesPolicy)
	if got := handoff(t, r); len(got.Values) != 0 {
		t.Fatalf("%+v", got)
	}
	if got := receive(t, r, nil); got != (ReceiveResult{}) {
		t.Fatalf("%+v", got)
	}
}
