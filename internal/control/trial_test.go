package control

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/approve"
)

// The state from before can come back while the upgrader tries a new program, so
// the gateway takes no change that this would lose.
func TestAGatewayOnTrialAnswersButKeepsNoChange(t *testing.T) {
	dir := t.TempDir()
	put := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p := newPairedPair(t, func(c *Config) {
		if c.Name == "macbook-tds-1" {
			c.Upgrade = dir
		}
	})
	v1 := p.mustApprove(1, p.next)
	put("running.json", `{"phase":"installing","number":1}`)

	if st := result[Status](t, p.mac.open(p.mac.owner, "status", nil)); st.Roster == nil || st.Roster.Version != 2 {
		t.Errorf("status on trial: %+v", st)
	}
	for _, op := range []string{"policy.stage", "policy.approve", "token.issue"} {
		if got := p.mac.open(p.mac.owner, op, nil).errorText(); !strings.Contains(got, "is being upgraded") {
			t.Errorf("%s on trial: %q", op, got)
		}
	}
	for _, op := range []string{"reset", "pair.start"} {
		if got := p.mac.open(0, op, nil).errorText(); !strings.Contains(got, "is being upgraded") {
			t.Errorf("%s on trial: %q", op, got)
		}
	}
	next := approve.Approval{Signed: p.phone.sign(p.listed("macbook-tds-1"), p.listed("hetzner-workbench"))}
	if got := p.approveWith(next); !strings.Contains(got, "is being upgraded") {
		t.Errorf("a roster from the phone on trial: %q", got)
	}
	runs := func() string {
		data, err := os.ReadFile(filepath.Join(p.mac.srv.cfg.State, "policy.d", "all.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	was := runs()
	two := map[string][]byte{"all.yaml": []byte(p.next + "\n# two\n")}
	policyOnTrial := approve.Approval{Signed: p.phone.version(2, two, v1), Files: two}
	if got := p.approveWith(policyOnTrial); !strings.Contains(got, "is being upgraded") {
		t.Errorf("a policy from the phone on trial: %q", got)
	}
	if runs() != was {
		t.Error("a refused policy is on the disk")
	}
	if v := p.mac.srv.rosterNow().Version; v != 2 {
		t.Errorf("roster %d on trial, want 2", v)
	}

	put("result.json", `{"release":1,"commit":"abc","outcome":"installed","roster":2}`)
	if err := os.Remove(filepath.Join(dir, "running.json")); err != nil {
		t.Fatal(err)
	}
	if got := p.approveWith(next); got != "" || p.mac.srv.rosterNow().Version != 3 {
		t.Errorf("the same roster after the trial: %q", got)
	}
	p.mustApprove(2, p.next+"\n# two\n", v1)
	if u := gatewaysSeenFrom(t, p.hz)["macbook-tds-1"].Upgrade; u == nil || u.Release != 1 || u.Outcome != "installed" {
		t.Errorf("the other gateway sees the result %+v", u)
	}
}
