package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// setUpForRelay sets up a gateway on the machine name as Getting started
// does, with the passkey address that every gateway of the tailnet shares.
// The policy source is the one of the Mac: a copy, as the owner keeps one
// policy for all gateways.
func setUpForRelay(j *Journey, name string) {
	t := j.t
	t.Helper()
	j.On(name)
	const policyDir = "~/Library/Application Support/vakhter/policy.d"
	if name == j.machines[0].Name {
		mustRun(j, "vakhter init")
		j.Edit(policyDir+"/tools/github.yaml", `reference: "op://Private/GitHub/token"`, `reference: "op://Dev/GitHub/token"`)
	} else {
		src := filepath.Join(j.machines[0].Home, strings.TrimPrefix(policyDir, "~/"))
		if err := os.CopyFS(j.Path(policyDir), os.DirFS(src)); err != nil {
			t.Fatal(err)
		}
	}
	p := j.Start("sudo vakhter setup --approve-rp-id "+journeyTailnet, "2\ny\n")
	for range 3 {
		j.Tap()
	}
	if r := p.Wait(); r.Exit != 0 {
		t.Fatalf("setup on %s: exit %d\n%s", name, r.Exit, r.Output)
	}
	mustRun(j, `eval "$(vakhter shell-init zsh)"`)
}

func mustRun(j *Journey, cmdline string) Result {
	j.t.Helper()
	r := j.Run(cmdline)
	if r.Exit != 0 {
		j.t.Fatalf("%s: exit %d\n%s", cmdline, r.Exit, r.Output)
	}
	return r
}

// The relay steps of docs/secrets.md run on two gateways of one tailnet: the
// Mac sends the server its owner secret after one tap. The checks after it
// are those that a reader cannot see.
func TestSecretsGuide(t *testing.T) {
	const githubSecret = "ghp_journeySecretOfGitHub1"
	guide, err := os.ReadFile("../../docs/secrets.md")
	if err != nil {
		t.Fatal(err)
	}
	j := newJourney(t)
	j.OP.Set("op://Dev/GitHub/token", githubSecret)
	j.Internet.API("api.github.com", githubSecret)
	j.AddMachine("server", netip.MustParseAddr("100.64.0.2"))
	setUpForRelay(j, "mac")
	setUpForRelay(j, "server")
	for _, name := range []string{"mac", "server"} {
		j.On(name)
		for _, l := range strings.Split(mustRun(j, "vakhter status").Stdout, "\n") {
			if key, ok := strings.CutPrefix(l, "gateway key: "); ok {
				j.Words[strings.ToUpper(name)+"_KEY"] = key
			}
		}
	}
	if len(j.Words) != 2 {
		t.Fatalf("vakhter status gave the keys %v", j.Words)
	}

	if err := runGuide(j, string(guide)); err != nil {
		t.Fatal(err)
	}

	// The server got the value from the Mac, not from 1Password: its
	// policy refuses a load of its own.
	j.On("server")
	if audit := j.AuditLog(); !strings.Contains(audit, `"op":"relay.take"`) || !strings.Contains(audit, "received 1 secrets from mac, refused 0") {
		t.Errorf("the server's audit log has no relay from mac:\n%s", audit)
	}
	for _, name := range []string{"mac", "server"} {
		j.On(name)
		token := j.Getenv("VAKHTER_TOKEN")
		for what, log := range map[string]string{"audit log": j.AuditLog(), "gateway log": j.GatewayLog()} {
			if strings.Contains(log, githubSecret) || strings.Contains(log, token) {
				t.Errorf("the %s of %s holds a secret or a token:\n%s", what, name, log)
			}
		}
	}
}
