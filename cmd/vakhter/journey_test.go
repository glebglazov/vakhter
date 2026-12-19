package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// A new user goes from nothing to calls through the gateway, as the guide
// tells it: a starter policy, setup under sudo, the shell wiring, a call as
// the human and one as an agent, then a tool with a new host. Only the phone,
// launchd, Tailscale, the keychain, op and the APIs are fakes.
func TestANewUserGoesFromNothingToCallsThroughTheGateway(t *testing.T) {
	const (
		githubSecret  = "ghp_journeySecretOfGitHub1"
		exampleSecret = "ex_journeySecretOfExample2"
	)
	j := newJourney(t)
	j.OP.Set("op://Dev/GitHub/token", githubSecret)
	j.Internet.API("api.github.com", githubSecret)
	expect := func(r Result, want string) {
		t.Helper()
		if r.Exit != 0 {
			t.Fatalf("exit %d:\n%s", r.Exit, r.Output)
		}
		if err := Match(r.Output, want); err != nil {
			t.Fatal(err)
		}
	}

	expect(j.Run("vakhter init"), `
wrote a starter policy to /Users/alex/Library/Application Support/vakhter/policy.d, with the human caller alex and the agent caller coding
set the reference of your GitHub token in /Users/alex/Library/Application Support/vakhter/policy.d/tools/github.yaml, then run:
  sudo vakhter setup`[1:])
	j.Edit("~/Library/Application Support/vakhter/policy.d/tools/github.yaml", "op://Private/GitHub/token", "op://Dev/GitHub/token")

	// Setup asks the phone three times: the passkey, the human token, and
	// the secrets that the owner reads.
	setup := j.Start("sudo vakhter setup", "y\n")
	if got := j.Tap(); got != "Enroll a passkey" {
		t.Fatalf("first tap: %q", got)
	}
	if got := j.Tap(); !strings.HasPrefix(got, "Issue a gateway token for the human caller alex") {
		t.Fatalf("second tap: %q", got)
	}
	if got := j.Tap(); !strings.HasPrefix(got, "Load 1 secret: personal 1.") {
		t.Fatalf("third tap: %q", got)
	}
	expect(setup.Wait(), `
✓ tailnet name mac.tail1234.ts.net, address 100.64.0.1
...
+ gateway running
...
Open this link on the phone and register a passkey named phone.
Open this link on the phone, or scan the code:
https://mac.tail1234.ts.net:7843/enroll/{{id}}
[QR code]
The passkey came from 100.64.0.31. Is this your device? [y/N] enrolled the passkey phone from 100.64.0.31
100.64.0.31 is the approver device phone
+ passkey enrolled
...
+ token for alex
+ gateway CA trusted in the login keychain
+ shims gh, npm in /Users/alex/Library/Application Support/vakhter/shims
+ agent shims claude, codex, opencode, pi in /Users/alex/Library/Application Support/vakhter/agent-shims
...
✓ 1 loaded. They stay loaded until the gateway restarts.

Setup is done. Add this line to your shell profile (~/.zshrc, or ~/.bashrc
with bash in place of zsh): it puts the shims first on PATH and sets your
token, except in an agent session:
  eval "$(vakhter shell-init zsh)"
...`[1:])
	expect(j.Run("vakhter secrets load"), "✓ every granted secret is loaded already")

	expect(j.Run(`echo 'eval "$(vakhter shell-init zsh)"' >> ~/.zshrc`), "")
	expect(j.Run(`eval "$(vakhter shell-init zsh)"`), "")
	shims := j.Path("~/Library/Application Support/vakhter/shims")
	if path := j.Getenv("PATH"); !strings.HasPrefix(path, j.Path("~/Library/Application Support/vakhter/agent-shims")+":"+shims+":") {
		t.Fatalf("shell-init did not put the shims first on PATH: %s", path)
	}
	token := j.Getenv("VAKHTER_TOKEN")
	expect(Result{Output: token}, "{{token}}")

	// The human calls with the gh shim; an agent calls under its own session
	// token, which the phone approves for this session.
	expect(j.Run("export GH_TOKEN=vakhter://github"), "")
	expect(j.Run("gh api user"), `{"host":"api.github.com","path":"/user","you":"alex"}`)
	agent := j.Start(`VAKHTER_REASON='read my GitHub login' claude -p 'gh api user'`, "")
	expect(Result{Output: j.Tap()}, `
claude asks for github/you
...
Call: GET api.github.com/user

The agent says (not checked): read my GitHub login

Approve, and this session may use github/you for 15m.`[1:])
	expect(agent.Wait(), `{"host":"api.github.com","path":"/user","you":"alex"}`)

	doctor := j.Run("vakhter doctor --json")
	var report struct {
		Checks []struct{ Name, Verdict, Detail string }
		Next   any
	}
	if err := json.Unmarshal([]byte(doctor.Output), &report); err != nil {
		t.Fatalf("doctor --json: %v\n%s", err, doctor.Output)
	}
	for _, c := range report.Checks {
		if c.Verdict != "pass" {
			t.Errorf("doctor: %s: %s %s", c.Name, c.Verdict, c.Detail)
		}
	}
	if doctor.Exit != 0 || report.Next != nil {
		t.Fatalf("doctor --json: exit %d, next %v", doctor.Exit, report.Next)
	}

	// A tool with a new host: one tap approves the policy, loads its secret
	// and makes a new gateway CA, which the login keychain trusts in place
	// of the old one.
	j.OP.Set("op://Dev/Example/token", exampleSecret)
	j.Internet.API("api.example.test", exampleSecret)
	j.WriteFile("~/Library/Application Support/vakhter/policy.d/tools/example.yaml", `tools:
  example:
    hosts: [api.example.test]
    header: Authorization
    secrets:
      you: { source: personal, reference: "op://Dev/Example/token" }
`)
	j.Edit("~/Library/Application Support/vakhter/policy.d/callers/alex.yaml", "grants: { github: you }", "grants: { github: you, example: you }")
	expect(j.Run("vakhter policy stage"), `
waiting: +caller alex: grant example/you
waiting: +tool example: host api.example.test
waiting: +tool example: secret you reads op://Dev/Example/token in personal (my.1password.com)
run vakhter policy approve to apply what waits`[1:])
	approve := j.Start("vakhter policy approve", "")
	expect(Result{Output: j.Tap()}, `
Approve the policy change:
+caller alex: grant example/you
+tool example: host api.example.test
+tool example: secret you reads op://Dev/Example/token in personal (my.1password.com)
and load 1 secret: personal 1
and make a new gateway CA that covers api.example.test, api.github.com, because the CA that runs does not cover api.example.test. The old CA stops being used: you must trust the new CA again.
...`[1:])
	expect(approve.Wait(), `
...
the policy is applied
✓ 1 secrets loaded. They stay loaded until the gateway restarts.
new gateway CA (SHA-1 {{any}}): /Library/Application Support/vakhter/public/ca.pem
trusted in the login keychain
old CA kept in /Library/Application Support/vakhter/state/old-ca/{{any}}
old CA removed from the login keychain
...`[1:])
	expect(j.Run("export EXAMPLE_TOKEN=vakhter://example"), "")
	expect(j.Run(`vakhter run -- sh -c 'curl -sSf -H "Authorization: Bearer $EXAMPLE_TOKEN" https://api.example.test/v1/me'`),
		`{"host":"api.example.test","path":"/v1/me","you":"alex"}`)

	// Each API got its secret, and only from the gateway.
	var hosts []string
	for _, c := range j.Internet.Calls() {
		hosts = append(hosts, c.Host)
		if c.Status != 200 {
			t.Errorf("%s%s answered %d to %q", c.Host, c.Path, c.Status, c.Authorization)
		}
	}
	if got := strings.Join(hosts, " "); got != "api.github.com api.github.com api.example.test" {
		t.Errorf("the APIs got calls for %s", got)
	}
	logs := map[string]string{"the audit log": j.AuditLog(), "the gateway log": j.GatewayLog()}
	for name, log := range logs {
		for _, secret := range []string{githubSecret, exampleSecret, token} {
			if strings.Contains(log, secret) {
				t.Errorf("%s holds a secret or a token:\n%s", name, log)
			}
		}
		if regexp.MustCompile(placeholders["token"]).MatchString(log) {
			t.Errorf("%s holds a gateway token:\n%s", name, log)
		}
	}
}
