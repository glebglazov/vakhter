package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/glebglazov/vakhter/internal/policy"
)

// starterPolicy is the policy source that init writes, by file. HUMAN is the
// human caller's name. init loads it before it writes, and a test loads it
// too, so it stays valid as the schema changes.
var starterPolicy = map[string]string{
	"gateway.yaml": `# How a person approves an addition to this policy.
gateway:
  proofs: [passkey]
`,
	"sources.yaml": `# Where the secrets are. read_by: owner means that you read them with your
# own 1Password session (vakhter secrets load), and the gateway keeps no
# secret zero.
sources:
  personal: { kind: 1password, account: my.1password.com, read_by: owner }
`,
	filepath.Join("tools", "github.yaml"): `# One tool: the GitHub API. A caller sends its gateway token in the
# Authorization header, and the gateway puts the secret there.
# Set the reference to the 1Password field that holds your GitHub token.
tools:
  github:
    hosts: [api.github.com]
    header: Authorization
    secrets:
      you: { source: personal, reference: "op://Private/GitHub/token" }
`,
	filepath.Join("callers", "HUMAN.yaml"): `# You, in your own shell. Each secret that you may use has one line in
# grants: free lets each call through with no approval.
callers:
  HUMAN:
    kind: human
    grants:
      github/you: free
`,
	filepath.Join("callers", "coding.yaml"): `# Your coding agents. Each agent session gets its own token, which ends
# after session_ttl with no call. A call that uses github/you waits for your
# approval on the phone, and the approval holds for 15 minutes.
callers:
  coding:
    kind: agent
    session_ttl: 8h
    grants:
      github/you: 15m
`,
}

// initPolicy writes the starter policy source into a new or empty folder.
func (c *cli) initPolicy(args []string) error {
	fs, _ := newFlags("init")
	names, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	dir := defaultPolicyDir()
	switch len(names) {
	case 0:
	case 1:
		dir = names[0]
	default:
		return errors.New("init takes one folder")
	}
	human := os.Getenv("USER")
	files := starterFiles(human)
	if human == agentCaller {
		return fmt.Errorf("init: USER %q is the name of the agent caller: run USER=NAME vakhter init", human)
	}
	if _, err := policy.LoadFiles(files); err != nil {
		return fmt.Errorf("init: USER %q cannot name your caller (%w): run USER=NAME vakhter init", human, err)
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return fmt.Errorf("init: %s has files, and init does not change them: give an empty or new folder", dir)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			return err
		}
	}
	fmt.Fprintf(c.out, "wrote a starter policy to %s, with the human caller %s and the agent caller %s\n", dir, human, agentCaller)
	fmt.Fprintf(c.out, "set the reference of your GitHub token in %s, then run:\n  %s\n",
		filepath.Join(dir, "tools", "github.yaml"), initNext(dir))
	return nil
}

// starterFiles is the starter policy for the human caller human.
func starterFiles(human string) map[string][]byte {
	files := map[string][]byte{}
	for name, body := range starterPolicy {
		files[strings.ReplaceAll(name, "HUMAN", human)] = []byte(strings.ReplaceAll(body, "HUMAN", human))
	}
	return files
}

// initNext is the command after init. Setup copies the default folder into a
// new gateway; a gateway that runs takes the policy only by staging.
func initNext(dir string) string {
	stage := "vakhter policy stage"
	if dir != defaultPolicyDir() {
		stage += " " + shQuote(dir)
	}
	switch {
	case isSocket(defaultSocket()):
		return stage + " && vakhter policy approve"
	case dir == defaultPolicyDir():
		return "sudo vakhter setup"
	}
	return "sudo vakhter setup && " + stage + " && vakhter policy approve"
}

// defaultPolicyDir is the policy source that init writes and policy stage
// reads when no folder is given.
func defaultPolicyDir() string { return filepath.Join(defaultHome(), "policy.d") }

// shQuote quotes s for a POSIX shell.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
