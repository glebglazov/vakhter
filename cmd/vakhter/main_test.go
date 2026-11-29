package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/secrets"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

const testPolicy = `
tools:
  github:
    hosts: [api.github.com]
    header: Authorization
    secrets:
      agent: op://Gateway/github-agent/token
      you: op://Gateway/github-you/token
callers:
  gleb:
    kind: human
    grants: {github: you}
  coding:
    kind: agent
    session_ttl: 12h
    grants: {github: agent}
  triage:
    kind: agent
    proof: approval
    grants: {github: agent}
`

// homeWithPolicy makes a home whose policy.d has one file.
func homeWithPolicy(t *testing.T, body string) string {
	t.Helper()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "policy.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "policy.d", "all.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

// issue runs `token issue` and returns the token and the expiry stored for it.
func issue(t *testing.T, home string, args ...string) (token string, expires *time.Time, err error) {
	t.Helper()
	var out bytes.Buffer
	args = append([]string{"token", "issue", "--home", home}, args...)
	if err := run(context.Background(), args, &out, nil); err != nil {
		return "", nil, err
	}
	token = strings.TrimSpace(out.String())
	data, _ := os.ReadFile(filepath.Join(home, "tokens.json"))
	if !strings.HasPrefix(token, "vkt_") || strings.Contains(string(data), token) {
		t.Fatalf("token %q, file %s", token, data)
	}
	var entries []struct {
		Name    string     `json:"name"`
		Kind    string     `json:"kind"`
		Expires *time.Time `json:"expires"`
	}
	if err := json.Unmarshal(data, &entries); err != nil || len(entries) == 0 {
		t.Fatalf("%v %s", err, data)
	}
	last := entries[len(entries)-1]
	if last.Kind != "" {
		t.Fatalf("the token file holds a kind: %s", data)
	}
	return token, last.Expires, nil
}

func TestAgentTokenExpiresAtSessionTTL(t *testing.T) {
	home := homeWithPolicy(t, testPolicy)
	before := time.Now()
	_, exp, err := issue(t, home, "--as", "coding")
	if err != nil || exp == nil {
		t.Fatalf("%v %v", exp, err)
	}
	if d := exp.Sub(before); d < 12*time.Hour || d > 12*time.Hour+time.Minute {
		t.Fatalf("expires in %v", d)
	}
	_, exp, err = issue(t, home, "--as", "coding", "--ttl", "1h")
	if err != nil || exp == nil || exp.Sub(before) > time.Hour+time.Minute {
		t.Fatalf("%v %v", exp, err)
	}
}

func TestHumanTokenLasts30DaysUnlessAsked(t *testing.T) {
	home := homeWithPolicy(t, testPolicy)
	before := time.Now()
	if _, exp, err := issue(t, home, "--as", "gleb"); err != nil || exp == nil || exp.Sub(before) < 30*24*time.Hour || exp.Sub(before) > 30*24*time.Hour+time.Minute {
		t.Fatalf("%v %v", exp, err)
	}
	if _, exp, err := issue(t, home, "--as", "gleb", "--ttl", "1h"); err != nil || exp == nil {
		t.Fatalf("%v %v", exp, err)
	}
}

func TestTokenIssueRefusals(t *testing.T) {
	home := homeWithPolicy(t, testPolicy)
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"ttl past session_ttl": {[]string{"--as", "coding", "--ttl", "13h"}, "session_ttl"},
		"needs approval":       {[]string{"--as", "triage"}, "approval"},
		"unknown caller":       {[]string{"--as", "nobody"}, "no caller"},
		"no caller":            {nil, "--as is required"},
		"negative ttl":         {[]string{"--as", "gleb", "--ttl", "-1h"}, "negative"},
		"old flags":            {[]string{"--name", "gleb", "--kind", "human"}, "flag provided but not defined"},
	} {
		_, _, err := issue(t, home, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if data, _ := os.ReadFile(filepath.Join(home, "tokens.json")); len(data) != 0 {
		t.Fatalf("a refused request stored a token: %s", data)
	}
}

func TestPolicyShowPrintsTheJoinedPolicyWithFiles(t *testing.T) {
	home := homeWithPolicy(t, testPolicy)
	var out bytes.Buffer
	if err := run(context.Background(), []string{"policy", "show", "--home", home}, &out, nil); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(home, "policy.d", "all.yaml")
	for _, want := range []string{
		"github (" + file + ")", "hosts: api.github.com", "agent: op://Gateway/github-agent/token", "you: op://Gateway/github-you/token",
		"coding (" + file + ")", "kind: agent", "session_ttl: 12h0m0s", "proof: approval", "github: you",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
}

func TestFlagsAreChecked(t *testing.T) {
	home := t.TempDir()
	for name, args := range map[string][]string{
		"non loopback": {"serve", "--home", home, "--listen", "0.0.0.0:7841"},
		"no command":   {},
	} {
		if err := run(context.Background(), args, &bytes.Buffer{}, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestOldPolicyFileIsNotRead(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, "policy.yaml"), []byte("tools:\n  github:\n    hosts: [api.github.com]\n    header: Authorization\n    secret: op://Gateway/github/token\n"), 0o600)
	for _, args := range [][]string{{"serve", "--listen", "127.0.0.1:0"}, {"token", "issue", "--as", "gleb"}} {
		err := run(context.Background(), append(args, "--home", home), &bytes.Buffer{}, nil)
		if err == nil || !strings.Contains(err.Error(), "policy.d") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
}

func TestServeStartsAndPrintsTheCAPath(t *testing.T) {
	home := homeWithPolicy(t, testPolicy)
	resolve := func(context.Context, secrets.Reference) (string, error) { return "s3cr3t", nil }

	ctx, cancel := context.WithCancel(context.Background())
	out := &syncBuf{}
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"serve", "--home", home, "--listen", "127.0.0.1:0"}, out, resolve) }()

	var addr string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, a, ok := strings.Cut(out.String(), "listening on "); ok {
			addr = strings.TrimSpace(a)
			break
		}
	}
	if addr == "" {
		t.Fatalf("serve did not start: %q", out.String())
	}
	if !strings.Contains(out.String(), filepath.Join(home, "ca.pem")) {
		t.Fatalf("no CA path in %q", out.String())
	}
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", resp.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestServeFailsWithEachToolAndItsReason(t *testing.T) {
	home := homeWithPolicy(t, testPolicy)
	resolve := func(context.Context, secrets.Reference) (string, error) { return "", context.DeadlineExceeded }
	err := run(context.Background(), []string{"serve", "--home", home, "--listen", "127.0.0.1:0"}, &bytes.Buffer{}, resolve)
	if err == nil || !strings.Contains(err.Error(), "github/agent (op://Gateway/github-agent/token): context deadline exceeded") {
		t.Fatalf("err = %v", err)
	}
}

func TestPolicyShowAsPrintsWhatEachHostGets(t *testing.T) {
	home := homeWithPolicy(t, testPolicy+`  other:
    kind: human
  ops:
    kind: human
    grants: {github: [you, agent]}
`)
	show := func(who string) (string, error) {
		var out bytes.Buffer
		err := run(context.Background(), []string{"policy", "show", "--as", who, "--home", home}, &out, nil)
		return out.String(), err
	}
	if got, err := show("coding"); err != nil || got != "api.github.com: gateway token in Authorization \u2192 github/agent\nother hosts: blind tunnel\n" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := show("ops"); err != nil || got != "api.github.com: gateway token in Authorization \u2192 github/<pick>, pick #agent or #you\nother hosts: blind tunnel\n" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := show("other"); err != nil || got != "api.github.com: 403, no grant\nother hosts: blind tunnel\n" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := show("nobody"); err == nil || !strings.Contains(err.Error(), "no caller") {
		t.Fatalf("err = %v", err)
	}
}

func TestRunFillsTheEnvAndExecsTheCommand(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, "ca.pem"), []byte("CA\n"), 0o600)
	roots := filepath.Join(t.TempDir(), "roots.pem")
	os.WriteFile(roots, []byte("ROOTS\n"), 0o600)
	t.Setenv("SSL_CERT_FILE", roots)
	t.Setenv("VAKHTER_TOKEN", "vkt_abc")
	t.Setenv("NR_KEY", "vakhter://newrelic#prod")

	var gotPath string
	var gotArgv, gotEnv []string
	execCommand = func(path string, argv, env []string) error {
		gotPath, gotArgv, gotEnv = path, argv, env
		return nil
	}
	t.Cleanup(func() { execCommand = syscall.Exec })

	err := run(context.Background(), []string{"run", "--home", home, "--", "env", "-0"}, &bytes.Buffer{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(gotPath) != "env" || !slices.Equal(gotArgv, []string{"env", "-0"}) {
		t.Fatalf("exec %q %q", gotPath, gotArgv)
	}
	for _, want := range []string{"NR_KEY=vkt_abc#prod", "HTTPS_PROXY=http://127.0.0.1:7841", "NODE_EXTRA_CA_CERTS=" + filepath.Join(home, "ca.pem"), "SSL_CERT_FILE=" + filepath.Join(home, "ca-bundle.pem")} {
		if !slices.Contains(gotEnv, want) {
			t.Errorf("env lacks %q", want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(home, "ca-bundle.pem")); string(b) != "ROOTS\nCA\n" {
		t.Fatalf("bundle %q", b)
	}
}

func TestRunRefusals(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VAKHTER_TOKEN", "")
	t.Setenv("NR_KEY", "vakhter://newrelic")
	execCommand = func(string, []string, []string) error { t.Fatal("exec called"); return nil }
	t.Cleanup(func() { execCommand = syscall.Exec })
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no token":   {[]string{"run", "--home", home, "--", "env"}, "VAKHTER_TOKEN is not set"},
		"no command": {[]string{"run", "--home", home}, "usage"},
	} {
		if err := run(context.Background(), tc.args, &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	t.Setenv("VAKHTER_TOKEN", "vkt_abc")
	t.Setenv("SSL_CERT_FILE", os.DevNull)
	if err := run(context.Background(), []string{"run", "--home", home, "--", "env"}, &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), "vakhter serve") {
		t.Errorf("no ca.pem: err = %v", err)
	}
}
