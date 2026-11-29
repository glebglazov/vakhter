package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/callers"
)

// auditLines reads the audit log of a home as JSON objects.
func auditLines(t *testing.T, home string) []map[string]any {
	t.Helper()
	f, err := os.Open(filepath.Join(home, "audit.log"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("%v: %s", err, sc.Bytes())
		}
		out = append(out, m)
	}
	return out
}

func vakhter(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(context.Background(), args, &out, nil)
	return out.String(), err
}

func TestTokenIssueAndRevokeWriteAuditLinesWithTheIDOnly(t *testing.T) {
	home := homeWithPolicy(t, testPolicy)
	token, _, err := issue(t, home, "--as", "coding")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vakhter(t, "token", "revoke", "--home", home, token); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(home, "audit.log"))
	if strings.Contains(string(data), token) {
		t.Fatalf("the audit log holds the token: %s", data)
	}
	lines := auditLines(t, home)
	id := callers.TokenID(token)
	if len(lines) != 2 ||
		lines[0]["outcome"] != "issued" || lines[0]["caller"] != "coding" || lines[0]["caller_kind"] != "agent" || lines[0]["token"] != id || lines[0]["expires"] == nil ||
		lines[1]["outcome"] != "revoked" || lines[1]["caller"] != "coding" || lines[1]["token"] != id {
		t.Fatalf("audit: %s", data)
	}
}

func TestRevokedTokenStopsAndListShowsTheRest(t *testing.T) {
	home := homeWithPolicy(t, testPolicy)
	gleb1, _, _ := issue(t, home, "--as", "gleb")
	gleb2, _, _ := issue(t, home, "--as", "gleb")
	agent, _, _ := issue(t, home, "--as", "coding")
	store := callers.Open(filepath.Join(home, "tokens.json"))
	if _, err := store.Identify(agent, time.Now()); err != nil {
		t.Fatal(err) // the store has read the file before the revoke
	}

	out, err := vakhter(t, "token", "revoke", "--home", home, callers.TokenID(agent))
	if err != nil || out != "revoked "+callers.TokenID(agent)+"  coding\n" {
		t.Fatalf("%q %v", out, err)
	}
	if _, err := store.Identify(agent, time.Now()); !errors.Is(err, callers.ErrUnknownToken) {
		t.Fatalf("a revoked token still works: %v", err)
	}

	out, err = vakhter(t, "token", "list", "--home", home)
	if err != nil || strings.Count(out, "\n") != 2 || !strings.Contains(out, callers.TokenID(gleb1)+"  gleb  expires ") || !strings.Contains(out, callers.TokenID(gleb2)) || strings.Contains(out, "vkt_") {
		t.Fatalf("list: %q %v", out, err)
	}

	if _, err := vakhter(t, "token", "revoke", "--home", home, "--as", "gleb"); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{gleb1, gleb2} {
		if _, err := store.Identify(tok, time.Now()); !errors.Is(err, callers.ErrUnknownToken) {
			t.Fatalf("revoke --as left a token: %v", err)
		}
	}
	if out, err := vakhter(t, "token", "list", "--home", home); err != nil || out != "" {
		t.Fatalf("list after revoke: %q %v", out, err)
	}
}

func TestTokenRevokeRefusals(t *testing.T) {
	home := homeWithPolicy(t, testPolicy)
	issue(t, home, "--as", "gleb")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"nothing":      {nil, "either --as NAME or token IDs"},
		"both":         {[]string{"--as", "gleb", "0123abcd"}, "either --as NAME or token IDs"},
		"not an ID":    {[]string{"secret-looking-value"}, "not a token ID"},
		"no match":     {[]string{"0123abcd"}, "no token matches"},
		"no such name": {[]string{"--as", "nobody"}, "no token matches"},
	} {
		_, err := vakhter(t, append([]string{"token", "revoke", "--home", home}, tc.args...)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "secret-looking-value") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if out, _ := vakhter(t, "token", "list", "--home", home); strings.Count(out, "\n") != 1 {
		t.Fatalf("a refused revoke removed a token: %q", out)
	}
}
