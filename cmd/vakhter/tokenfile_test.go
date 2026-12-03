package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/policy"
)

// ownerHome points the user's config folder, where the token file goes, at a
// temp folder.
func ownerHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	return defaultHome()
}

func issueAnswers(kind policy.Kind, token string, expires time.Time) func(control.Request) []control.Reply {
	return func(req control.Request) []control.Reply {
		return []control.Reply{result(control.IssueResult{Token: token, Kind: kind, Expires: expires})}
	}
}

func TestAHumanTokenGoesToAFileAndOnlyItsPathAndExpiryArePrinted(t *testing.T) {
	dir := ownerHome(t)
	expires := time.Now().Add(30 * 24 * time.Hour)
	g := startFakeGateway(t, issueAnswers(policy.Human, "vkt_secret-human-token", expires))
	var out, errOut strings.Builder
	c := &cli{out: &out, errOut: &errOut, in: strings.NewReader("")}
	if err := run(context.Background(), []string{"token", "issue", "--as", "gleb", "--socket", g.socket}, c); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gleb.token")
	data, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(data)) != "vkt_secret-human-token" {
		t.Fatalf("%q %v", data, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if strings.Contains(out.String()+errOut.String(), "vkt_secret") {
		t.Errorf("the token is printed: %q %q", out.String(), errOut.String())
	}
	if want := "token file: " + path + "\nexpires: " + expires.Local().Format(time.RFC3339) + "\n"; out.String() != want {
		t.Errorf("stdout %q, want %q", out.String(), want)
	}
}

func TestAnAgentTokenStaysOnStdoutAndMakesNoFile(t *testing.T) {
	dir := ownerHome(t)
	g := startFakeGateway(t, issueAnswers(policy.Agent, "vkt_agent-token", time.Time{}))
	var out strings.Builder
	c := &cli{out: &out, errOut: &strings.Builder{}, in: strings.NewReader("")}
	if err := run(context.Background(), []string{"token", "issue", "--as", "coding", "--socket", g.socket}, c); err != nil {
		t.Fatal(err)
	}
	if out.String() != "vkt_agent-token\n" {
		t.Errorf("stdout %q", out.String())
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("a file folder was made for an agent token")
	}
}

func TestANewTokenReplacesTheOldFileAndLeavesNoTempFile(t *testing.T) {
	d := tokenDir{path: filepath.Join(t.TempDir(), "vakhter"), uid: os.Getuid(), gid: os.Getgid()}
	for _, token := range []string{"one", "two"} {
		if _, err := d.write("gleb", token); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(d.file("gleb"))
	entries, _ := os.ReadDir(d.path)
	if string(data) != "two\n" || len(entries) != 1 {
		t.Fatalf("%q %v", data, entries)
	}
}

func TestATokenFileNameCannotLeaveTheFolder(t *testing.T) {
	d := tokenDir{path: t.TempDir(), uid: -1, gid: -1}
	for _, name := range []string{"", "../x", "a/b", ".hidden"} {
		if _, err := d.write(name, "t"); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
}
