package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecretNeverPrints(t *testing.T) {
	s := Secret{value: "s3cr3t"}
	for _, out := range []string{fmt.Sprintf("%v", s), fmt.Sprintf("%s", s), fmt.Sprintf("%#v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%v", []Secret{s}), fmt.Sprintf("%v", Vault{ID{"t", "n"}: s})} {
		if strings.Contains(out, "s3cr3t") {
			t.Fatalf("leak: %s", out)
		}
	}
	if s.Value() != "s3cr3t" {
		t.Fatal("Value lost")
	}
}

func TestLoadNamesEachFailedSecretWithItsReasonAndNoValue(t *testing.T) {
	resolve := func(_ context.Context, at Location) (string, error) {
		if strings.Contains(string(at.Reference), "bad") {
			return "", errors.New("authorization prompt dismissed")
		}
		return "g00d-secret", nil
	}
	_, err := Load(context.Background(), map[ID]Location{{"t", "good"}: {Reference: "op://v/good/f"}, {"t", "bad1"}: {Reference: "op://v/bad/f"}, {"t", "bad2"}: {Source: Source{Name: "work", Account: "work.1password.eu"}, Reference: "op://v/bad2/f"}}, resolve)
	if err == nil ||
		!strings.Contains(err.Error(), "t/bad1 (op://v/bad/f): authorization prompt dismissed") ||
		!strings.Contains(err.Error(), "t/bad2 (op://v/bad2/f in work): authorization prompt dismissed") ||
		strings.Contains(err.Error(), "t/good") {
		t.Fatalf("err = %v", err)
	}
	v, err := Load(context.Background(), map[ID]Location{{"t", "good"}: {Reference: "op://v/good/f"}}, resolve)
	if err != nil || v[ID{"t", "good"}].Value() != "g00d-secret" {
		t.Fatalf("%v %v", v, err)
	}
}

func TestOpCLIReadsFromTheAccountOfTheSource(t *testing.T) {
	bin := t.TempDir()
	// A fake op that prints its arguments in place of a secret.
	if err := os.WriteFile(filepath.Join(bin, "op"), []byte("#!/bin/sh\nprintf '%s ' \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for at, want := range map[Location]string{
		{Reference: "op://Backend/item/password"}:                                                             "read --no-newline op://Backend/item/password ",
		{Source: Source{Name: "work", Account: "work.1password.eu"}, Reference: "op://Backend/item/password"}: "read --no-newline --account work.1password.eu op://Backend/item/password ",
	} {
		if got, err := OpCLI(context.Background(), at); err != nil || got != want {
			t.Errorf("%s: got %q, %v", at, got, err)
		}
	}
}

// fakeOp puts an `op` on PATH that prints what a caller can observe: its
// arguments, and its env as op would see it. The zeros in these tests are
// made-up values, so the fake may print them.
func fakeOp(t *testing.T, script string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "op"), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestServiceAccountsReadsWithTheZeroOfItsSourceOnly(t *testing.T) {
	fakeOp(t, `printf 'args=%s home=%s zero=%s env=%s' "$*" "$HOME" "$OP_SERVICE_ACCOUNT_TOKEN" "$(env | cut -d= -f1 | sort | tr '\n' ,)"`)
	t.Setenv("SOME_OTHER", "x")
	dir := t.TempDir()
	for name, zero := range map[string]string{"work": "zero-work\n", "home": "zero-home"} {
		if err := WriteZero(dir, name, []byte(zero)); err != nil {
			t.Fatal(err)
		}
	}
	resolve := ServiceAccounts(dir, "/op/home")
	got, err := resolve(context.Background(), Location{Source: Source{Name: "work", Account: "work.1password.eu"}, Reference: "op://V/i/f"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "args=read --no-newline op://V/i/f home=/op/home zero=zero-work env=") {
		t.Fatalf("got %q", got)
	}
	if strings.Contains(got, "--account") || strings.Contains(got, "SOME_OTHER") {
		t.Fatalf("got %q", got)
	}
	got, err = resolve(context.Background(), Location{Source: Source{Name: "home"}, Reference: "op://V/i/f"})
	if err != nil || !strings.Contains(got, "zero=zero-home env=") {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestServiceAccountsNamesTheCommandThatMakesAMissingZero(t *testing.T) {
	fakeOp(t, "echo should not run; exit 1\n")
	_, err := ServiceAccounts(t.TempDir(), "/h")(context.Background(), Location{Source: Source{Name: "work"}, Reference: "op://V/i/f"})
	if err == nil || err.Error() != "source work has no secret zero: run sudo vakhter source set work" {
		t.Fatalf("err = %v", err)
	}
}

func TestServiceAccountsRefusesANameThatLeavesTheFolder(t *testing.T) {
	for _, name := range []string{"", "../x", "a/b", ".hidden"} {
		_, err := ServiceAccounts(t.TempDir(), "/h")(context.Background(), Location{Source: Source{Name: name}, Reference: "op://V/i/f"})
		if err == nil {
			t.Errorf("name %q was accepted", name)
		}
	}
}

func TestServiceAccountsErrorHasNoZeroValue(t *testing.T) {
	// op fails and echoes its token, as a bad client might.
	fakeOp(t, "echo \"bad token $OP_SERVICE_ACCOUNT_TOKEN\" >&2; exit 1\n")
	dir := t.TempDir()
	const zero = "ops_ZERO-VALUE-123"
	if err := WriteZero(dir, "work", []byte(zero)); err != nil {
		t.Fatal(err)
	}
	_, err := ServiceAccounts(dir, "/h")(context.Background(), Location{Source: Source{Name: "work"}, Reference: "op://V/i/f"})
	if err == nil || strings.Contains(err.Error(), zero) || !strings.Contains(err.Error(), "bad token") {
		t.Fatalf("err = %v", err)
	}
}

func TestWriteZeroIsPrivateAtomicAndChecksTheName(t *testing.T) {
	dir := t.TempDir()
	if err := WriteZero(dir, "work", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := WriteZero(dir, "work", []byte("two")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "work"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "work")); string(b) != "two" {
		t.Fatalf("content %q", b)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Fatalf("a temp file is left: %v", left)
	}
	for _, name := range []string{"", "../x", "a/b", ".h"} {
		if WriteZero(dir, name, []byte("v")) == nil {
			t.Errorf("name %q was accepted", name)
		}
	}
	if WriteZero(dir, "e", []byte("\n")) == nil {
		t.Error("an empty zero was accepted")
	}
}
