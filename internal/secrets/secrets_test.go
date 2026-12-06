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
	for _, out := range []string{fmt.Sprintf("%v", s), fmt.Sprintf("%s", s), fmt.Sprintf("%#v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%v", []Secret{s}), fmt.Sprintf("%v", Vault{ID{Tool: "t", Name: "n"}: s})} {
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
	_, err := Load(context.Background(), map[ID]Location{{Tool: "t", Name: "good"}: {Reference: "op://v/good/f"}, {Tool: "t", Name: "bad1"}: {Reference: "op://v/bad/f"}, {Tool: "t", Name: "bad2"}: {Source: Source{Name: "work", Account: "work.1password.eu"}, Reference: "op://v/bad2/f"}}, resolve)
	if err == nil ||
		!strings.Contains(err.Error(), "t/bad1 (op://v/bad/f): authorization prompt dismissed") ||
		!strings.Contains(err.Error(), "t/bad2 (op://v/bad2/f in work): authorization prompt dismissed") ||
		strings.Contains(err.Error(), "t/good") {
		t.Fatalf("err = %v", err)
	}
	v, err := Load(context.Background(), map[ID]Location{{Tool: "t", Name: "good"}: {Reference: "op://v/good/f"}}, resolve)
	if err != nil || v[ID{Tool: "t", Name: "good"}].Value() != "g00d-secret" {
		t.Fatalf("%v %v", v, err)
	}
}

func TestOnePasswordReadsAsTheOwnerFromTheAccountWithNoServiceAccountToken(t *testing.T) {
	// A fake op that prints its arguments and the token in place of a secret.
	fakeOp(t, `printf 'args=%s token=[%s]' "$*" "$OP_SERVICE_ACCOUNT_TOKEN"`)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_made-up")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "")
	store, ok := StoreOf("1password")
	if !ok {
		t.Fatal("no 1password store")
	}
	got, err := store.ReadAsOwner(context.Background(), Source{Name: "work", Kind: "1password", Account: "work.1password.eu"}, "op://Backend/item/password")
	if want := "args=read --no-newline --account work.1password.eu op://Backend/item/password token=[]"; err != nil || got != want {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestOnePasswordCheckRefusesWhatItCannotRead(t *testing.T) {
	store, _ := StoreOf("1password")
	if store.CheckReference("aws://secret") == nil || store.CheckReference("op://V/i/f") != nil {
		t.Error("CheckReference does not tell a 1Password reference from another")
	}
	if store.CheckSource(Source{Name: "work"}) == nil || store.CheckSource(Source{Name: "work", Account: "a.1password.eu"}) != nil {
		t.Error("CheckSource does not require an account")
	}
}

func TestServiceAccountsRefusesAKindWithNoStore(t *testing.T) {
	_, err := ServiceAccounts(t.TempDir(), "/h")(context.Background(), Location{Source: Source{Name: "work", Kind: "vault"}, Reference: "x"})
	if err == nil || !strings.Contains(err.Error(), `no store reads the kind "vault"`) {
		t.Fatalf("err = %v", err)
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
	got, err := resolve(context.Background(), Location{Source: Source{Name: "work", Kind: "1password", Account: "work.1password.eu"}, Reference: "op://V/i/f"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "args=read --no-newline op://V/i/f home=/op/home zero=zero-work env=") {
		t.Fatalf("got %q", got)
	}
	if strings.Contains(got, "--account") || strings.Contains(got, "SOME_OTHER") {
		t.Fatalf("got %q", got)
	}
	got, err = resolve(context.Background(), Location{Source: Source{Name: "home", Kind: "1password"}, Reference: "op://V/i/f"})
	if err != nil || !strings.Contains(got, "zero=zero-home env=") {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestServiceAccountsNamesTheCommandThatMakesAMissingZero(t *testing.T) {
	fakeOp(t, "echo should not run; exit 1\n")
	_, err := ServiceAccounts(t.TempDir(), "/h")(context.Background(), Location{Source: Source{Name: "work", Kind: "1password"}, Reference: "op://V/i/f"})
	if err == nil || err.Error() != "source work has no secret zero: run sudo vakhter source set work" {
		t.Fatalf("err = %v", err)
	}
}

func TestServiceAccountsRefusesANameThatLeavesTheFolder(t *testing.T) {
	for _, name := range []string{"", "../x", "a/b", ".hidden"} {
		_, err := ServiceAccounts(t.TempDir(), "/h")(context.Background(), Location{Source: Source{Name: name, Kind: "1password"}, Reference: "op://V/i/f"})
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
	_, err := ServiceAccounts(dir, "/h")(context.Background(), Location{Source: Source{Name: "work", Kind: "1password"}, Reference: "op://V/i/f"})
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

func TestAnIDWithAPartPrintsAndParsesBack(t *testing.T) {
	id := ID{Tool: "aws", Name: "tds"}.With(MFASeed)
	back, err := ParseID(id.String())
	if id.String() != "aws/tds/mfa" || err != nil || back != id {
		t.Fatalf("%s -> %v %v", id, back, err)
	}
	named := ID{Tool: "google", Name: "you"}.With("client_id")
	if back, err := ParseID(named.String()); named.String() != "google/you/client_id" || err != nil || back != named {
		t.Fatalf("%s -> %v %v", named, back, err)
	}
	for _, bad := range []string{"aws/tds/mfa/x", "aws//mfa", "aws/tds/1x", "aws/tds/a-b", "aws/tds/"} {
		if _, err := ParseID(bad); err == nil {
			t.Errorf("%q parses", bad)
		}
	}
}
