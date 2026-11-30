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
