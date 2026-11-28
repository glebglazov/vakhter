package callers

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIssueIdentifyAndExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	store := Open(path)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// The store is open before the token exists: a new token works with no restart.
	if _, err := store.Identify("vkt_nope", now); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("err = %v", err)
	}
	tok, err := Open(path).Issue(Caller{"gleb", Human}, 0, now)
	if err != nil || !strings.HasPrefix(tok, "vkt_") {
		t.Fatalf("%q %v", tok, err)
	}
	short, err := Open(path).Issue(Caller{"bot", Agent}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}

	if c, err := store.Identify(tok, now.Add(1000*time.Hour)); err != nil || c != (Caller{"gleb", Human}) {
		t.Fatalf("%v %v", c, err)
	}
	if _, err := store.Identify(short, now.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Identify(short, now.Add(time.Hour)); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("err = %v", err)
	}
}

func TestFileHoldsOnlyHashes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	tok, _ := Open(path).Issue(Caller{"a", Agent}, 0, time.Now())
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), tok) {
		t.Fatal("token stored in the clear")
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestIssueRejectsBadCaller(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "t.json"))
	if _, err := s.Issue(Caller{"", Human}, 0, time.Now()); err == nil {
		t.Fatal("empty name accepted")
	}
	if _, err := s.Issue(Caller{"x", "robot"}, 0, time.Now()); err == nil {
		t.Fatal("bad kind accepted")
	}
}
