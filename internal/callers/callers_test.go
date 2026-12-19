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
	tok, err := Open(path).Issue("gleb", "", "", 0, now)
	if err != nil || !strings.HasPrefix(tok, "vkt_") {
		t.Fatalf("%q %v", tok, err)
	}
	short, err := Open(path).Issue("bot", "", "", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}

	if c, err := store.Identify(tok, now.Add(1000*time.Hour)); err != nil || c.Name != "gleb" {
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
	tok, _ := Open(path).Issue("a", "", "", 0, time.Now())
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), tok) {
		t.Fatal("token stored in the clear")
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestIssueRejectsEmptyName(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "t.json"))
	if _, err := s.Issue("", "", "", 0, time.Now()); err == nil {
		t.Fatal("empty name accepted")
	}
}

func TestFileHasNoKind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	Open(path).Issue("a", "", "", 0, time.Now())
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "kind") {
		t.Fatalf("the policy owns the kind: %s", data)
	}
}

func TestASessionNamesItsTokenAndIdentityHasNoToken(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "tokens.json"))
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tok, err := store.Issue("coding", "s-1", "", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	who, err := store.Identify(tok, now)
	if err != nil || who.Name != "coding" || who.Session != "s-1" || !who.Expires.Equal(now.Add(time.Hour)) {
		t.Fatalf("%+v %v", who, err)
	}
	if strings.Contains(who.Key, tok) || who.Key == "" {
		t.Fatalf("key = %q", who.Key)
	}
	list, _ := store.List()
	if len(list) != 1 || list[0].Session != "s-1" || list[0].ID != TokenID(tok) {
		t.Fatalf("%+v", list)
	}
}

func TestASessionTokenEndsOnlyAfterItsIdleTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tok, err := Open(path).Issue("coding", "s-1", "", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	store := Open(path)
	// Used every 50 minutes, it outlives the hour from its issue.
	for _, at := range []time.Duration{50 * time.Minute, 100 * time.Minute, 150 * time.Minute} {
		who, err := store.Identify(tok, now.Add(at))
		if err != nil || !who.Expires.Equal(now.Add(at+time.Hour)) {
			t.Fatalf("at %s: %+v %v", at, who, err)
		}
	}
	// The new end is in the file: a restarted gateway and token list see it.
	list, _ := Open(path).List()
	if len(list) != 1 || !list[0].Expires.Equal(now.Add(210*time.Minute)) {
		t.Fatalf("%+v", list)
	}
	if _, err := Open(path).Identify(tok, now.Add(209*time.Minute)); err != nil {
		t.Fatalf("after a restart: %v", err)
	}
	// An hour with no use ends it.
	if _, err := store.Identify(tok, now.Add(270*time.Minute)); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("err = %v", err)
	}
}

func TestATokenWithNoSessionDoesNotSlide(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tok, _ := Open(path).Issue("gleb", "", "", time.Hour, now)
	store := Open(path)
	if _, err := store.Identify(tok, now.Add(50*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Identify(tok, now.Add(time.Hour)); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("err = %v", err)
	}
}
