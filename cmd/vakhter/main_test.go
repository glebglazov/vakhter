package main

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestTokenIssue(t *testing.T) {
	home := t.TempDir()
	var out bytes.Buffer
	if err := run(context.Background(), []string{"token", "issue", "--home", home, "--name", "gleb", "--kind", "human", "--ttl", "12h"}, &out, nil); err != nil {
		t.Fatal(err)
	}
	tok := strings.TrimSpace(out.String())
	data, _ := os.ReadFile(filepath.Join(home, "tokens.json"))
	if !strings.HasPrefix(tok, "vkt_") || strings.Contains(string(data), tok) {
		t.Fatalf("token %q, file %s", tok, data)
	}
}

func TestFlagsAreChecked(t *testing.T) {
	home := t.TempDir()
	for name, args := range map[string][]string{
		"no kind":      {"token", "issue", "--home", home, "--name", "x"},
		"bad kind":     {"token", "issue", "--home", home, "--name", "x", "--kind", "robot"},
		"no name":      {"token", "issue", "--home", home, "--kind", "agent"},
		"non loopback": {"serve", "--home", home, "--listen", "0.0.0.0:7841"},
		"no command":   {},
	} {
		if err := run(context.Background(), args, &bytes.Buffer{}, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestServeStartsAndPrintsTheCAPath(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, "policy.yaml"), []byte("tools:\n  github:\n    hosts: [api.github.com]\n    secret: op://Gateway/github/token\n"), 0o600)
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
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, "policy.yaml"), []byte("tools:\n  github:\n    hosts: [api.github.com]\n    secret: op://Gateway/github/token\n"), 0o600)
	resolve := func(context.Context, secrets.Reference) (string, error) { return "", context.DeadlineExceeded }
	err := run(context.Background(), []string{"serve", "--home", home, "--listen", "127.0.0.1:0"}, &bytes.Buffer{}, resolve)
	if err == nil || !strings.Contains(err.Error(), "github (op://Gateway/github/token): context deadline exceeded") {
		t.Fatalf("err = %v", err)
	}
}
