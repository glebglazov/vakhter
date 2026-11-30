package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/secrets"
)

// servedGateway runs serve on a home and gives a client that sends its HTTPS
// through it and trusts its CA.
type servedGateway struct {
	home     string
	out      *syncBuf
	client   *http.Client
	mu       sync.Mutex
	resolved map[secrets.Reference]int
}

func serveHome(t *testing.T, body string) *servedGateway {
	t.Helper()
	old := reloadEvery
	reloadEvery = 10 * time.Millisecond
	t.Cleanup(func() { reloadEvery = old })

	g := &servedGateway{home: homeWithPolicy(t, body), out: &syncBuf{}, resolved: map[secrets.Reference]int{}}
	resolve := func(_ context.Context, at secrets.Location) (string, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.resolved[at.Reference]++
		return "s3cr3t-" + string(at.Reference), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"serve", "--home", g.home, "--listen", "127.0.0.1:0"}, g.out, resolve)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	var addr string
	for deadline := time.Now().Add(5 * time.Second); addr == "" && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, a, ok := strings.Cut(g.out.String(), "listening on "); ok {
			addr = strings.TrimSpace(a)
		}
	}
	if addr == "" {
		t.Fatalf("serve did not start: %q", g.out.String())
	}
	caPEM, _ := os.ReadFile(filepath.Join(g.home, "ca.pem"))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	proxyURL, _ := url.Parse("http://" + addr)
	g.client = &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: roots}}}
	t.Cleanup(g.client.CloseIdleConnections)
	return g
}

// call sends one GitHub call with a gateway token. Each answer in these tests
// is a refusal of the gateway, so nothing goes to GitHub.
func (g *servedGateway) call(t *testing.T, token string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "token "+token)
	resp, err := g.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// rewrite changes the policy file and waits for the audit line of the reload.
func (g *servedGateway) rewrite(t *testing.T, body string) map[string]any {
	t.Helper()
	before := len(auditLines(t, g.home))
	if err := os.WriteFile(filepath.Join(g.home, "policy.d", "all.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		for _, l := range auditLines(t, g.home)[before:] {
			if l["outcome"] == "reloaded" || l["reason"] == "policy reload failed" {
				return l
			}
		}
	}
	t.Fatalf("no reload line; serve said %q", g.out.String())
	return nil
}

func TestServeReloadsThePolicyWhenAFileChanges(t *testing.T) {
	g := serveHome(t, testPolicy)
	token, _, err := issue(t, g.home, "--as", "gleb")
	if err != nil {
		t.Fatal(err)
	}
	if status, body := g.call(t, token+"#agent"); status != http.StatusForbidden || !strings.Contains(body, "no grant for secret agent") {
		t.Fatalf("before: %d %s", status, body)
	}

	// A new grant of a secret that is already loaded works at once.
	line := g.rewrite(t, strings.Replace(testPolicy, "grants: {github: you}", "grants: {github: [you, agent]}", 1))
	if line["outcome"] != "reloaded" || !hasChange(line, "+gleb github/agent") {
		t.Fatalf("reload line %v", line)
	}
	if status, body := g.call(t, token); status != http.StatusForbidden || !strings.Contains(body, "#agent or #you") {
		t.Fatalf("after the grant: %d %s", status, body)
	}

	// A policy that is not valid, and one with a host the CA does not cover,
	// leave the old policy in place.
	if line := g.rewrite(t, "tools: [not, a, map]\n"); line["outcome"] != "error" {
		t.Fatalf("bad policy: %v", line)
	}
	if line := g.rewrite(t, strings.Replace(testPolicy, "hosts: [api.github.com]", "hosts: [api.github.com, uploads.github.com]", 1)); line["outcome"] != "error" || !strings.Contains(g.out.String(), "does not cover hosts [uploads.github.com]") {
		t.Fatalf("new host: %v, serve said %q", line, g.out.String())
	}
	if status, body := g.call(t, token); status != http.StatusForbidden || !strings.Contains(body, "#agent or #you") {
		t.Fatalf("a failed reload changed the policy: %d %s", status, body)
	}

	// A changed reference of a granted secret is read again.
	line = g.rewrite(t, strings.Replace(testPolicy, "op://Gateway/github-you/token", "op://Gateway/github-you/token2", 1))
	if !hasChange(line, "-gleb github/agent") || !hasChange(line, "github/you now reads op://Gateway/github-you/token2") {
		t.Fatalf("reload line %v", line)
	}

	// A removed grant stops at once.
	line = g.rewrite(t, strings.Replace(testPolicy, "grants: {github: you}", "grants: {}", 1))
	if !hasChange(line, "-gleb github/you") {
		t.Fatalf("reload line %v", line)
	}
	if status, body := g.call(t, token); status != http.StatusForbidden || !strings.Contains(body, "no grant for this tool") {
		t.Fatalf("after the removal: %d %s", status, body)
	}

	// Each reference was read once: a reload reads only what is new.
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.resolved["op://Gateway/github-you/token"] != 1 || g.resolved["op://Gateway/github-agent/token"] != 1 || g.resolved["op://Gateway/github-you/token2"] != 1 {
		t.Fatalf("resolved %v", g.resolved)
	}
	if strings.Contains(g.out.String(), "s3cr3t") {
		t.Fatalf("serve printed a secret: %q", g.out.String())
	}
}

func hasChange(line map[string]any, want string) bool {
	changes, _ := line["changes"].([]any)
	for _, c := range changes {
		if c == want {
			return true
		}
	}
	return false
}

func TestAReloadReadsTheSecretsOfASourceAgainWhenItsAccountChanges(t *testing.T) {
	withSource := func(account string) string {
		return "sources:\n  personal: {kind: 1password, account: " + account + "}\n" + testPolicy
	}
	g := serveHome(t, withSource("my.1password.com"))
	line := g.rewrite(t, withSource("other.1password.com"))
	if line["outcome"] != "reloaded" || !hasChange(line, "source personal now reads 1password account other.1password.com") {
		t.Fatalf("reload line %v", line)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.resolved["op://Gateway/github-you/token"] != 2 {
		t.Fatalf("resolved %v", g.resolved)
	}
}
