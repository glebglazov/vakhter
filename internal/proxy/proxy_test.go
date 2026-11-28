package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/gatewayca"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

const realSecret = "ghp_realsecret_0123456789abcdef"

// upstreamSeen is what the fake upstream got.
type upstreamSeen struct {
	mu    sync.Mutex
	auths []string
}

func (u *upstreamSeen) record(v string) { u.mu.Lock(); u.auths = append(u.auths, v); u.mu.Unlock() }
func (u *upstreamSeen) all() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.auths...)
}

type rig struct {
	gateway  *httptest.Server
	client   *http.Client
	upstream *upstreamSeen
	token    string
	auditLog string
	ca       *gatewayca.CA
}

func newRig(t *testing.T, upstreamHandler func(http.ResponseWriter, *http.Request, *upstreamSeen)) *rig {
	t.Helper()
	seen := &upstreamSeen{}
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHandler(w, r, seen)
	}))
	t.Cleanup(up.Close)
	upTransport := up.Client().Transport.(*http.Transport).Clone()
	upTransport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, up.Listener.Addr().String())
	}
	upTransport.TLSClientConfig.ServerName = "example.com" // the name in httptest's certificate

	home := t.TempDir()
	policyPath := filepath.Join(home, "policy.yaml")
	os.WriteFile(policyPath, []byte("tools:\n  github:\n    hosts: [api.github.com]\n    secret: op://Gateway/github/token\n"), 0o600)
	pol, err := policy.Load(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := secrets.Load(context.Background(), pol.References(), func(context.Context, secrets.Reference) (string, error) { return realSecret, nil })
	if err != nil {
		t.Fatal(err)
	}
	store := callers.Open(filepath.Join(home, "tokens.json"))
	token, err := store.Issue(callers.Caller{Name: "gleb", Kind: callers.Human}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := gatewayca.LoadOrCreate(home, pol.Hosts())
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(home, "audit.log")
	log, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })

	gw := httptest.NewServer(&Gateway{Policy: pol, Vault: vault, Callers: store, CA: ca, Audit: log, Upstream: upTransport})
	t.Cleanup(gw.Close)

	caPEM, _ := os.ReadFile(ca.CertPath())
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	gwURL, _ := url.Parse(gw.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(gwURL),
		TLSClientConfig: &tls.Config{RootCAs: roots, NextProtos: []string{"h2", "http/1.1"}},
	}}
	t.Cleanup(client.CloseIdleConnections)
	return &rig{gateway: gw, client: client, upstream: seen, token: token, auditLog: auditPath, ca: ca}
}

func (r *rig) get(t *testing.T, token string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "https://api.github.com/issues?state=open", nil)
	if token != "" {
		req.Header.Set("Authorization", "token "+token)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func echoHandler(w http.ResponseWriter, r *http.Request, seen *upstreamSeen) {
	got := r.Header.Get("Authorization")
	seen.record(got)
	w.Header().Set("X-Echo-Auth", got)
	io.WriteString(w, "you sent: "+got)
}

func TestSecretStaysInTheGateway(t *testing.T) {
	r := newRig(t, echoHandler)
	resp, body := r.get(t, r.token)

	if got := r.upstream.all(); len(got) != 1 || got[0] != "token "+realSecret {
		t.Fatalf("upstream got %q", got)
	}
	if resp.StatusCode != 200 || body != "you sent: token "+Redacted {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			if strings.Contains(k+v, realSecret) {
				t.Fatalf("secret in header %s", k)
			}
		}
	}
	if resp.Header.Get("X-Echo-Auth") != "token "+Redacted {
		t.Fatalf("echo header %q", resp.Header.Get("X-Echo-Auth"))
	}
	if resp.TLS == nil || resp.TLS.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("alpn %+v", resp.TLS)
	}

	entries := readAudit(t, r.auditLog)
	if len(entries) != 1 || entries[0]["outcome"] != "forwarded" || entries[0]["caller"] != "gleb" || entries[0]["path"] != "/issues" || entries[0]["tool"] != "github" {
		t.Fatalf("audit %v", entries)
	}
	raw, _ := os.ReadFile(r.auditLog)
	if strings.Contains(string(raw), realSecret) || strings.Contains(string(raw), r.token) {
		t.Fatal("audit log holds a secret or a gateway token")
	}
}

func TestUnknownTokenGets401AndNothingGoesUpstream(t *testing.T) {
	r := newRig(t, echoHandler)
	for name, token := range map[string]string{"unknown": "vkt_unknown", "none": ""} {
		resp, body := r.get(t, token)
		if resp.StatusCode != 401 || strings.Contains(body, realSecret) {
			t.Fatalf("%s: %d %q", name, resp.StatusCode, body)
		}
	}
	if got := r.upstream.all(); len(got) != 0 {
		t.Fatalf("upstream got %q", got)
	}
	entries := readAudit(t, r.auditLog)
	if len(entries) != 2 || entries[0]["outcome"] != "refused" || entries[1]["outcome"] != "refused" {
		t.Fatalf("audit %v", entries)
	}
	raw, _ := os.ReadFile(r.auditLog)
	if strings.Contains(string(raw), "vkt_unknown") {
		t.Fatal("audit log holds a gateway token")
	}
}

func TestSecretSplitAcrossReadsIsScrubbed(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, req *http.Request, seen *upstreamSeen) {
		fl := w.(http.Flusher)
		io.WriteString(w, "before "+realSecret[:10])
		fl.Flush()
		time.Sleep(20 * time.Millisecond)
		io.WriteString(w, realSecret[10:]+" after")
	})
	_, body := r.get(t, r.token)
	if body != "before "+Redacted+" after" {
		t.Fatalf("body %q", body)
	}
}

func TestUpstreamFailureIs502(t *testing.T) {
	r := newRig(t, echoHandler)
	r.gateway.Config.Handler.(*Gateway).Upstream = failingTransport{}
	resp, _ := r.get(t, r.token)
	if resp.StatusCode != 502 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if e := readAudit(t, r.auditLog); len(e) != 1 || e[0]["outcome"] != "error" {
		t.Fatalf("audit %v", e)
	}
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestLeafForAHostOutsideThePolicyDoesNotVerify(t *testing.T) {
	r := newRig(t, echoHandler)
	leaf, err := r.ca.Leaf("evil.example.com")
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := os.ReadFile(r.ca.CertPath())
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "evil.example.com"}); err == nil {
		t.Fatal("leaf verified")
	}
}

func TestPlainProxyRequestGets405(t *testing.T) {
	r := newRig(t, echoHandler)
	resp, err := r.client.Get("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestHostOfNoToolGetsABlindTunnel(t *testing.T) {
	r := newRig(t, echoHandler)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()

	conn, err := net.Dial("tcp", strings.TrimPrefix(r.gateway.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "CONNECT "+ln.Addr().String()+" HTTP/1.1\r\nHost: "+ln.Addr().String()+"\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("%q %v", buf, err)
	}
	conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for {
		e := readAudit(t, r.auditLog)
		if len(e) == 1 && e[0]["outcome"] == "tunnel" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit %v", e)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func readAudit(t *testing.T, path string) []map[string]any {
	t.Helper()
	raw, _ := os.ReadFile(path)
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}
