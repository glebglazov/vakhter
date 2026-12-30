package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

const (
	realSecret    = "ghp_realsecret_0123456789abcdef"  // github/you
	agentSecret   = "ghp_agentsecret_0123456789abcdef" // github/agent
	todoistSecret = "td_secret_0123456789abcdef"
	awsSecret     = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYLONGLIVEKEY" // aws/tds: the long-lived secret access key
)

const policyFile = `
tools:
  github:
    hosts: [api.github.com]
    header: Authorization
    secrets:
      agent: op://Gateway/github-agent/token
      you: op://Gateway/github-you/token
      unused: op://Gateway/github-unused/token
  todoist:
    hosts: [api.todoist.com]
    header: Authorization
    secrets:
      default: op://Gateway/todoist/token
  aws:
    kind: aws
    secrets:
      tds:
        reference: op://TDS/aws/secret_access_key
        access_key_id: AKIALONGLIVEDKEYID01
        role_arn: arn:aws:iam::123456789012:role/agent
      user:
        reference: op://TDS/aws/user_secret_access_key
        access_key_id: AKIALONGLIVEDKEYID02
      agent:
        reference: op://TDS/aws/secret_access_key
        access_key_id: AKIALONGLIVEDKEYID01
        session_policy:
          - {Effect: Allow, Action: s3:GetObject, Resource: "arn:aws:s3:::state/github/*"}
      scoped:
        reference: op://TDS/aws/secret_access_key
        access_key_id: AKIALONGLIVEDKEYID01
        role_arn: arn:aws:iam::123456789012:role/admin
        session_policy:
          - {Effect: Allow, Action: [s3:GetObject, s3:ListBucket], Resource: "*"}
      admin:
        reference: op://TDS/aws/user_secret_access_key
        access_key_id: AKIALONGLIVEDKEYID02
        duration: 15m
        mfa:
          serial: arn:aws:iam::412041701469:mfa/1Password
          reference: op://TDS/aws-mfa/one-time password
callers:
  gleb:
    kind: human
    grants: {github: you, todoist: default, aws: [tds, user]}
  awsagent:
    kind: agent
    grants: {aws: [agent, scoped]}
    ask: {aws/agent: session}
  tfagent:
    kind: agent
    grants: {aws: agent}
  coding:
    kind: agent
    grants: {github: agent}
  ops:
    kind: human
    grants: {github: [you, agent]}
  metered:
    kind: agent
    grants: {github: agent}
    ask: {github/agent: 15m}
  owner:
    kind: human
    grants: {aws: admin}
    ask: {aws/admin: 15m}
`

// resolve is the 1Password double. It fails the test when the gateway loads
// a secret that no grant names.
func resolve(t *testing.T) secrets.Resolver {
	return func(_ context.Context, at secrets.Location) (string, error) {
		switch at.Reference {
		case "op://Gateway/github-you/token":
			return realSecret, nil
		case "op://Gateway/github-agent/token":
			return agentSecret, nil
		case "op://Gateway/todoist/token":
			return todoistSecret, nil
		case "op://TDS/aws/secret_access_key", "op://TDS/aws/user_secret_access_key":
			return awsSecret, nil
		case "op://TDS/aws-mfa/one-time password":
			return mfaSeedURI, nil
		}
		t.Errorf("resolver asked for %s, which no grant names", at)
		return "", io.EOF
	}
}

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
	token    string // gleb, a human
	tokens   *callers.Store
	auditLog string
	ca       *gatewayca.CA
	gw       *Gateway
}

func newRig(t *testing.T, upstreamHandler func(http.ResponseWriter, *http.Request, *upstreamSeen)) *rig {
	t.Helper()
	return newRigWith(t, policyFile, resolve(t), upstreamHandler)
}

// newRigWith is newRig for another policy and another secret double.
func newRigWith(t *testing.T, policyText string, resolver secrets.Resolver, upstreamHandler func(http.ResponseWriter, *http.Request, *upstreamSeen)) *rig {
	t.Helper()
	return newRigFiles(t, map[string]string{"all.yaml": policyText}, resolver, upstreamHandler)
}

// newRigFiles is newRigWith for a policy folder of several files, such as
// adapters/NAME.star next to the YAML.
func newRigFiles(t *testing.T, files map[string]string, resolver secrets.Resolver, upstreamHandler func(http.ResponseWriter, *http.Request, *upstreamSeen)) *rig {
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
	policyDir := filepath.Join(home, "policy.d")
	os.MkdirAll(policyDir, 0o700)
	for name, text := range files {
		target := filepath.Join(policyDir, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(target), 0o700)
		os.WriteFile(target, []byte(text), 0o600)
	}
	pol, err := policy.Load(policyDir)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := secrets.Load(context.Background(), pol.GrantedLocations(), resolver)
	if err != nil {
		t.Fatal(err)
	}
	store := callers.Open(filepath.Join(home, "tokens.json"))
	token, err := store.Issue("gleb", "", "", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := gatewayca.LoadOrCreate(home, home, pol.Hosts())
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(home, "audit.log")
	log, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })

	g := &Gateway{Callers: store, Audit: log, Upstream: upTransport}
	g.Use(State{Policy: pol, Vault: vault, CA: ca})
	gw := httptest.NewServer(g)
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
	return &rig{gateway: gw, client: client, upstream: seen, token: token, tokens: store, auditLog: auditPath, ca: ca, gw: g}
}

func (r *rig) get(t *testing.T, token string) (*http.Response, string) {
	t.Helper()
	return r.getURL(t, "https://api.github.com/issues?state=open", token)
}

// issue makes a gateway token for a name, as `vakhter token issue` does.
func (r *rig) issue(t *testing.T, name string) string {
	t.Helper()
	token, err := r.tokens.Issue(name, "", "", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (r *rig) getURL(t *testing.T, url, token string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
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

func TestEachCallerGetsItsGrantedSecret(t *testing.T) {
	r := newRig(t, echoHandler)
	coding := r.issue(t, "coding")
	_, agentBody := r.get(t, coding)
	_, humanBody := r.get(t, r.token)
	if got := r.upstream.all(); len(got) != 2 || got[0] != "token "+agentSecret || got[1] != "token "+realSecret {
		t.Fatalf("upstream got %q", got)
	}
	if agentBody != "you sent: token "+Redacted || humanBody != "you sent: token "+Redacted {
		t.Fatalf("bodies %q %q", agentBody, humanBody)
	}
	entries := readAudit(t, r.auditLog)
	if len(entries) != 2 ||
		entries[0]["caller"] != "coding" || entries[0]["caller_kind"] != "agent" || entries[0]["secret"] != "agent" || entries[0]["token"] != callers.TokenID(coding) ||
		entries[1]["caller"] != "gleb" || entries[1]["caller_kind"] != "human" || entries[1]["secret"] != "you" || entries[1]["token"] != callers.TokenID(r.token) {
		t.Fatalf("audit %v", entries)
	}
	raw, _ := os.ReadFile(r.auditLog)
	for _, leak := range []string{realSecret, agentSecret, coding, r.token} {
		if strings.Contains(string(raw), leak) {
			t.Fatal("audit log holds a secret or a gateway token")
		}
	}
}

func TestCallerWithNoGrantGets403AndNothingGoesUpstream(t *testing.T) {
	r := newRig(t, echoHandler)
	resp, body := r.getURL(t, "https://api.todoist.com/tasks", r.issue(t, "coding"))
	if resp.StatusCode != 403 || strings.Contains(body, todoistSecret) {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if got := r.upstream.all(); len(got) != 0 {
		t.Fatalf("upstream got %q", got)
	}
	entries := readAudit(t, r.auditLog)
	if len(entries) != 1 || entries[0]["outcome"] != "refused" || entries[0]["reason"] != "no grant" || entries[0]["caller"] != "coding" || entries[0]["secret"] != nil {
		t.Fatalf("audit %v", entries)
	}
}

func TestPickOfTheGrantedSecretWorksAndAnotherPickIs403(t *testing.T) {
	r := newRig(t, echoHandler)
	coding := r.issue(t, "coding")

	for _, token := range []string{coding, coding + "#agent"} {
		if resp, _ := r.get(t, token); resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	if got := r.upstream.all(); len(got) != 2 || got[0] != "token "+agentSecret || got[1] != "token "+agentSecret {
		t.Fatalf("upstream got %q", got)
	}

	resp, body := r.get(t, coding+"#you")
	if resp.StatusCode != 403 || body != "vakhter: this caller has no grant for secret you of tool github\n" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if got := r.upstream.all(); len(got) != 2 {
		t.Fatalf("upstream got %q", got)
	}
	entries := readAudit(t, r.auditLog)
	last := entries[len(entries)-1]
	if last["outcome"] != "refused" || last["reason"] != "pick not granted" || last["caller"] != "coding" || last["token"] != callers.TokenID(coding) {
		t.Fatalf("audit %v", entries)
	}
	raw, _ := os.ReadFile(r.auditLog)
	for _, leak := range []string{coding, coding + "#agent", coding + "#you", agentSecret, realSecret} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("audit log holds %q", leak)
		}
	}
}

func TestAGrantOfSeveralSecretsUsesThePickAndRefusesNoPick(t *testing.T) {
	r := newRig(t, echoHandler)
	ops := r.issue(t, "ops")

	resp, body := r.get(t, ops)
	if resp.StatusCode != 403 || body != "vakhter: this caller may use several secrets of tool github; add one to the gateway token: #agent or #you\n" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if got := r.upstream.all(); len(got) != 0 {
		t.Fatalf("upstream got %q", got)
	}
	for _, pick := range []string{"#you", "#agent"} {
		if resp, _ := r.get(t, ops+pick); resp.StatusCode != 200 {
			t.Fatalf("%s: status %d", pick, resp.StatusCode)
		}
	}
	if got := r.upstream.all(); len(got) != 2 || got[0] != "token "+realSecret || got[1] != "token "+agentSecret {
		t.Fatalf("upstream got %q", got)
	}
	entries := readAudit(t, r.auditLog)
	if len(entries) != 3 || entries[0]["reason"] != "pick required" || entries[1]["secret"] != "you" || entries[2]["secret"] != "agent" {
		t.Fatalf("audit %v", entries)
	}
}

func TestTokenOfARemovedCallerGets401(t *testing.T) {
	r := newRig(t, echoHandler)
	resp, _ := r.get(t, r.issue(t, "ghost"))
	if resp.StatusCode != 401 || len(r.upstream.all()) != 0 {
		t.Fatalf("%d, upstream %q", resp.StatusCode, r.upstream.all())
	}
	entries := readAudit(t, r.auditLog)
	if len(entries) != 1 || entries[0]["outcome"] != "refused" || entries[0]["reason"] != "caller not in policy" {
		t.Fatalf("audit %v", entries)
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

func TestPlainHTTPGoesAsItIsToAHostOfNoToolAndIs403ForAToolHost(t *testing.T) {
	r := newRig(t, echoHandler)
	plainUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		io.WriteString(w, "plain "+req.URL.Path+" auth="+req.Header.Get("Authorization"))
	}))
	defer plainUp.Close()
	// The rig's upstream dials its TLS server; a plain call needs the default one.
	log, err := audit.Open(r.auditLog)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	g := &Gateway{Callers: r.tokens, Audit: log}
	pol, _ := policy.Load(filepath.Join(filepath.Dir(r.auditLog), "policy.d"))
	g.Use(State{Policy: pol, Vault: secrets.Vault{}, CA: r.ca})
	gw := httptest.NewServer(g)
	defer gw.Close()
	gwURL, _ := url.Parse(gw.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(gwURL)}}

	req, _ := http.NewRequest("GET", plainUp.URL+"/x", nil)
	req.Header.Set("Authorization", "token "+r.token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "plain /x auth=token "+r.token {
		t.Fatalf("host of no tool: %d %q", resp.StatusCode, body)
	}

	resp, err = client.Get("http://api.github.com/user")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("tool host over plain HTTP: %d", resp.StatusCode)
	}

	raw, _ := http.NewRequest("GET", gw.URL+"/", nil) // not a proxy request
	if resp, err = http.DefaultClient.Do(raw); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("origin-form request: %d", resp.StatusCode)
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

// send makes one GitHub call with this Authorization value; "" sends none.
func (r *rig) send(t *testing.T, auth string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "https://api.github.com/issues", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func basic(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

func TestBasicHeaderGetsTheSecretAsItsPasswordAndTheAnswerIsScrubbed(t *testing.T) {
	r := newRig(t, echoHandler)
	for name, tc := range map[string]struct{ sent, upstream string }{
		"password":          {basic("me", r.token), basic("me", realSecret)},
		"pick as %23":       {basic("me", r.token+"%23you"), basic("me", realSecret)},
		"pick as #":         {basic("me", r.token+"#you"), basic("me", realSecret)},
		"token as the user": {basic(r.token, ""), basic(realSecret, "")},
	} {
		before := len(r.upstream.all())
		resp, body := r.send(t, tc.sent)
		got := r.upstream.all()[before:]
		if resp.StatusCode != 200 || len(got) != 1 || got[0] != tc.upstream {
			t.Errorf("%s: status %d, upstream got %q", name, resp.StatusCode, got)
			continue
		}
		encoded := strings.TrimPrefix(tc.upstream, "Basic ")
		if body != "you sent: Basic "+Redacted || resp.Header.Get("X-Echo-Auth") != "Basic "+Redacted || strings.Contains(body, encoded) {
			t.Errorf("%s: the answer holds the secret: %q %q", name, body, resp.Header.Get("X-Echo-Auth"))
		}
	}
}

func TestBasicHeaderRefusals(t *testing.T) {
	r := newRig(t, echoHandler)
	for name, tc := range map[string]struct {
		sent   string
		status int
	}{
		"no header":        {"", http.StatusUnauthorized},
		"not base64":       {"Basic !!!", http.StatusUnauthorized},
		"no colon":         {"Basic " + base64.StdEncoding.EncodeToString([]byte(r.token)), http.StatusUnauthorized},
		"empty pair":       {basic("", ""), http.StatusUnauthorized},
		"unknown token":    {basic("me", "vkt_nope"), http.StatusUnauthorized},
		"pick not granted": {basic("me", r.token+"%23agent"), http.StatusForbidden},
	} {
		resp, _ := r.send(t, tc.sent)
		if resp.StatusCode != tc.status {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
		if tc.status == http.StatusUnauthorized && resp.Header.Get("WWW-Authenticate") != `Basic realm="vakhter"` {
			t.Errorf("%s: no Basic challenge, so git would not send its credentials", name)
		}
	}
	if got := r.upstream.all(); len(got) != 0 {
		t.Fatalf("a refused call went upstream: %q", got)
	}
}

func TestKeyEqualsTokenFormKeepsTheKey(t *testing.T) {
	r := newRig(t, echoHandler)
	resp, body := r.send(t, "Token token="+r.token)
	if got := r.upstream.all(); resp.StatusCode != 200 || len(got) != 1 || got[0] != "Token token="+realSecret {
		t.Fatalf("status %d, upstream got %q", resp.StatusCode, got)
	}
	if body != "you sent: Token token="+Redacted {
		t.Fatalf("body %q", body)
	}
	if resp, _ := r.send(t, "Token token="); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("empty token: %d", resp.StatusCode)
	}
}

func TestASecretThatDidNotLoadGetsNoCallOut(t *testing.T) {
	r := newRig(t, echoHandler)
	state := r.gw.State()
	state.Vault = secrets.Vault{}
	r.gw.Use(state)
	resp, _ := r.get(t, r.token)
	if resp.StatusCode != http.StatusServiceUnavailable || len(r.upstream.all()) != 0 {
		t.Fatalf("status %d, upstream saw %v", resp.StatusCode, r.upstream.all())
	}
}

type fakeApprover struct {
	use  Use
	err  error
	seen []UseRequest
}

func (f *fakeApprover) Require(_ context.Context, r UseRequest) (Use, error) {
	f.seen = append(f.seen, r)
	return f.use, f.err
}

func TestAMarkedGrantGoesOnWhenTheApproverSaysYes(t *testing.T) {
	r := newRig(t, echoHandler)
	ap := &fakeApprover{}
	r.gw.Approver = ap
	state := r.gw.State()
	for i := range state.Policy.Tools {
		state.Policy.Tools[i].Titles = map[string]string{"agent": "GitHub for agents"}
	}
	r.gw.Use(state)
	token, err := r.tokens.Issue("metered", "s-9", "", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := r.get(t, token)
	if resp.StatusCode != 200 || len(r.upstream.all()) != 1 {
		t.Fatalf("status %d, upstream %q", resp.StatusCode, r.upstream.all())
	}
	if len(ap.seen) != 1 {
		t.Fatalf("approver saw %+v", ap.seen)
	}
	got := ap.seen[0]
	if got.Kind != policy.ToolHTTP || got.Title != "GitHub for agents" {
		t.Errorf("the approver saw the kind %q and the title %q", got.Kind, got.Title)
	}
	if got.Caller != "metered" || got.Session != "s-9" || got.Secret != (policy.SecretID{Tool: "github", Name: "agent"}) ||
		got.Method != "GET" || got.Path != "/issues" || got.Host != "api.github.com" || got.Approval != policy.ApprovalFor(15*time.Minute) ||
		got.TokenID != callers.TokenID(token) || got.Token == token || got.Token == "" {
		t.Fatalf("approver saw %+v", got)
	}
	e := readAudit(t, r.auditLog)[0]
	if e["outcome"] != "forwarded" || e["reason"] != "approval on use" || e["session"] != "s-9" {
		t.Fatalf("audit %v", e)
	}
}

func TestTheRefusalTellsTheCallerWhatToDoWhileTheOwnerHasNotAnswered(t *testing.T) {
	const loop = "Do not run this in a loop."
	const reason = "Keep the words of VAKHTER_REASON"
	for _, c := range []struct {
		name string
		mark policy.Approval
		left time.Duration
		has  []string
		not  string
	}{
		{"reason", policy.ApprovalForReason(30 * time.Minute), 9 * time.Minute, []string{"for 9 more minutes", loop, reason}, "ends with this command"},
		{"a time", policy.ApprovalFor(15 * time.Minute), 90 * time.Second, []string{"for 1 more minute.", loop}, reason},
		{"the end is near", policy.ApprovalFor(15 * time.Minute), 20 * time.Second, []string{"for less than a minute.", loop}, reason},
		{"command", policy.ApprovalCommand, 9 * time.Minute, []string{"The request ends with this command.", loop}, "more minutes"},
	} {
		_, body := approvalRefusal(WaitingError{Left: c.left}, UseRequest{Secret: policy.SecretID{Tool: "github", Name: "agent"}, Approval: c.mark})
		for _, want := range c.has {
			if !strings.Contains(body, want) {
				t.Errorf("%s: %q does not say %q", c.name, body, want)
			}
		}
		if strings.Contains(body, c.not) {
			t.Errorf("%s: %q says %q", c.name, body, c.not)
		}
	}
}

func TestAMarkedGrantWithNoApprovalGets403AndNothingGoesUpstream(t *testing.T) {
	for _, c := range []struct {
		name     string
		approver Approver
		body     string
		reason   string
	}{
		{"waiting", &fakeApprover{err: WaitingError{Left: 9*time.Minute + 20*time.Second}}, "github/agent needs an approval: the request waits on the owner's phone for 9 more minutes. Do not run this in a loop.", "approval pending"},
		{"expired", &fakeApprover{err: ErrExpired}, "github/agent needs an approval, and the request ended with no answer. Do not run this in a loop.", "approval expired"},
		{"cannot ask", &fakeApprover{err: fmt.Errorf("%w: no passkey is enrolled", ErrCannotAsk)}, "no approval can be asked: no passkey is enrolled", "approval cannot be asked"},
		{"no approver", nil, "no approval can be asked", "approval cannot be asked"},
		{"no reason", &fakeApprover{err: ErrNoReason}, "github/agent needs your approval, and an agent must say why: set VAKHTER_REASON", "approval needs a reason"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, echoHandler)
			r.gw.Approver = c.approver
			resp, body := r.get(t, r.issue(t, "metered"))
			if resp.StatusCode != 403 || !strings.Contains(body, c.body) || strings.Contains(body, agentSecret) {
				t.Fatalf("%d %q", resp.StatusCode, body)
			}
			if len(r.upstream.all()) != 0 {
				t.Fatalf("upstream got %q", r.upstream.all())
			}
			if e := readAudit(t, r.auditLog)[0]; e["outcome"] != "refused" || e["reason"] != c.reason || e["status"] != float64(403) {
				t.Fatalf("audit %v", e)
			}
		})
	}
}

func TestAnUnmarkedGrantNeverAsksTheApprover(t *testing.T) {
	r := newRig(t, echoHandler)
	ap := &fakeApprover{err: ErrWaiting}
	r.gw.Approver = ap
	if resp, _ := r.get(t, r.issue(t, "coding")); resp.StatusCode != 200 || len(ap.seen) != 0 {
		t.Fatalf("status %d, approver saw %+v", resp.StatusCode, ap.seen)
	}
}

func TestACallUnderAnApprovalOnUseNamesItsCommandInTheAuditLog(t *testing.T) {
	r := newRig(t, echoHandler)
	marked, unmarked := r.issue(t, "metered"), r.issue(t, "coding")
	r.gw.Approver = &fakeApprover{use: Use{Command: "curl -H 'Authorization: Bearer " + marked + "' api.github.com/issues", Reason: "read the issues"}}
	for _, token := range []string{marked, unmarked} {
		if resp, _ := r.get(t, token+"~i12ab"); resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	log := readAudit(t, r.auditLog)
	if e := log[0]; e["outcome"] != "forwarded" || e["command"] != "curl -H 'Authorization: Bearer vkt_[vakhter]' api.github.com/issues" || e["because"] != "read the issues" {
		t.Errorf("the marked grant: %v", e)
	}
	if e := log[1]; e["outcome"] != "forwarded" || e["command"] != nil || e["because"] != nil {
		t.Errorf("the unmarked grant: %v", e)
	}
}

// connectRig is a gateway whose tool hosts are example.com (cert valid) and
// other.example.org (cert not valid), both with a connect address that is the
// address of one TLS server. The gateway uses its default upstream transport,
// with the server's certificate as the only root.
func connectRig(t *testing.T) (r *rig, sni *atomicString, hostSeen *atomicString) {
	t.Helper()
	sni, hostSeen = &atomicString{}, &atomicString{}
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostSeen.set(r.Host)
		io.WriteString(w, "reached")
	}))
	up.EnableHTTP2 = false
	up.StartTLS()
	t.Cleanup(up.Close)
	up.TLS.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) { sni.set(h.ServerName); return nil, nil }
	connect := up.Listener.Addr().String()
	doc := `
tools:
  right:
    hosts: [example.com]
    header: Authorization
    connect: ` + connect + `
    secrets: {default: op://Gateway/github-you/token}
  wrong:
    hosts: [other.example.org]
    header: Authorization
    connect: ` + connect + `
    secrets: {default: op://Gateway/github-you/token}
callers:
  gleb: {kind: human, grants: {right: default, wrong: default}}
`
	r = newRigWith(t, doc, resolve(t), echoHandler)
	roots := x509.NewCertPool()
	roots.AddCert(up.Certificate())
	r.gw.Upstream = nil // the default transport, which dials the connect address
	r.gw.UpstreamTLS = &tls.Config{RootCAs: roots}
	return r, sni, hostSeen
}

type atomicString struct {
	mu sync.Mutex
	v  string
}

func (a *atomicString) set(v string) { a.mu.Lock(); a.v = v; a.mu.Unlock() }
func (a *atomicString) get() string  { a.mu.Lock(); defer a.mu.Unlock(); return a.v }

func TestAToolWithAConnectAddressReachesThatAddressWithTheOriginalNameAndHost(t *testing.T) {
	r, sni, hostSeen := connectRig(t)
	resp, body := r.getURL(t, "https://example.com/x", r.token)
	if resp.StatusCode != 200 || body != "reached" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	// The gateway keeps the authority of the CONNECT as the Host, port included.
	if sni.get() != "example.com" || hostSeen.get() != "example.com:443" {
		t.Fatalf("server saw SNI %q and Host %q", sni.get(), hostSeen.get())
	}
}

func TestAConnectAddressDoesNotWeakenCertificateChecks(t *testing.T) {
	r, _, hostSeen := connectRig(t)
	resp, _ := r.getURL(t, "https://other.example.org/x", r.token)
	if resp.StatusCode != http.StatusBadGateway || hostSeen.get() != "" {
		t.Fatalf("status %d, server saw Host %q", resp.StatusCode, hostSeen.get())
	}
	if e := readAudit(t, r.auditLog); len(e) != 1 || e[0]["outcome"] != "error" {
		t.Fatalf("audit %v", e)
	}
}

func TestTheTokenWordCarriesTheIntentBeforeThePick(t *testing.T) {
	for word, want := range map[string]tokenWord{
		"vkt_a":             {Token: "vkt_a"},
		"vkt_a#work":        {Token: "vkt_a", Pick: "work"},
		"vkt_a~i12ab":       {Token: "vkt_a", Intent: "i12ab"},
		"vkt_a~i12ab#work":  {Token: "vkt_a", Pick: "work", Intent: "i12ab"},
		"vkt_a~i12ab#we~rd": {Token: "vkt_a", Pick: "we~rd", Intent: "i12ab"},
	} {
		if got := parseTokenWord(word); got != want {
			t.Errorf("parseTokenWord(%q) = %+v, want %+v", word, got, want)
		}
	}
}

func TestTheIntentReachesTheApproverAndNotTheTool(t *testing.T) {
	r := newRig(t, echoHandler)
	ap := &fakeApprover{}
	r.gw.Approver = ap
	token, err := r.tokens.Issue("metered", "s-9", "pane 1", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if resp, _ := r.get(t, token+"~i12ab"); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if len(ap.seen) != 1 || ap.seen[0].Intent != "i12ab" || ap.seen[0].Label != "pane 1" || ap.seen[0].CallerKind != policy.Agent {
		t.Fatalf("approver saw %+v", ap.seen)
	}
	for _, a := range r.upstream.all() {
		if strings.Contains(a, "i12ab") || strings.Contains(a, "vkt_") {
			t.Fatalf("the tool got %q", a)
		}
	}
}
