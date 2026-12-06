// Package adapters tests the example adapters in this folder: each runs
// against a recorded request, and each loads in a policy as the file that a user copies.
package adapters

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/adapter"
	"github.com/glebglazov/vakhter/internal/policy"
)

func source(t *testing.T, name string) []byte {
	t.Helper()
	src, err := os.ReadFile(name + ".star")
	if err != nil {
		t.Fatal(err)
	}
	return src
}

func compile(t *testing.T, name string) *adapter.Program {
	t.Helper()
	p, err := adapter.Compile(name, source(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var clock adapter.Clock = func() time.Time { return time.Unix(1_700_000_000, 0) }

func TestHMACQuerySignsTheQueryAndSetsTheKeyID(t *testing.T) {
	prog := compile(t, "hmac-query")
	// A recorded call: the caller's query holds its gateway token and one parameter.
	req := &adapter.Request{Method: "GET", Host: "api.exchange.example", Path: "/v1/orders", Header: http.Header{}, RawQuery: "gw=vkt_abc%23you&symbol=BTC"}
	token, ok, err := prog.FindToken(context.Background(), req, clock)
	if err != nil || !ok || token != "vkt_abc#you" {
		t.Fatalf("find_token: %q %v %v", token, ok, err)
	}
	written, err := prog.Apply(context.Background(), req, adapter.Secret{Value: "api-secret-0123456789", Values: map[string]string{"key_id": "KEY-ID-0123456789"}}, clock)
	if err != nil {
		t.Fatal(err)
	}
	signed := "symbol=BTC&timestamp=1700000000000"
	mac := hmac.New(sha256.New, []byte("api-secret-0123456789"))
	mac.Write([]byte(signed))
	sig := hex.EncodeToString(mac.Sum(nil))
	if want := signed + "&signature=" + sig; req.RawQuery != want {
		t.Fatalf("query %q, want %q", req.RawQuery, want)
	}
	if req.Header.Get("X-Api-Key") != "KEY-ID-0123456789" || strings.Contains(req.RawQuery, "vkt_abc") {
		t.Fatalf("header %v, query %q", req.Header, req.RawQuery)
	}
	for _, want := range []string{sig, "KEY-ID-0123456789"} {
		if !slices.Contains(written, want) {
			t.Fatalf("the scrub list %q lacks %q", written, want)
		}
	}
}

func TestGitHubAppExchangesASignedJWTForAnInstallationToken(t *testing.T) {
	prog := compile(t, "github-app")
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	secret := adapter.Secret{Value: pemKey, Values: map[string]string{"app_id": "12345", "installation_id": "678"}}

	// The caller sends a gateway token as in "Authorization: Bearer vkt_abc#you".
	req := &adapter.Request{Method: "GET", Host: "api.github.com", Path: "/repos/o/r", Header: http.Header{"Authorization": {"Bearer vkt_abc#you"}}}
	token, ok, err := prog.FindToken(context.Background(), req, clock)
	if err != nil || !ok || token != "vkt_abc#you" {
		t.Fatalf("find_token: %q %v %v", token, ok, err)
	}
	req.Header = http.Header{"Authorization": {"Basic abc"}}
	if _, ok, _ := prog.FindToken(context.Background(), req, clock); ok {
		t.Fatal("a Basic header gave a token")
	}

	ex, err := prog.Exchange(context.Background(), secret, clock)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(ex.URL); ex.Method != "POST" || u.Host != "api.github.com" || u.Path != "/app/installations/678/access_tokens" || ex.TokenField != "token" || ex.ExpiresAt != "expires_at" {
		t.Fatalf("exchange %+v", ex)
	}
	// The JWT verifies with the public key and holds the claims that GitHub wants.
	jwt := strings.TrimPrefix(ex.Header.Get("Authorization"), "Bearer ")
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt %q", jwt)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, 5, sum[:], sig); err != nil { // 5 is crypto.SHA256
		t.Fatal("the JWT does not verify:", err)
	}
	var claims map[string]any
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	json.Unmarshal(raw, &claims)
	if claims["iss"] != "12345" || claims["iat"] != float64(1_700_000_000-60) || claims["exp"] != float64(1_700_000_000+540) {
		t.Fatalf("claims %v", claims)
	}

	secret.Token, secret.HasToken = "ghs_installation_token_0123456789", true
	req = &adapter.Request{Method: "GET", Host: "api.github.com", Path: "/repos/o/r", Header: http.Header{"Authorization": {"Bearer vkt_abc#you"}}}
	if _, err := prog.Apply(context.Background(), req, secret, clock); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer ghs_installation_token_0123456789" {
		t.Fatalf("Authorization %q", got)
	}
}

func TestTheExamplesLoadAsAdaptersOfAPolicy(t *testing.T) {
	doc := `tools:
  exchange:
    hosts: [api.exchange.example]
    adapter: hmac-query
    secrets:
      you:
        reference: op://Gateway/exchange/secret
        with: {key_id: op://Gateway/exchange/key-id}
  github-app:
    hosts: [api.github.com]
    adapter: github-app
    secrets:
      you:
        reference: op://Gateway/github-app/private-key
        with:
          app_id: op://Gateway/github-app/app-id
          installation_id: op://Gateway/github-app/installation-id
callers:
  gleb: {kind: human, grants: {exchange: you, github-app: you}}
`
	p, err := policy.LoadFiles(map[string][]byte{
		"all.yaml":                 []byte(doc),
		"adapters/hmac-query.star": source(t, "hmac-query"),
		"adapters/github-app.star": source(t, "github-app"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Adapters) != 2 {
		t.Fatalf("adapters %+v", p.Adapters)
	}
	for _, name := range []string{"hmac-query", "github-app"} {
		if a, ok := p.Adapter(name); !ok || a.Program == nil {
			t.Fatalf("adapter %s did not load", name)
		}
	}
}
