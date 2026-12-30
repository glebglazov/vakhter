// Package adapters tests the example adapters in this folder: each runs
// against a recorded request, and each loads in a policy as the file that a user copies.
package adapters

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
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

func TestAppStoreConnectSignsAShortJWTForEachCall(t *testing.T) {
	prog := compile(t, "app-store-connect")
	b64 := base64.RawURLEncoding.EncodeToString
	unsigned := b64([]byte(`{"alg":"ES256","typ":"JWT","kid":"vakhter"}`)) + "." + b64([]byte(`{"exp":1700003600,"gateway_token":"vkt_abc~i7f3a#team"}`)) + ".AA"
	find := func(auth string) (string, bool) {
		t.Helper()
		req := &adapter.Request{Method: "GET", Host: "api.appstoreconnect.apple.com", Path: "/v1/apps", Header: http.Header{"Authorization": {auth}}}
		token, ok, err := prog.FindToken(context.Background(), req, clock)
		if err != nil {
			t.Fatal(err)
		}
		return token, ok
	}
	for _, auth := range []string{"Bearer " + unsigned, "Bearer vkt_abc~i7f3a#team"} {
		if token, ok := find(auth); !ok || token != "vkt_abc~i7f3a#team" {
			t.Fatalf("%q gave the token %q %v", auth, token, ok)
		}
	}
	// A real JWT of another key holds no gateway token.
	for _, auth := range []string{"Basic abc", "Bearer " + b64([]byte(`{}`)) + "." + b64([]byte(`{"iss":"x"}`)) + ".AA"} {
		if token, ok := find(auth); ok {
			t.Fatalf("%q gave the token %q", auth, token)
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	secret := adapter.Secret{
		Value:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		Values: map[string]string{"key_id": "KEYID12345", "issuer_id": "11111111-2222-3333-4444-555555555555"},
	}
	req := &adapter.Request{Method: "POST", Host: "api.appstoreconnect.apple.com", Path: "/v1/buildUploads", Header: http.Header{"Authorization": {"Bearer " + unsigned}}}
	written, err := prog.Apply(context.Background(), req, secret, clock)
	if err != nil {
		t.Fatal(err)
	}
	auth := req.Header.Get("Authorization")
	for _, want := range []string{auth, strings.TrimPrefix(auth, "Bearer ")} {
		if !slices.Contains(written, want) {
			t.Fatalf("the scrub list lacks %q", want)
		}
	}
	parts := strings.Split(strings.TrimPrefix(auth, "Bearer "), ".")
	if len(parts) != 3 {
		t.Fatalf("Authorization %q", auth)
	}
	decode := func(part string) map[string]any {
		t.Helper()
		raw, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if h := decode(parts[0]); h["alg"] != "ES256" || h["kid"] != "KEYID12345" || h["typ"] != "JWT" {
		t.Fatalf("header %v", h)
	}
	c := decode(parts[1])
	if len(c) != 4 || c["iss"] != secret.Values["issuer_id"] || c["aud"] != "appstoreconnect-v1" || c["iat"] != float64(1_700_000_000) || c["exp"] != float64(1_700_000_120) {
		t.Fatalf("claims %v", c)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature of %d bytes: %v", len(sig), err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&key.PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the JWT does not verify")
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
  app-store-connect:
    hosts: [api.appstoreconnect.apple.com]
    adapter: app-store-connect
    secrets:
      team:
        reference: op://Gateway/app-store-connect/private-key
        with:
          key_id: op://Gateway/app-store-connect/key-id
          issuer_id: op://Gateway/app-store-connect/issuer-id
callers:
  gleb: {kind: human, grants: {exchange: you, github-app: you, app-store-connect: team}, ask: {app-store-connect/team: command}}
`
	p, err := policy.LoadFiles(map[string][]byte{
		"all.yaml":                        []byte(doc),
		"adapters/hmac-query.star":        source(t, "hmac-query"),
		"adapters/github-app.star":        source(t, "github-app"),
		"adapters/app-store-connect.star": source(t, "app-store-connect"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Adapters) != 3 {
		t.Fatalf("adapters %+v", p.Adapters)
	}
	for _, name := range []string{"hmac-query", "github-app", "app-store-connect"} {
		if a, ok := p.Adapter(name); !ok || a.Program == nil {
			t.Fatalf("adapter %s did not load", name)
		}
	}
}
