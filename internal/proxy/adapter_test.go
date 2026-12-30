package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/secrets"
)

const (
	signedSecret = "hmac-secret-0123456789abcdef"
	signedKeyID  = "AKID-0123456789"
)

func signedPolicy(extra string) string {
	return `
tools:
  signed:
    hosts: [api.signed.example]
    adapter: sig
` + extra + `    secrets:
      you:
        reference: op://Gateway/signed/secret
        with: {key_id: op://Gateway/signed/id}
callers:
  gleb:
    kind: human
    grants: {signed/you: free}
`
}

func signedResolver(t *testing.T) secrets.Resolver {
	return func(_ context.Context, at secrets.Location) (string, error) {
		switch at.Reference {
		case "op://Gateway/signed/secret":
			return signedSecret, nil
		case "op://Gateway/signed/id":
			return signedKeyID, nil
		}
		t.Errorf("resolver asked for %s", at)
		return "", io.EOF
	}
}

// seenRequest is what the upstream got.
type seenRequest struct {
	header http.Header
	query  string
	path   string
	body   string
}

type recorder struct {
	mu   sync.Mutex
	reqs []seenRequest
}

func (rc *recorder) all() []seenRequest {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]seenRequest(nil), rc.reqs...)
}

// echoUpstream records each request and echoes the signature headers, the key
// and the secret, which it should never have, so the scrub is visible.
func echoUpstream(rc *recorder) func(http.ResponseWriter, *http.Request, *upstreamSeen) {
	return func(w http.ResponseWriter, r *http.Request, _ *upstreamSeen) {
		b, _ := io.ReadAll(r.Body)
		rc.mu.Lock()
		rc.reqs = append(rc.reqs, seenRequest{r.Header.Clone(), r.URL.RawQuery, r.URL.Path, string(b)})
		rc.mu.Unlock()
		io.WriteString(w, "sig="+r.Header.Get("X-Sig")+" id="+r.Header.Get("X-Key-Id")+" leak="+signedSecret)
	}
}

func signedRig(t *testing.T, policyExtra, script string) (*rig, *recorder) {
	t.Helper()
	rc := &recorder{}
	r := newRigFiles(t, map[string]string{"all.yaml": signedPolicy(policyExtra), "adapters/sig.star": script}, signedResolver(t), echoUpstream(rc))
	return r, rc
}

const hmacScript = `
def find_token(req):
    return req.headers.get("x-gw")

def apply(req, secret):
    req.headers.delete("X-Gw")
    req.headers["X-Key-Id"] = secret.values["key_id"]
    body = req.body if req.body else ""
    msg = "\n".join([req.method, req.host, req.path, req.query.encode(), hex(sha256(body))])
    req.headers["X-Sig"] = hex(hmac_sha256(secret.value, msg))
`

func (r *rig) do(t *testing.T, method, target, body string, header map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, target, strings.NewReader(body))
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestAnAdapterSignsTheRequestAndTheGatewayTokenAndTheSecretNeverLeave(t *testing.T) {
	r, rc := signedRig(t, "    adapter_body: true\n", hmacScript)
	resp, answer := r.do(t, "POST", "https://api.signed.example/v1/items?b=2&a=1", `{"n":1}`, map[string]string{"X-Gw": r.token + "#you"})
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, answer)
	}
	got := rc.all()
	if len(got) != 1 {
		t.Fatalf("upstream got %d requests", len(got))
	}
	// The signature is computed here, apart from the script.
	bodySum := sha256.Sum256([]byte(`{"n":1}`))
	mac := hmac.New(sha256.New, []byte(signedSecret))
	mac.Write([]byte("POST\napi.signed.example\n/v1/items\nb=2&a=1\n" + hex.EncodeToString(bodySum[:])))
	want := hex.EncodeToString(mac.Sum(nil))
	h := got[0].header
	if h.Get("X-Sig") != want || h.Get("X-Key-Id") != signedKeyID || h.Get("X-Gw") != "" || got[0].body != `{"n":1}` || got[0].query != "b=2&a=1" {
		t.Fatalf("upstream got %v %q %q", h, got[0].query, got[0].body)
	}
	for _, v := range h {
		if strings.Contains(strings.Join(v, ""), r.token) {
			t.Fatalf("the gateway token reached the upstream: %v", h)
		}
	}
	// The answer echoes the signature, the key ID and the secret: each is scrubbed.
	for _, leaked := range []string{want, signedKeyID, signedSecret} {
		if strings.Contains(answer, leaked) {
			t.Fatalf("answer holds %q: %s", leaked, answer)
		}
	}
	if strings.Count(answer, Redacted) != 3 {
		t.Fatalf("answer %q", answer)
	}
}

func TestAnAdapterWithNoBodyOptInSeesNoBodyAndTheBodyStillGoesThrough(t *testing.T) {
	r, rc := signedRig(t, "", hmacScript)
	resp, answer := r.do(t, "POST", "https://api.signed.example/v1/items", "payload", map[string]string{"X-Gw": r.token + "#you"})
	if resp.StatusCode != 502 || strings.Contains(answer, signedSecret) || len(rc.all()) != 0 {
		t.Fatalf("status %d %q, upstream %d", resp.StatusCode, answer, len(rc.all()))
	}
	// req.body is an error without the opt-in, so a script that does not read it works.
	r, rc = signedRig(t, "", strings.Replace(hmacScript, "body = req.body if req.body else \"\"", "body = \"\"", 1))
	r.do(t, "POST", "https://api.signed.example/v1/items", "payload", map[string]string{"X-Gw": r.token + "#you"})
	if got := rc.all(); len(got) != 1 || got[0].body != "payload" {
		t.Fatalf("upstream got %+v", got)
	}
}

func TestABodyOverOneMiBGets413AndNothingGoesUpstream(t *testing.T) {
	r, rc := signedRig(t, "    adapter_body: true\n", hmacScript)
	big := strings.Repeat("x", 1<<20+1)
	resp, _ := r.do(t, "POST", "https://api.signed.example/v1/items", big, map[string]string{"X-Gw": r.token + "#you"})
	if resp.StatusCode != 413 || len(rc.all()) != 0 {
		t.Fatalf("status %d, upstream %d", resp.StatusCode, len(rc.all()))
	}
	ok := strings.Repeat("x", 1<<20)
	if resp, _ := r.do(t, "POST", "https://api.signed.example/v1/items", ok, map[string]string{"X-Gw": r.token + "#you"}); resp.StatusCode != 200 {
		t.Fatalf("a body of exactly 1 MiB got %d", resp.StatusCode)
	}
}

func auditText(t *testing.T, r *rig) string {
	t.Helper()
	raw, _ := os.ReadFile(r.auditLog)
	return string(raw)
}

func TestAScriptThatFailsGives502WithNoDetailAndTheAuditNamesTheAdapter(t *testing.T) {
	r, rc := signedRig(t, "", `
def find_token(req):
    return req.headers.get("x-gw")
def apply(req, secret):
    fail("boom " + secret.value)
`)
	resp, answer := r.do(t, "GET", "https://api.signed.example/v1/items", "", map[string]string{"X-Gw": r.token + "#you"})
	log := auditText(t, r)
	if resp.StatusCode != 502 || answer != "vakhter: the adapter failed\n" || len(rc.all()) != 0 {
		t.Fatalf("status %d %q", resp.StatusCode, answer)
	}
	if !strings.Contains(log, "adapter sig failed in apply") || strings.Contains(log, signedSecret) || strings.Contains(log, "boom") || strings.Contains(log, r.token) {
		t.Fatalf("audit log %s", log)
	}
}

func TestFindTokenReturningNoneIs401AndAFailingFindTokenIs502(t *testing.T) {
	r, rc := signedRig(t, "", hmacScript)
	if resp, _ := r.do(t, "GET", "https://api.signed.example/v1/items", "", nil); resp.StatusCode != 401 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp, _ := r.do(t, "GET", "https://api.signed.example/v1/items", "", map[string]string{"X-Gw": "vkt_unknown"}); resp.StatusCode != 401 {
		t.Fatalf("a wrong token got %d", resp.StatusCode)
	}
	r, rc2 := signedRig(t, "", "def find_token(req):\n    fail('x')\ndef apply(req, secret):\n    pass\n")
	resp, _ := r.do(t, "GET", "https://api.signed.example/v1/items", "", nil)
	if resp.StatusCode != 502 || !strings.Contains(auditText(t, r), "adapter sig failed in find_token") {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if len(rc.all())+len(rc2.all()) != 0 {
		t.Fatal("a call with no token reached the upstream")
	}
}

func TestAScriptThatLeavesTheGatewayTokenInTheRequestIsRefused(t *testing.T) {
	for name, apply := range map[string]string{
		"header": "req.headers['X-Sig'] = 'x'",
		"query":  "req.headers.delete('X-Gw')\n    req.query.set('t', req.query.get('t'))",
	} {
		find := `req.headers.get("x-gw")`
		target := "https://api.signed.example/v1/items"
		hdr := func(r *rig) map[string]string { return map[string]string{"X-Gw": r.token + "#you"} }
		if name == "query" {
			find = `req.query.get("t")`
			target += "?t="
		}
		r, rc := signedRig(t, "", "def find_token(req):\n    return "+find+"\ndef apply(req, secret):\n    "+apply+"\n")
		if name == "query" {
			target += "TOKEN"
		}
		h := hdr(r)
		if name == "query" {
			target = strings.Replace(target, "TOKEN", r.token+"%23you", 1)
			h = nil
		}
		resp, _ := r.do(t, "GET", target, "", h)
		if resp.StatusCode != 502 || len(rc.all()) != 0 {
			t.Errorf("%s: status %d, upstream %d", name, resp.StatusCode, len(rc.all()))
		}
		if !strings.Contains(auditText(t, r), "left the gateway token") || strings.Contains(auditText(t, r), r.token) {
			t.Errorf("%s: audit %s", name, auditText(t, r))
		}
	}
}

func TestAMissingWithValueGives503AndNoScriptRuns(t *testing.T) {
	r, rc := signedRig(t, "", hmacScript)
	st := r.gw.State()
	vault := secrets.Vault{}
	for id, v := range st.Vault {
		if id.Part == "" {
			vault[id] = v
		}
	}
	st.Vault = vault
	r.gw.Use(st)
	resp, _ := r.do(t, "GET", "https://api.signed.example/v1/items", "", map[string]string{"X-Gw": r.token + "#you"})
	if resp.StatusCode != 503 || len(rc.all()) != 0 {
		t.Fatalf("status %d, upstream %d", resp.StatusCode, len(rc.all()))
	}
}

const tokenScript = `
def find_token(req):
    return req.headers.get("x-gw")

def exchange(secret):
    return {"url": "https://api.signed.example/token", "json": {"key": secret.value, "id": secret.values["key_id"]},
            "token": "tok", "expires_in": "ttl"}

def apply(req, secret):
    req.headers.delete("X-Gw")
    req.headers["Authorization"] = "Bearer " + secret.token
`

type tokenUpstream struct {
	mu        sync.Mutex
	exchanges []map[string]string
	auths     []string
	ttl       int
}

func (u *tokenUpstream) handle(w http.ResponseWriter, r *http.Request, _ *upstreamSeen) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if r.URL.Path == "/token" {
		var got map[string]string
		json.NewDecoder(r.Body).Decode(&got)
		u.exchanges = append(u.exchanges, got)
		json.NewEncoder(w).Encode(map[string]any{"tok": shortTokenN(len(u.exchanges)), "ttl": u.ttl})
		return
	}
	u.auths = append(u.auths, r.Header.Get("Authorization"))
	io.WriteString(w, "auth="+r.Header.Get("Authorization"))
}

func TestAScriptExchangeGivesTheShortTokenToApplyAndTheGatewayCachesIt(t *testing.T) {
	up := &tokenUpstream{ttl: 3600}
	r := newRigFiles(t, map[string]string{"all.yaml": signedPolicy(""), "adapters/sig.star": tokenScript}, signedResolver(t), up.handle)
	clk := newClock(r)
	for i := 0; i < 2; i++ {
		resp, answer := r.do(t, "GET", "https://api.signed.example/v1/items", "", map[string]string{"X-Gw": r.token + "#you"})
		if resp.StatusCode != 200 || strings.Contains(answer, shortTokenN(1)) || !strings.Contains(answer, Redacted) {
			t.Fatalf("status %d %q", resp.StatusCode, answer)
		}
	}
	if len(up.exchanges) != 1 || up.exchanges[0]["key"] != signedSecret || up.exchanges[0]["id"] != signedKeyID {
		t.Fatalf("exchanges %v", up.exchanges)
	}
	if len(up.auths) != 2 || up.auths[0] != "Bearer "+shortTokenN(1) {
		t.Fatalf("auths %v", up.auths)
	}
	clk.advance(56 * time.Minute) // inside the 5-minute margin of a 1 hour token, with a gateway token still valid
	r.do(t, "GET", "https://api.signed.example/v1/items", "", map[string]string{"X-Gw": r.token + "#you"})
	if len(up.exchanges) != 2 || up.auths[2] != "Bearer "+shortTokenN(2) {
		t.Fatalf("exchanges %d, auths %v", len(up.exchanges), up.auths)
	}
}

func TestAScriptExchangeToAnotherHostIsRefusedBeforeAnythingIsSent(t *testing.T) {
	for _, url := range []string{"https://evil.example/token", "http://api.signed.example/token", "https://api.signed.example:8443/token", "https://user@api.signed.example/token"} {
		script := strings.Replace(tokenScript, "https://api.signed.example/token", url, 1)
		up := &tokenUpstream{ttl: 3600}
		r := newRigFiles(t, map[string]string{"all.yaml": signedPolicy(""), "adapters/sig.star": script}, signedResolver(t), up.handle)
		resp, answer := r.do(t, "GET", "https://api.signed.example/v1/items", "", map[string]string{"X-Gw": r.token + "#you"})
		log := auditText(t, r)
		if resp.StatusCode != 502 || answer != "vakhter: exchange failed\n" || len(up.exchanges)+len(up.auths) != 0 || !strings.Contains(log, "exchange url must be https") || strings.Contains(log, signedSecret) {
			t.Errorf("%s: status %d %q log %s", url, resp.StatusCode, answer, log)
		}
	}
}

func TestAScriptExchangeReadsExpiresAtAsUnixSecondsOrRFC3339(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for name, field := range map[string]string{
		"unix":    `"1700003600"`,
		"number":  `1700003600`,
		"rfc3339": `"` + now.Add(time.Hour).UTC().Format(time.RFC3339) + `"`,
	} {
		a, err := parseAnswerFields([]byte(`{"tok":"abc","at":`+field+`}`), answerFields{token: "tok", expiresAt: "at"}, now)
		if err != nil || a.expiresIn != time.Hour {
			t.Errorf("%s: %v %v", name, a.expiresIn, err)
		}
	}
}
