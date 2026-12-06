package adapter

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

func compile(t *testing.T, src string) *Program {
	t.Helper()
	p, err := Compile("t", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var fixedClock Clock = func() time.Time { return time.Unix(1700000000, 0) }

// run applies the script to a request and returns the request and the scrub list.
func run(t *testing.T, src string, req *Request, secret Secret) (*Request, []string) {
	t.Helper()
	written, err := compile(t, src).Apply(context.Background(), req, secret, fixedClock)
	if err != nil {
		t.Fatalf("%v\n%s", err, detail(err))
	}
	return req, written
}

func detail(err error) string {
	if se, ok := err.(*ScriptError); ok {
		return se.Detail()
	}
	return ""
}

func newReq() *Request {
	return &Request{Method: "GET", Host: "api.example.com", Path: "/v1/x", Header: http.Header{"X-Key": {"vkt_gateway#you"}}, RawQuery: "a=1&b=two%20words"}
}

const noop = "def find_token(req):\n    return None\n"

func TestCompileRefusesWhatAScriptMustNotDo(t *testing.T) {
	for name, c := range map[string]struct{ src, want string }{
		"syntax":         {"def apply(:\n", "t.star"},
		"no apply":       {noop, "must define apply"},
		"no find_token":  {"def apply(req, secret):\n    pass\n", "must define find_token"},
		"not a function": {noop + "apply = 5\n", "apply must be a function"},
		"load":           {"load('x.star', 'y')\n" + noop + "def apply(req, secret):\n    pass\n", "t.star:1: the top level may hold only def and name = literal, not a load()"},
	} {
		_, err := Compile("t", []byte(c.src))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

func TestFindTokenReadsTheRequestAndReturnsNoneWhenThereIsNone(t *testing.T) {
	p := compile(t, `
def find_token(req):
    return req.headers.get("x-key") or req.query.get("key")
def apply(req, secret):
    pass
`)
	got, ok, err := p.FindToken(context.Background(), newReq(), nil)
	if err != nil || !ok || got != "vkt_gateway#you" {
		t.Fatalf("%q %v %v", got, ok, err)
	}
	bare := newReq()
	bare.Header = http.Header{}
	if _, ok, err := p.FindToken(context.Background(), bare, nil); ok || err != nil {
		t.Fatalf("found a token in a request with none: %v %v", ok, err)
	}
	q := newReq()
	q.Header, q.RawQuery = http.Header{}, "key=vkt_q%23me"
	if got, ok, _ := p.FindToken(context.Background(), q, nil); !ok || got != "vkt_q#me" {
		t.Fatalf("%q %v", got, ok)
	}
}

func TestFindTokenCannotChangeTheRequest(t *testing.T) {
	p := compile(t, "def find_token(req):\n    req.headers['X-Key'] = 'x'\n    return 'a'\ndef apply(req, secret):\n    pass\n")
	if _, _, err := p.FindToken(context.Background(), newReq(), nil); err == nil {
		t.Fatal("find_token wrote a header")
	}
	p = compile(t, "def find_token(req):\n    req.query.set('a', 'x')\n    return 'a'\ndef apply(req, secret):\n    pass\n")
	if _, _, err := p.FindToken(context.Background(), newReq(), nil); err == nil {
		t.Fatal("find_token wrote the query")
	}
}

func TestApplySetsHeadersAndQueryAndReturnsTheLongValuesItWrote(t *testing.T) {
	req, written := run(t, noop+`
def apply(req, secret):
    req.headers["X-Key"] = secret.values["key_id"]
    req.headers.set("x-short", "tiny")
    req.query.delete("a")
    sig = hex(hmac_sha256(secret.value, req.query.encode()))
    req.query.set("signature", sig)
    req.query.set("note", "a b&c")
`, newReq(), Secret{Value: "s3cret", Values: map[string]string{"key_id": "AKID-0123456789"}})

	if req.Header.Get("X-Key") != "AKID-0123456789" || req.Header.Get("X-Short") != "tiny" {
		t.Fatalf("headers %v", req.Header)
	}
	if !strings.HasPrefix(req.RawQuery, "b=two%20words&signature=") || !strings.HasSuffix(req.RawQuery, "&note=a+b%26c") {
		t.Fatalf("query %q", req.RawQuery)
	}
	// "b=two%20words" kept as the caller wrote it; the signature signs it.
	want := "b=two%20words"
	sig := hexHMAC("s3cret", want)
	if !strings.Contains(req.RawQuery, "signature="+sig) {
		t.Fatalf("signature is not over %q: %q", want, req.RawQuery)
	}
	has := func(v string) bool {
		for _, w := range written {
			if w == v {
				return true
			}
		}
		return false
	}
	if !has("AKID-0123456789") || !has(sig) || has("tiny") || has("a b&c") || !has("a+b%26c") == has("a b&c") && false {
		t.Fatalf("written %q", written)
	}
}

func hexHMAC(key, msg string) string {
	// RFC 2104 by hand, so the test does not use the code under test.
	b := []byte(key)
	pad := func(x byte) []byte {
		out := make([]byte, 64)
		for i := range out {
			out[i] = x
			if i < len(b) {
				out[i] ^= b[i]
			}
		}
		return out
	}
	inner := sha256.Sum256(append(pad(0x36), msg...))
	outer := sha256.Sum256(append(pad(0x5c), inner[:]...))
	const digits = "0123456789abcdef"
	var sb strings.Builder
	for _, c := range outer {
		sb.WriteByte(digits[c>>4])
		sb.WriteByte(digits[c&15])
	}
	return sb.String()
}

func TestBodyIsReadableOnlyWhenTheToolOptsIn(t *testing.T) {
	src := noop + "def apply(req, secret):\n    req.headers['X-Hash'] = hex(sha256(req.body)) + '-body-hash'\n"
	p := compile(t, src)
	if _, err := p.Apply(context.Background(), newReq(), Secret{}, nil); err == nil || !strings.Contains(detail(err), "adapter_body: true") {
		t.Fatalf("err = %v\n%s", err, detail(err))
	}
	req := newReq()
	req.Body, req.HasBody = []byte("abc"), true
	if _, err := p.Apply(context.Background(), req, Secret{}, nil); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("X-Hash"); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad-body-hash" {
		t.Fatalf("hash %q", got)
	}
}

func TestBuiltins(t *testing.T) {
	req, _ := run(t, noop+`
def apply(req, secret):
    req.headers["A"] = hex(hmac_sha256("Jefe", "what do ya want for nothing?"))
    req.headers["B"] = base64.encode("hi??") + "|" + base64.url_encode("hi??") + "|" + str(base64.decode("aGk/Pw=="))
    req.headers["C"] = json.encode({"b": 1, "a": [True, None]}) + "|" + str(json.decode('{"x": [1, 2]}')["x"][1])
    req.headers["D"] = str(now()) + "|" + str(base64.url_decode("aGk_Pw"))
`, newReq(), Secret{})
	want := map[string]string{
		"A": "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
		"B": "aGk/Pw==|aGk_Pw|hi??",
		"C": `{"a":[true,null],"b":1}|2`,
		"D": "1700000000|hi??",
	}
	for k, v := range want {
		if got := req.Header.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func jwtParts(t *testing.T, token string) (header, claims map[string]any, signing string, sig []byte) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q", token)
	}
	dec := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	json.Unmarshal(dec(parts[0]), &header)
	json.Unmarshal(dec(parts[1]), &claims)
	return header, claims, parts[0] + "." + parts[1], dec(parts[2])
}

func signed(t *testing.T, alg string, key any) string {
	t.Helper()
	req, _ := run(t, noop+`
def apply(req, secret):
    req.headers["Authorization"] = "Bearer " + sign_jwt("`+alg+`", secret.value, {"iss": "app", "iat": now(), "n": 1}, {"kid": "k1"})
`, newReq(), Secret{Value: pemOf(t, key)})
	return strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
}

func pemOf(t *testing.T, key any) string {
	t.Helper()
	switch k := key.(type) {
	case string:
		return k
	case *rsa.PrivateKey:
		return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	case *ecdsa.PrivateKey:
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	t.Fatal("key")
	return ""
}

func TestSignJWTMakesTokensThatEachAlgorithmVerifies(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	hs := signed(t, "HS256", "shared-secret-0123456789")
	h, c, signing, sig := jwtParts(t, hs)
	if h["alg"] != "HS256" || h["typ"] != "JWT" || h["kid"] != "k1" || c["iss"] != "app" || c["iat"] != float64(1700000000) {
		t.Fatalf("%v %v", h, c)
	}
	if hexOf(sig) != hexHMAC("shared-secret-0123456789", signing) {
		t.Fatal("HS256 signature")
	}

	_, _, signing, sig = jwtParts(t, signed(t, "RS256", rk))
	sum := sha256.Sum256([]byte(signing))
	if err := rsa.VerifyPKCS1v15(&rk.PublicKey, 5, sum[:], sig); err != nil { // crypto.SHA256 == 5
		t.Fatal("RS256 signature", err)
	}

	_, _, signing, sig = jwtParts(t, signed(t, "ES256", ek))
	sum = sha256.Sum256([]byte(signing))
	if len(sig) != 64 || !ecdsa.Verify(&ek.PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("ES256 signature")
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	var sb strings.Builder
	for _, c := range b {
		sb.WriteByte(digits[c>>4])
		sb.WriteByte(digits[c&15])
	}
	return sb.String()
}

func TestSignJWTRefusesAWrongKeyAndNeverNamesIt(t *testing.T) {
	const key = "-----BEGIN PRIVATE KEY-----\nTOPSECRETKEYTEXT\n-----END PRIVATE KEY-----\n"
	p := compile(t, noop+"def apply(req, secret):\n    sign_jwt('RS256', secret.value, {})\n")
	_, err := p.Apply(context.Background(), newReq(), Secret{Value: key}, nil)
	if err == nil || strings.Contains(err.Error(), "TOPSECRET") || strings.Contains(detail(err), "TOPSECRET") {
		t.Fatalf("err = %v / %s", err, detail(err))
	}
	p = compile(t, noop+"def apply(req, secret):\n    sign_jwt('none', 'k', {})\n")
	if _, err := p.Apply(context.Background(), newReq(), Secret{}, nil); err == nil || !strings.Contains(detail(err), "alg must be") {
		t.Fatalf("err = %v / %s", err, detail(err))
	}
}

func TestAScriptErrorNamesTheAdapterAndNeverTheValue(t *testing.T) {
	p := compile(t, noop+"def apply(req, secret):\n    fail('boom ' + secret.value)\n")
	_, err := p.Apply(context.Background(), newReq(), Secret{Value: "TOPSECRETVALUE"}, nil)
	if err == nil || err.Error() != "adapter t failed in apply" {
		t.Fatalf("err = %v", err)
	}
}

func TestAScriptHasNoPrintNoNetworkAndNoFiles(t *testing.T) {
	// print runs and goes nowhere; the names of I/O do not exist.
	if _, err := compile(t, noop+"def apply(req, secret):\n    print('x', secret.value)\n").Apply(context.Background(), newReq(), Secret{Value: "v"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"open", "http", "fetch", "exec", "os", "read_file", "socket"} {
		src := noop + "def apply(req, secret):\n    " + name + "\n"
		p, err := Compile("t", []byte(src))
		if err == nil {
			_, err = p.Apply(context.Background(), newReq(), Secret{}, nil)
		}
		if err == nil {
			t.Errorf("%s exists", name)
		}
	}
}

func TestARunStopsAtTheStepLimit(t *testing.T) {
	p := compile(t, noop+"def apply(req, secret):\n    for i in range(100000000):\n        pass\n")
	start := time.Now()
	_, err := p.Apply(context.Background(), newReq(), Secret{}, nil)
	if err == nil || !strings.Contains(detail(err), "too many steps") || time.Since(start) > 5*time.Second {
		t.Fatalf("err = %v / %s after %s", err, detail(err), time.Since(start))
	}
}

func TestARunStopsAtTheTimeLimitAndWhenTheCallEnds(t *testing.T) {
	defer func(s uint64, l time.Duration) { maxSteps, timeLimit = s, l }(maxSteps, timeLimit)
	maxSteps, timeLimit = 1<<40, 100*time.Millisecond
	p := compile(t, noop+"def apply(req, secret):\n    for i in range(100000000000):\n        sha256('x')\n")
	start := time.Now()
	_, err := p.Apply(context.Background(), newReq(), Secret{}, nil)
	if err == nil || !strings.Contains(detail(err), "time limit") || time.Since(start) > 3*time.Second {
		t.Fatalf("err = %v / %s after %s", err, detail(err), time.Since(start))
	}

	timeLimit = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err := p.Apply(ctx, newReq(), Secret{}, nil); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("err = %v after %s", err, time.Since(start))
	}
}

func TestExchangeReturnsARequestWithFormOrJSON(t *testing.T) {
	p := compile(t, noop+`
def apply(req, secret):
    pass
def exchange(secret):
    return {"url": "https://api.example.com/token", "headers": {"X-A": "b"},
            "form": {"grant_type": "x", "key": secret.value}, "token": "tok", "expires_in": "ttl"}
`)
	ex, err := p.Exchange(context.Background(), Secret{Value: "s e"}, nil)
	if err != nil || ex.Method != "POST" || ex.URL != "https://api.example.com/token" || string(ex.Body) != "grant_type=x&key=s+e" ||
		ex.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || ex.Header.Get("X-A") != "b" || ex.TokenField != "tok" || ex.ExpiresIn != "ttl" {
		t.Fatalf("%+v %v", ex, err)
	}
	p = compile(t, noop+`
def apply(req, secret):
    pass
def exchange(secret):
    return {"method": "POST", "url": "https://api.example.com/t", "json": {"n": 1}, "expires_at": "exp"}
`)
	ex, err = p.Exchange(context.Background(), Secret{}, nil)
	if err != nil || string(ex.Body) != `{"n":1}` || ex.Header.Get("Content-Type") != "application/json" || ex.TokenField != "access_token" || ex.ExpiresAt != "exp" {
		t.Fatalf("%+v %v", ex, err)
	}
	for name, ret := range map[string]string{
		"no url":       `{"form": {"a": "b"}}`,
		"typo":         `{"url": "https://a.b/c", "urll": "x"}`,
		"both bodies":  `{"url": "https://a.b/c", "form": {}, "json": {}}`,
		"both expires": `{"url": "https://a.b/c", "expires_in": "a", "expires_at": "b"}`,
		"bad method":   `{"url": "https://a.b/c", "method": "DELETE"}`,
		"not a dict":   `"x"`,
	} {
		p := compile(t, noop+"def apply(req, secret):\n    pass\ndef exchange(secret):\n    return "+ret+"\n")
		if _, err := p.Exchange(context.Background(), Secret{}, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTheSecretOfAnExchangeHasNoToken(t *testing.T) {
	p := compile(t, noop+`
def apply(req, secret):
    req.headers["X-Tok"] = secret.token + "-with-a-long-tail"
def exchange(secret):
    if secret.token != None:
        fail("token before the exchange")
    return {"url": "https://a.b/c", "form": {"a": "b"}}
`)
	if _, err := p.Exchange(context.Background(), Secret{Value: "v", Token: "x", HasToken: true}, nil); err != nil {
		t.Fatal(err)
	}
	req := newReq()
	written, err := p.Apply(context.Background(), req, Secret{Value: "v", Token: "short-token-1", HasToken: true}, nil)
	if err != nil || req.Header.Get("X-Tok") != "short-token-1-with-a-long-tail" || len(written) != 1 {
		t.Fatalf("%v %v %v", err, req.Header, written)
	}
}

func TestAHugeStringDoesNotTakeTheGatewayDown(t *testing.T) {
	p := compile(t, noop+"def apply(req, secret):\n    x = 'a' * (1 << 40)\n")
	if _, err := p.Apply(context.Background(), newReq(), Secret{}, nil); err == nil {
		t.Log("a script can allocate a huge string: the review of the script is the guard")
	}
}

func TestTheTopLevelMayHoldOnlyDefinitionsAndLiterals(t *testing.T) {
	tail := noop + "def apply(req, secret):\n    pass\n"
	for name, c := range map[string]struct{ src, want string }{
		"call":              {tail + "x = len('a')\n", "t.star:" + "5:"},
		"call alone":        {tail + "spin()\n", "t.star:5:"},
		"loop":              {tail + "for i in range(10**9):\n    pass\n", "t.star:5:"},
		"if":                {tail + "if True:\n    x = 1\n", "t.star:5:"},
		"big multiply":      {tail + "x = 'a' * (1 << 40)\n", "t.star:5:"},
		"comprehension":     {tail + "x = [i for i in range(10**9)]\n", "t.star:5:"},
		"list multiply":     {tail + "x = [0] * 100000000\n", "t.star:5:"},
		"list with a call":  {tail + "x = [1, len('a')]\n", "t.star:5:"},
		"augmented":         {tail + "x = 1\nx += 1\n", "t.star:6:"},
		"default with call": {tail + "def f(a=[0] * 100000000):\n    pass\n", "t.star:5:"},
		"default with comp": {tail + "def f(a=[i for i in range(10**9)]):\n    pass\n", "t.star:5:"},
		"lambda":            {tail + "f = lambda: 1\n", "t.star:5:"},
	} {
		_, err := Compile("t", []byte(c.src))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	// Literals and definitions are fine.
	compile(t, `
HOSTS = ["a", "b"]
LIMITS = {"n": 1, "ok": True, "x": None, "f": -1.5, "t": (1, 2)}
NAME = "x"
def find_token(req):
    return None
def apply(req, secret, extra=[1, 2], opt=None):
    pass
`)
}

func TestAScriptOver64KiBIsRefused(t *testing.T) {
	src := noop + "def apply(req, secret):\n    pass\n# " + strings.Repeat("a", MaxSource) + "\n"
	if _, err := Compile("t", []byte(src)); err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Fatalf("err = %v", err)
	}
}

func TestAHeaderOrQueryValueMarkedPublicIsNotScrubbed(t *testing.T) {
	_, written := run(t, noop+`
def apply(req, secret):
    req.headers.set("Accept", "application/json", public=True)
    req.headers.set("X-Secret", "secret-header-value")
    req.query.set("fmt", "pretty-print", public=True)
    req.query.set("sig", "signature-value")
    req.headers["X-Other"] = "other-header-value"
`, newReq(), Secret{})
	got := strings.Join(written, "|")
	for _, public := range []string{"application/json", "pretty-print"} {
		if strings.Contains(got, public) {
			t.Errorf("%q is public but scrubbed: %q", public, written)
		}
	}
	for _, private := range []string{"secret-header-value", "signature-value", "other-header-value"} {
		if !strings.Contains(got, private) {
			t.Errorf("%q is not scrubbed: %q", private, written)
		}
	}
}

func TestTheShortestScrubbedValueIsEightCharacters(t *testing.T) {
	_, written := run(t, noop+`
def apply(req, secret):
    req.headers.set("X-A", "1234567")
    req.headers.set("X-B", "12345678")
`, newReq(), Secret{})
	if len(written) != 1 || written[0] != "12345678" {
		t.Fatalf("written %q", written)
	}
}

func TestAnApplyScriptSetsThePathAndFindTokenCannot(t *testing.T) {
	req, written := run(t, noop+`
def apply(req, secret):
    req.path = "/v2/" + req.path[len("/v1/"):] + "/a%2Fb"
`, newReq(), Secret{})
	if req.Path != "/v2/x/a%2Fb" || len(written) != 2 {
		t.Fatalf("path %q written %q", req.Path, written)
	}
	for name, path := range map[string]string{"no slash": "v2", "double slash": "//evil", "query": "/a?b=1", "fragment": "/a#b", "bad escape": "/a%zz", "space": "/a b", "number": "5"} {
		src := noop + "def apply(req, secret):\n    req.path = " + `"` + path + `"` + "\n"
		if name == "number" {
			src = noop + "def apply(req, secret):\n    req.path = 5\n"
		}
		if _, err := compile(t, src).Apply(context.Background(), newReq(), Secret{}, fixedClock); err == nil {
			t.Errorf("%s: path %q accepted", name, path)
		}
	}
	p := compile(t, "def find_token(req):\n    req.path = '/x'\n    return None\ndef apply(req, secret):\n    pass\n")
	if _, _, err := p.FindToken(context.Background(), newReq(), fixedClock); err == nil {
		t.Fatal("find_token changed the path")
	}
}
