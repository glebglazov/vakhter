package approve

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/webpush"
)

type fake struct {
	AppBackend   // the app routes have their tests in internal/control
	pending      []Pending
	enrollment   Enrollment
	proveErr     error
	proved       []proof.Assertion
	enrolled     []proof.Registration
	enrolledFrom []netip.Addr
	approvers    []netip.Addr
	proveNonces  []string
	subscribed   []webpush.Subscription
	subscribeErr error
	relayed      []string
	relayErr     error
	link         DeviceLink
	deviceFrom   []netip.Addr
}

func (f *fake) Party() proof.Party { return proof.Party{ID: "mac.tail.ts.net"} }
func (f *fake) Pending() []Pending { return f.pending }
func (f *fake) Prove(n string, a proof.Assertion) error {
	f.proveNonces = append(f.proveNonces, n)
	f.proved = append(f.proved, a)
	return f.proveErr
}
func (f *fake) Credentials() [][]byte { return [][]byte{{9, 9}} }
func (f *fake) Enrollment(id string) (Enrollment, bool) {
	return f.enrollment, id == f.enrollment.ID
}
func (f *fake) Enroll(id string, from netip.Addr, r proof.Registration) error {
	f.enrolled = append(f.enrolled, r)
	f.enrolledFrom = append(f.enrolledFrom, from)
	return nil
}
func (f *fake) DeviceLink(id string) (DeviceLink, bool) { return f.link, id == f.link.ID }
func (f *fake) AddDevice(id string, from netip.Addr, a proof.Assertion) error {
	f.deviceFrom = append(f.deviceFrom, from)
	return nil
}
func (f *fake) MayApprove(a netip.Addr) bool { return slices.Contains(f.approvers, a) }
func (f *fake) VAPIDPublic() []byte          { return []byte{4, 5, 6} }
func (f *fake) RelayAsk(m gatewaykey.Signed) error {
	f.relayed = append(f.relayed, "ask "+string(m.Payload))
	return f.relayErr
}
func (f *fake) TellState(m gatewaykey.Signed) (gatewaykey.Signed, error) {
	f.relayed = append(f.relayed, "state "+string(m.Payload))
	return gatewaykey.Signed{Payload: []byte("answer")}, f.relayErr
}
func (f *fake) CompareSecrets(m gatewaykey.Signed) (gatewaykey.Signed, error) {
	f.relayed = append(f.relayed, "compare "+string(m.Payload))
	return gatewaykey.Signed{Payload: []byte("answer")}, f.relayErr
}
func (f *fake) RelayValues(m gatewaykey.Signed) error {
	f.relayed = append(f.relayed, "values "+string(m.Payload))
	return f.relayErr
}
func (f *fake) RelaySync(m gatewaykey.Signed) error {
	f.relayed = append(f.relayed, "sync "+string(m.Payload))
	return f.relayErr
}
func (f *fake) Notice(m gatewaykey.Signed) error {
	f.relayed = append(f.relayed, "notice "+string(m.Payload))
	return f.relayErr
}
func (f *fake) TakeCAs(m gatewaykey.Signed) error      { return f.SignedPolicy(m) }
func (f *fake) StagedPolicy(m gatewaykey.Signed) error { return f.SignedPolicy(m) }

func (f *fake) SignedPolicy(m gatewaykey.Signed) error {
	f.relayed = append(f.relayed, "policy "+string(m.Payload))
	return f.relayErr
}
func (f *fake) TakeRelease(m gatewaykey.Signed) (gatewaykey.Signed, error) {
	f.relayed = append(f.relayed, "release "+string(m.Payload))
	return m, f.relayErr
}
func (f *fake) TakeReleasePart(m gatewaykey.Signed) (gatewaykey.Signed, error) {
	f.relayed = append(f.relayed, "part "+string(m.Payload))
	return m, f.relayErr
}
func (f *fake) Subscribe(s webpush.Subscription) error {
	f.subscribed = append(f.subscribed, s)
	return f.subscribeErr
}

var enc = base64.RawURLEncoding.EncodeToString

const phone = "100.64.0.7:5555"

func setup() (*fake, http.Handler) {
	f := &fake{
		pending:    []Pending{{Nonce: enc([]byte("nonce-bytes")), Text: "add <script>alert(1)</script>", Expires: time.Now().Add(time.Minute)}},
		enrollment: Enrollment{ID: "e1", Challenge: []byte("c"), UserID: []byte("u"), Expires: time.Now().Add(time.Minute)},
		link:       DeviceLink{ID: "d1", Challenge: []byte("dc"), Expires: time.Now().Add(time.Minute)},
	}
	f.approvers = []netip.Addr{netip.MustParseAddr("100.64.0.7")}
	return f, Handler(f)
}

func do(h http.Handler, method, path, remote, ctype, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = remote
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func assertionJSON() string {
	return `{"id":"` + enc([]byte{1}) + `","clientDataJSON":"` + enc([]byte{2}) +
		`","authenticatorData":"` + enc([]byte{3}) + `","signature":"` + enc([]byte{4}) + `"}`
}

func TestAProofIsTakenOnlyFromTheAddressOfAnEnrolledPasskey(t *testing.T) {
	f, h := setup()
	nonce := f.pending[0].Nonce
	for _, remote := range []string{"100.64.0.8:1", "127.0.0.1:1", "garbage"} {
		w := do(h, "POST", "/op/"+nonce, remote, "application/json", assertionJSON())
		if w.Code != 403 || w.Body.Len() != 0 {
			t.Errorf("%s: got %d %q, want empty 403", remote, w.Code, w.Body.String())
		}
	}
	if len(f.proved) != 0 {
		t.Fatal("backend was called")
	}
	if w := do(h, "POST", "/op/"+nonce, phone, "application/json", assertionJSON()); w.Code != 200 {
		t.Fatalf("the enrolled phone: got %d", w.Code)
	}
}

func TestARegistrationIsTakenFromAnyTailnetAddressAndKeepsIt(t *testing.T) {
	f, h := setup()
	body := `{"id":"AQ","clientDataJSON":"Ag","authenticatorData":"Aw","publicKey":"BQ","algorithm":-7}`
	for _, remote := range []string{"127.0.0.1:1", "192.168.1.5:1", "8.8.8.8:1", "100.128.0.1:1", "garbage"} {
		if w := do(h, "POST", "/enroll/e1", remote, "application/json", body); w.Code != 403 || w.Body.Len() != 0 {
			t.Errorf("%s: got %d %q, want empty 403", remote, w.Code, w.Body.String())
		}
	}
	if len(f.enrolled) != 0 {
		t.Fatal("backend was called")
	}
	for _, remote := range []string{"100.64.0.8:1", "100.127.255.254:1", "[fd7a:115c:a1e0::1]:1", "[::ffff:100.64.0.9]:1"} {
		if w := do(h, "POST", "/enroll/e1", remote, "application/json", body); w.Code != 200 {
			t.Errorf("%s: got %d %s", remote, w.Code, w.Body)
		}
	}
	want := []string{"100.64.0.8", "100.127.255.254", "fd7a:115c:a1e0::1", "100.64.0.9"}
	for i, from := range f.enrolledFrom {
		if from.String() != want[i] {
			t.Errorf("the backend got %s, want %s", from, want[i])
		}
	}
}

func TestProveGetsDecodedBytes(t *testing.T) {
	f, h := setup()
	w := do(h, "POST", "/op/"+f.pending[0].Nonce, phone, "application/json", assertionJSON())
	if w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	a := f.proved[0]
	if !bytes.Equal(a.ID, []byte{1}) || !bytes.Equal(a.ClientDataJSON, []byte{2}) ||
		!bytes.Equal(a.AuthenticatorData, []byte{3}) || !bytes.Equal(a.Signature, []byte{4}) {
		t.Fatalf("wrong bytes %+v", a)
	}
	if f.proveNonces[0] != f.pending[0].Nonce {
		t.Fatal("wrong nonce")
	}
}

func TestBackendRefusalIsShown(t *testing.T) {
	f, h := setup()
	f.proveErr = errors.New("challenge check failed")
	w := do(h, "POST", "/op/"+f.pending[0].Nonce, phone, "application/json", assertionJSON())
	if w.Code != 422 || !strings.Contains(w.Body.String(), "challenge check failed") {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
}

func TestEnrollGetsDecodedBytes(t *testing.T) {
	f, h := setup()
	body := `{"id":"` + enc([]byte{1}) + `","clientDataJSON":"` + enc([]byte{2}) +
		`","authenticatorData":"` + enc([]byte{3}) + `","publicKey":"` + enc([]byte{5}) + `","algorithm":-7}`
	w := do(h, "POST", "/enroll/e1", phone, "application/json", body)
	if w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	r := f.enrolled[0]
	if !bytes.Equal(r.PublicKey, []byte{5}) || r.Algorithm != -7 || !bytes.Equal(r.AuthenticatorData, []byte{3}) {
		t.Fatalf("wrong registration %+v", r)
	}
}

func TestBadBodiesAreRefusedBeforeTheBackend(t *testing.T) {
	f, h := setup()
	n := f.pending[0].Nonce
	cases := map[string]struct{ ctype, body string }{
		"not json":      {"application/json", "{nope"},
		"bad base64":    {"application/json", `{"id":"!!","clientDataJSON":"AA","authenticatorData":"AA","signature":"AA"}`},
		"padded base64": {"application/json", `{"id":"AQ==","clientDataJSON":"AA","authenticatorData":"AA","signature":"AA"}`},
		"missing field": {"application/json", `{"id":"AQ"}`},
		"unknown field": {"application/json", strings.TrimSuffix(assertionJSON(), "}") + `,"x":1}`},
		"two values":    {"application/json", assertionJSON() + assertionJSON()},
		"not json type": {"text/plain", assertionJSON()},
		"too big":       {"application/json", `{"id":"` + strings.Repeat("A", maxBody) + `"}`},
	}
	for name, c := range cases {
		w := do(h, "POST", "/op/"+n, phone, c.ctype, c.body)
		if w.Code != 400 {
			t.Errorf("%s: got %d, want 400", name, w.Code)
		}
	}
	w := do(h, "POST", "/enroll/e1", phone, "application/json", `{"id":"AQ"}`)
	if w.Code != 400 {
		t.Errorf("enroll: got %d", w.Code)
	}
	if len(f.proved)+len(f.enrolled) != 0 {
		t.Fatal("backend was called")
	}
}

func TestOnlyAnApproverDeviceReadsWhatWaits(t *testing.T) {
	f, h := setup()
	for _, path := range []string{"/", "/op/" + f.pending[0].Nonce} {
		// Another gateway of the tailnet, which may post to the relay paths.
		w := do(h, "GET", path, "100.64.0.99:1", "", "")
		if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "alert(1)") {
			t.Errorf("%s from an address that is not an approver device: %d", path, w.Code)
		}
		if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") || !strings.Contains(w.Body.String(), "vakhter proof device add") {
			t.Errorf("%s: the refusal must be a page that tells how to add the device, got %q", path, ct)
		}
		if w := do(h, "GET", path, phone, "", ""); w.Code != 200 {
			t.Errorf("%s from the phone: %d", path, w.Code)
		}
	}
}

func TestUnknownIsNotFound(t *testing.T) {
	f, h := setup()
	for _, c := range [][2]string{{"GET", "/op/nope"}, {"POST", "/op/nope"}, {"GET", "/enroll/nope"}, {"POST", "/enroll/nope"}} {
		if w := do(h, c[0], c[1], phone, "application/json", assertionJSON()); w.Code != 404 {
			t.Errorf("%v: got %d", c, w.Code)
		}
	}
	if len(f.proved)+len(f.enrolled) != 0 {
		t.Fatal("backend was called")
	}
}

func TestPendingTextIsEscapedAndPagesHaveNoInlineScript(t *testing.T) {
	f, h := setup()
	for _, path := range []string{"/", "/op/" + f.pending[0].Nonce, "/enroll/e1"} {
		remote := phone
		if path == "/enroll/e1" {
			remote = "100.64.0.99:1" // a device that enrolls is not an approver yet
		}
		w := do(h, "GET", path, remote, "", "")
		if w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
		page := w.Body.String()
		if strings.Contains(page, "<script>alert") {
			t.Errorf("%s: text is not escaped", path)
		}
		if path != "/enroll/e1" && !strings.Contains(page, "&lt;script&gt;alert(1)") {
			t.Errorf("%s: escaped text missing", path)
		}
		for _, m := range regexp.MustCompile(`<script[^>]*>`).FindAllString(page, -1) {
			if !strings.Contains(m, `src="/app.js"`) && !strings.Contains(m, `src="/notices.js"`) {
				t.Errorf("%s: inline script %s", path, m)
			}
		}
		if regexp.MustCompile(`\son[a-z]+=`).MatchString(page) {
			t.Errorf("%s: inline handler", path)
		}
		if !strings.Contains(page, `name="color-scheme" content="light dark"`) {
			t.Errorf("%s: no color-scheme", path)
		}
		hd := w.Header()
		if !strings.Contains(hd.Get("Content-Security-Policy"), "script-src 'self'") ||
			!strings.Contains(hd.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
			!strings.Contains(hd.Get("Content-Security-Policy"), "worker-src 'self'") ||
			!strings.Contains(hd.Get("Content-Security-Policy"), "manifest-src 'self'") ||
			!strings.Contains(hd.Get("Content-Security-Policy"), "default-src 'none'") ||
			hd.Get("X-Frame-Options") != "DENY" || hd.Get("Referrer-Policy") != "no-referrer" ||
			hd.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", path, hd)
		}
	}
}

func TestOpPageCarriesTheChallengeAndCredentials(t *testing.T) {
	f, h := setup()
	page := do(h, "GET", "/op/"+f.pending[0].Nonce, phone, "", "").Body.String()
	for _, want := range []string{
		`data-challenge="` + f.pending[0].Nonce + `"`, `data-party="mac.tail.ts.net"`,
		`data-credentials="` + enc([]byte{9, 9}) + `"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %s in %s", want, page)
		}
	}
}

func TestThePagesSayIfACommandWaits(t *testing.T) {
	f, h := setup()
	ago := func(d time.Duration) int64 { return time.Now().Add(-d).Unix() }
	const none = "No command waits now. Your tap lets the next try in. The last try was "
	for _, c := range []struct {
		wait *RequestWait
		want string
	}{
		{&RequestWait{Calls: 2, Tried: ago(time.Hour)}, "A command waits for you now."},
		{&RequestWait{Tried: ago(5 * time.Second)}, none + "less than a minute ago."},
		{&RequestWait{Tried: ago(65 * time.Second)}, none + "1 minute ago."},
		{&RequestWait{Tried: ago(4*time.Minute + 5*time.Second)}, none + "4 minutes ago."},
		{nil, ""},
	} {
		f.pending[0].Wait = c.wait
		for _, path := range []string{"/", "/op/" + f.pending[0].Nonce} {
			page := do(h, "GET", path, phone, "", "").Body.String()
			if c.want == "" && strings.Contains(page, "command waits") || !strings.Contains(page, c.want) {
				t.Errorf("%s with %+v: %s", path, c.wait, page)
			}
		}
	}
}

func TestAssetsAreServed(t *testing.T) {
	_, h := setup()
	if w := do(h, "GET", "/app.js", phone, "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "navigator.credentials.get") {
		t.Errorf("app.js: %d", w.Code)
	}
	if w := do(h, "GET", "/style.css", phone, "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "prefers-color-scheme: dark") {
		t.Errorf("style.css: %d", w.Code)
	}
}

func selfSigned(t *testing.T, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

func peerCN(t *testing.T, addr string) string {
	t.Helper()
	var lastErr error
	for range 50 {
		conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
		if err == nil {
			defer conn.Close()
			return conn.ConnectionState().PeerCertificates[0].Subject.CommonName
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(lastErr)
	return ""
}

func TestServeReloadsChangedCertificate(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	write := func(cn string, mod time.Time) {
		c, k := selfSigned(t, cn)
		os.WriteFile(crt, c, 0o600)
		os.WriteFile(key, k, 0o600)
		os.Chtimes(crt, mod, mod)
		os.Chtimes(key, mod, mod)
	}
	write("first", time.Now().Add(-time.Hour))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	_, h := setup()
	go func() { done <- Serve(ctx, addr, crt, key, h) }()

	if got := peerCN(t, addr); got != "first" {
		t.Fatalf("got %q", got)
	}
	write("second", time.Now())
	if got := peerCN(t, addr); got != "second" {
		t.Fatalf("after swap got %q", got)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop")
	}
}

func TestServeRefusesMissingCertificate(t *testing.T) {
	err := Serve(context.Background(), "127.0.0.1:0", "/nonexistent.crt", "/nonexistent.key", http.NotFoundHandler())
	if err == nil {
		t.Fatal("want error")
	}
}

func TestThePageCanBeAddedToTheHomeScreenAndRunsItsServiceWorkerFromTheRoot(t *testing.T) {
	_, h := setup()
	m := do(h, "GET", "/manifest.webmanifest", phone, "", "")
	var manifest struct {
		Name, Display, Scope string
		Icons                []struct{ Src, Sizes string }
	}
	if err := json.Unmarshal(m.Body.Bytes(), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Name != "vakhter" || manifest.Display != "standalone" || manifest.Scope != "/" || len(manifest.Icons) == 0 ||
		!strings.HasPrefix(m.Header().Get("Content-Type"), "application/manifest+json") {
		t.Fatalf("%+v %v", manifest, m.Header())
	}
	for _, icon := range append([]string{"/icon-180.png"}, func() (s []string) {
		for _, i := range manifest.Icons {
			s = append(s, i.Src)
		}
		return
	}()...) {
		w := do(h, "GET", icon, phone, "", "")
		if w.Code != 200 || !bytes.HasPrefix(w.Body.Bytes(), []byte("\x89PNG")) || w.Header().Get("Content-Type") != "image/png" {
			t.Errorf("%s: %d %v", icon, w.Code, w.Header())
		}
	}
	sw := do(h, "GET", "/sw.js", phone, "", "")
	if sw.Code != 200 || !strings.HasPrefix(sw.Header().Get("Content-Type"), "text/javascript") ||
		!strings.Contains(sw.Body.String(), `"/op/"`) {
		t.Fatalf("%d %v", sw.Code, sw.Header())
	}
	list := do(h, "GET", "/", phone, "", "").Body.String()
	for _, want := range []string{`rel="manifest"`, `data-vapid="` + enc([]byte{4, 5, 6}) + `"`, "Turn on notices", "Home Screen"} {
		if !strings.Contains(list, want) {
			t.Errorf("the list page lacks %q", want)
		}
	}
}

func subscriptionJSON(endpoint string, p256dh, auth []byte) string {
	return `{"endpoint":"` + endpoint + `","expirationTime":null,"keys":{"p256dh":"` + enc(p256dh) + `","auth":"` + enc(auth) + `"}}`
}

func TestASubscriptionIsTakenOnlyFromTheAddressOfAnEnrolledPasskey(t *testing.T) {
	f, h := setup()
	key, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth := bytes.Repeat([]byte{7}, 16)
	body := subscriptionJSON("https://web.push.apple.com/abc", key.PublicKey().Bytes(), auth)
	for _, remote := range []string{"100.64.0.8:1", "127.0.0.1:1", "garbage"} {
		if w := do(h, "POST", "/notices", remote, "application/json", body); w.Code != 403 || w.Body.Len() != 0 {
			t.Errorf("%s: got %d %q, want empty 403", remote, w.Code, w.Body.String())
		}
	}
	if len(f.subscribed) != 0 {
		t.Fatal("backend was called")
	}
	if w := do(h, "POST", "/notices", phone, "application/json", body); w.Code != 200 {
		t.Fatalf("the enrolled phone: got %d %s", w.Code, w.Body)
	}
	if len(f.subscribed) != 1 || f.subscribed[0].Endpoint != "https://web.push.apple.com/abc" ||
		!bytes.Equal(f.subscribed[0].P256dh, key.PublicKey().Bytes()) || !bytes.Equal(f.subscribed[0].Auth, auth) {
		t.Fatalf("%+v", f.subscribed)
	}
}

func TestASubscriptionThatCouldNotBeSentToIsRefused(t *testing.T) {
	f, h := setup()
	key, _ := ecdh.P256().GenerateKey(rand.Reader)
	good, auth := key.PublicKey().Bytes(), bytes.Repeat([]byte{7}, 16)
	for name, body := range map[string]string{
		"http endpoint":     subscriptionJSON("http://push.example/a", good, auth),
		"ip endpoint":       subscriptionJSON("https://100.64.0.1/a", good, auth),
		"endpoint userinfo": subscriptionJSON("https://u:p@push.example/a", good, auth),
		"not a url":         subscriptionJSON("push", good, auth),
		"short key":         subscriptionJSON("https://push.example/a", good[:30], auth),
		"point off curve":   subscriptionJSON("https://push.example/a", append([]byte{4}, make([]byte, 64)...), auth),
		"short auth":        subscriptionJSON("https://push.example/a", good, auth[:8]),
		"extra field":       `{"endpoint":"https://push.example/a","keys":{"p256dh":"AQ","auth":"AQ"},"x":1}`,
		"not json":          "garbage",
	} {
		if w := do(h, "POST", "/notices", phone, "application/json", body); w.Code != 400 {
			t.Errorf("%s: got %d", name, w.Code)
		}
	}
	if w := do(h, "POST", "/notices", phone, "text/plain", subscriptionJSON("https://push.example/a", good, auth)); w.Code != 400 {
		t.Errorf("content type: got %d", w.Code)
	}
	if len(f.subscribed) != 0 {
		t.Fatalf("a refused subscription was kept: %+v", f.subscribed)
	}
	f.subscribeErr = errors.New("notices are off")
	if w := do(h, "POST", "/notices", phone, "application/json", subscriptionJSON("https://push.example/a", good, auth)); w.Code != 422 {
		t.Errorf("backend refusal: got %d", w.Code)
	}
}

func TestAnotherGatewayReachesTheRelayRoutesOnlyFromTheTailnet(t *testing.T) {
	f, h := setup()
	body := `{"payload":"` + base64.StdEncoding.EncodeToString([]byte("p")) + `","sig":""}`
	if w := do(h, "POST", "/relay/ask", "203.0.113.9:443", "application/json", body); w.Code != http.StatusForbidden || len(f.relayed) != 0 {
		t.Fatalf("from the internet: %d %v", w.Code, f.relayed)
	}
	if w := do(h, "POST", "/relay/ask", "100.100.1.2:443", "application/json", body); w.Code != http.StatusNoContent {
		t.Fatalf("ask: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", "/relay/values", "100.100.1.2:443", "application/json", body); w.Code != http.StatusNoContent {
		t.Fatalf("values: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", "/relay/notice", "100.100.1.2:443", "application/json", body); w.Code != http.StatusNoContent {
		t.Fatalf("notice: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", "/relay/notice", "203.0.113.9:443", "application/json", body); w.Code != http.StatusForbidden {
		t.Fatalf("a notice from the internet: %d", w.Code)
	}
	if w := do(h, "POST", "/relay/policy", "100.100.1.2:443", "application/json", body); w.Code != http.StatusNoContent {
		t.Fatalf("policy: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", "/relay/policy", "203.0.113.9:443", "application/json", body); w.Code != http.StatusForbidden {
		t.Fatalf("a signed policy from the internet: %d", w.Code)
	}
	if !slices.Equal(f.relayed, []string{"ask p", "values p", "notice p", "policy p"}) {
		t.Fatalf("%v", f.relayed)
	}
	f.relayErr = errors.New("gateway hetzner-workbench is not in the policy")
	if w := do(h, "POST", "/relay/values", "100.100.1.2:443", "application/json", body); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "hetzner") {
		t.Fatalf("a refusal: %d %q", w.Code, w.Body)
	}
}

// A new device is not an approver device yet, so its signature is taken from
// any address of the tailnet, and the backend gets that address.
func TestANewDeviceSignsFromAnyTailnetAddress(t *testing.T) {
	f, h := setup()
	page := do(h, "GET", "/device/d1", "100.64.0.9:1", "", "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `data-challenge="`+enc([]byte("dc"))+`"`) {
		t.Fatalf("device page: %d %s", page.Code, page.Body)
	}
	if w := do(h, "GET", "/device/nope", "100.64.0.9:1", "", ""); w.Code != http.StatusNotFound {
		t.Fatalf("unknown link: %d", w.Code)
	}
	if w := do(h, "POST", "/device/d1", "203.0.113.5:1", "application/json", assertionJSON()); w.Code != http.StatusForbidden {
		t.Fatalf("off the tailnet: %d", w.Code)
	}
	if w := do(h, "POST", "/device/d1", "100.64.0.9:1", "application/json", assertionJSON()); w.Code != http.StatusOK {
		t.Fatalf("from the tailnet: %d %s", w.Code, w.Body)
	}
	if !slices.Equal(f.deviceFrom, []netip.Addr{netip.MustParseAddr("100.64.0.9")}) {
		t.Fatalf("backend got %v", f.deviceFrom)
	}
}
