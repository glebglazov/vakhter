package control

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/webpush/webpushtest"
)

// phoneBody is the JSON the page's script posts.
func phoneBody(id, cd, ad, sig, pub []byte, alg int) []byte {
	b64 := base64.RawURLEncoding.EncodeToString
	m := map[string]any{"id": b64(id), "clientDataJSON": b64(cd), "authenticatorData": b64(ad)}
	if sig != nil {
		m["signature"] = b64(sig)
	}
	if pub != nil {
		m["publicKey"], m["algorithm"] = b64(pub), alg
	}
	out, _ := json.Marshal(m)
	return out
}

func get(t *testing.T, url string) string {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %s", url, res.StatusCode, body)
	}
	return string(body)
}

func post(t *testing.T, url string, body []byte) int {
	t.Helper()
	res, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// tailnetPeer makes every request look like it came from the address, as a
// request over the tailnet does. The test server is on loopback.
func tailnetPeer(h http.Handler, ip string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = netip.AddrPortFrom(netip.MustParseAddr(ip), 50000).String()
		h.ServeHTTP(w, r)
	})
}

func TestThePhoneApprovesAHumanTokenThroughThePage(t *testing.T) {
	r := newRig(t, defaultFiles())
	page := httptest.NewServer(tailnetPeer(approve.Handler(r.srv), phoneIP.String()))
	defer page.Close()

	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	if !strings.Contains(get(t, page.URL+"/"), "/op/"+ch.Nonce) {
		t.Fatal("the page does not list the waiting operation")
	}
	if !strings.Contains(get(t, page.URL+"/op/"+ch.Nonce), "gleb") {
		t.Fatal("the operation page does not show the gateway's text")
	}

	other := r.phone.assert(t, []byte("a challenge of another operation"), 1)
	if code := post(t, page.URL+"/op/"+ch.Nonce, phoneBody(other.ID, other.ClientDataJSON, other.AuthenticatorData, other.Signature, nil, 0)); code == http.StatusOK || code == http.StatusNoContent {
		t.Fatalf("an assertion over another challenge was accepted: %d", code)
	}
	a := r.assertion(ch.Nonce)
	if code := post(t, page.URL+"/op/"+ch.Nonce, phoneBody(a.ID, a.ClientDataJSON, a.AuthenticatorData, a.Signature, nil, 0)); code >= 300 {
		t.Fatalf("the phone's proof was refused: %d", code)
	}
	if res := result[IssueResult](t, s); !strings.HasPrefix(res.Token, "vkt_") {
		t.Fatalf("%+v", res)
	}
}

func TestAProofFromAnAddressThatEnrolledNothingProvesNothing(t *testing.T) {
	r := newRig(t, defaultFiles())
	page := httptest.NewServer(tailnetPeer(approve.Handler(r.srv), "100.64.0.9"))
	defer page.Close()

	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	a := r.assertion(ch.Nonce)
	if code := post(t, page.URL+"/op/"+ch.Nonce, phoneBody(a.ID, a.ClientDataJSON, a.AuthenticatorData, a.Signature, nil, 0)); code != http.StatusForbidden {
		t.Fatalf("want 403, got %d", code)
	}
	if len(r.srv.Pending()) != 1 {
		t.Fatal("the operation left the pending list")
	}
}

func TestThePhoneEnrollsItsFirstPasskeyThroughThePage(t *testing.T) {
	r := newRig(t, defaultFiles())
	os.Remove(filepath.Join(r.state, "proof-keys.json"))
	os.Remove(filepath.Join(r.state, "approvers.json"))
	// Any tailnet device may register while the enrollment is live.
	page := httptest.NewServer(tailnetPeer(approve.Handler(r.srv), "100.64.0.31"))
	defer page.Close()
	outside := httptest.NewServer(tailnetPeer(approve.Handler(r.srv), "192.168.1.9"))
	defer outside.Close()

	s := r.open(0, "proof.enroll", EnrollArgs{Name: "iphone"})
	link := s.challenge().Link
	path := strings.TrimPrefix(link, party.Origin)
	get(t, page.URL+path)
	e, ok := r.srv.Enrollment(strings.TrimPrefix(path, "/enroll/"))
	if !ok {
		t.Fatal("no enrollment")
	}
	reg := r.registration(e.Challenge)
	body := phoneBody(reg.ID, reg.ClientDataJSON, reg.AuthenticatorData, nil, reg.PublicKey, reg.Algorithm)
	if code := post(t, outside.URL+path, body); code != http.StatusForbidden {
		t.Fatalf("a registration from outside the tailnet: %d", code)
	}
	if code := post(t, page.URL+path, body); code >= 300 {
		t.Fatalf("the registration was refused: %d", code)
	}
	res := result[EnrollResult](t, s)
	if res.Name != "iphone" || res.From != "100.64.0.31" {
		t.Fatalf("%+v", res)
	}
	keys, err := proof.OpenKeys(filepath.Join(r.state, "proof-keys.json")).Load()
	if err != nil || len(keys) != 0 {
		t.Fatalf("the key is kept before the confirmation: %v %+v", err, keys)
	}
	result[ConfirmResult](t, r.open(0, "proof.confirm", ConfirmArgs{Confirm: res.Confirm}))

	// The phone's address now approves; another tailnet device does not.
	approver := httptest.NewServer(tailnetPeer(approve.Handler(r.srv), "100.64.0.31"))
	defer approver.Close()
	stranger := httptest.NewServer(tailnetPeer(approve.Handler(r.srv), "100.64.0.32"))
	defer stranger.Close()
	op := r.open(0, "token.issue", IssueArgs{As: "gleb"})
	ch := op.challenge()
	a := r.assertion(ch.Nonce)
	proveBody := phoneBody(a.ID, a.ClientDataJSON, a.AuthenticatorData, a.Signature, nil, 0)
	if code := post(t, stranger.URL+"/op/"+ch.Nonce, proveBody); code != http.StatusForbidden {
		t.Fatalf("a stranger on the tailnet: %d", code)
	}
	if code := post(t, approver.URL+"/op/"+ch.Nonce, proveBody); code >= 300 {
		t.Fatalf("the enrolled phone was refused: %d", code)
	}
}

// subscriptionBody is what the page's script posts for a PushSubscription.
func subscriptionBody(p *webpushtest.Phone, endpoint string) []byte {
	b64 := base64.RawURLEncoding.EncodeToString
	sub := p.Subscription(endpoint)
	out, _ := json.Marshal(map[string]any{
		"endpoint": sub.Endpoint, "expirationTime": nil,
		"keys": map[string]string{"p256dh": b64(sub.P256dh), "auth": b64(sub.Auth)},
	})
	return out
}

func TestThePhoneTurnsOnNoticesThroughThePageAndGetsOneForTheNextOperation(t *testing.T) {
	svc := newPushService()
	r := pushRig(t, svc)
	page := httptest.NewServer(tailnetPeer(approve.Handler(r.srv), phoneIP.String()))
	defer page.Close()
	stranger := httptest.NewServer(tailnetPeer(approve.Handler(r.srv), "100.64.0.9"))
	defer stranger.Close()

	vapid := base64.RawURLEncoding.EncodeToString(r.srv.VAPIDPublic())
	if !strings.Contains(get(t, page.URL+"/"), `data-vapid="`+vapid+`"`) {
		t.Fatal("the page does not give the phone the gateway's push key")
	}

	phone := webpushtest.NewPhone()
	body := subscriptionBody(phone, "https://web.push.apple.com/PHONE")
	if code := post(t, stranger.URL+"/notices", body); code != http.StatusForbidden {
		t.Fatalf("a stranger on the tailnet subscribed: %d", code)
	}
	if r.srv.Notices() != 0 {
		t.Fatal("the stranger's subscription was kept")
	}
	if code := post(t, page.URL+"/notices", body); code != http.StatusOK {
		t.Fatalf("the enrolled phone was refused: %d", code)
	}
	if code := post(t, page.URL+"/notices", body); code != http.StatusOK || r.srv.Notices() != 1 {
		t.Fatalf("the same subscription again: %d, %d kept", code, r.srv.Notices())
	}

	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	p := svc.next(t)
	if p.url != "https://web.push.apple.com/PHONE" {
		t.Fatalf("the notice went to %s", p.url)
	}
	clear, err := phone.Decrypt(p.body)
	if err != nil || !strings.Contains(string(clear), ch.Nonce) {
		t.Fatalf("%s %v", clear, err)
	}
	// The notice proves nothing: the tap lands on the page, which needs the passkey.
	if !strings.Contains(get(t, page.URL+"/op/"+ch.Nonce), "gleb") {
		t.Fatal("the operation page does not open for the notice's nonce")
	}
}
