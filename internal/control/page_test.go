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

func TestThePhoneApprovesAHumanTokenThroughThePage(t *testing.T) {
	r := newRig(t, defaultFiles())
	page := httptest.NewServer(approve.Handler(r.srv, []netip.Addr{netip.MustParseAddr("127.0.0.1")}))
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

func TestAPostFromAnotherAddressProvesNothing(t *testing.T) {
	r := newRig(t, defaultFiles())
	page := httptest.NewServer(approve.Handler(r.srv, []netip.Addr{netip.MustParseAddr("100.64.0.9")}))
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
	page := httptest.NewServer(approve.Handler(r.srv, []netip.Addr{netip.MustParseAddr("127.0.0.1")}))
	defer page.Close()

	s := r.open(0, "proof.enroll", EnrollArgs{Name: "iphone"})
	link := s.challenge().Link
	path := strings.TrimPrefix(link, party.Origin)
	get(t, page.URL+path)
	e, ok := r.srv.Enrollment(strings.TrimPrefix(path, "/enroll/"))
	if !ok {
		t.Fatal("no enrollment")
	}
	reg := r.registration(e.Challenge)
	if code := post(t, page.URL+path, phoneBody(reg.ID, reg.ClientDataJSON, reg.AuthenticatorData, nil, reg.PublicKey, reg.Algorithm)); code >= 300 {
		t.Fatalf("the registration was refused: %d", code)
	}
	if res := result[PasskeyInfo](t, s); res.Name != "iphone" {
		t.Fatalf("%+v", res)
	}
	keys, err := proof.OpenKeys(filepath.Join(r.state, "proof-keys.json")).Load()
	if err != nil || len(keys) != 1 {
		t.Fatalf("%v %+v", err, keys)
	}
}
