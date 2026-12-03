package webpush_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/webpush"
	"github.com/glebglazov/vakhter/internal/webpush/webpushtest"
)

var b64 = base64.RawURLEncoding

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The example of RFC 8291 appendix A.
const (
	rfcPlaintext = "When I grow up, I want to be a watermelon"
	rfcASPrivate = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
	rfcUAPrivate = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"
	rfcUAPublic  = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
	rfcAuth      = "BTBZMqHH6r4Tts7J_aSIgg"
	rfcSalt      = "DGv6ra1nlYgDCS1FRnbzlw"
	rfcBody      = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
)

func TestEncryptionMatchesTheRFC8291Example(t *testing.T) {
	as, err := ecdh.P256().NewPrivateKey(unb64(t, rfcASPrivate))
	if err != nil {
		t.Fatal(err)
	}
	got, err := webpush.EncryptWith([]byte(rfcPlaintext), unb64(t, rfcUAPublic), unb64(t, rfcAuth), as, unb64(t, rfcSalt))
	if err != nil {
		t.Fatal(err)
	}
	if b64.EncodeToString(got) != rfcBody {
		t.Fatalf("body differs from the RFC's:\n got %s\nwant %s", b64.EncodeToString(got), rfcBody)
	}
}

func TestTheBrowserSideReadsTheRFC8291Example(t *testing.T) {
	ua, _ := ecdh.P256().NewPrivateKey(unb64(t, rfcUAPrivate))
	phone := &webpushtest.Phone{Priv: ua, Auth: unb64(t, rfcAuth)}
	got, err := phone.Decrypt(unb64(t, rfcBody))
	if err != nil || string(got) != rfcPlaintext {
		t.Fatalf("%q %v", got, err)
	}
}

func TestEncryptionRoundTripsAndNeverRepeats(t *testing.T) {
	phone := webpushtest.NewPhone()
	sub := phone.Subscription("https://push.example/x")
	a, err := webpush.Encrypt([]byte("hello"), sub.P256dh, sub.Auth)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := webpush.Encrypt([]byte("hello"), sub.P256dh, sub.Auth)
	if string(a) == string(b) {
		t.Fatal("two messages have the same bytes: the salt or the key is reused")
	}
	if got, err := phone.Decrypt(a); err != nil || string(got) != "hello" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := webpushtest.NewPhone().Decrypt(a); err == nil {
		t.Fatal("another phone read the message")
	}
	if _, err := webpush.Encrypt(make([]byte, webpush.MaxPayload+1), sub.P256dh, sub.Auth); err == nil {
		t.Fatal("a payload over one record was accepted")
	}
}

func TestTheVAPIDKeyIsKeptPrivateAndStaysTheSame(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "push-vapid.pem")
	k1, err := webpush.LoadOrCreateVAPID(path)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := webpush.LoadOrCreateVAPID(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(k1.Public()) != string(k2.Public()) {
		t.Fatal("a second load made a new key")
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	os.WriteFile(path, []byte("junk"), 0o600)
	if _, err := webpush.LoadOrCreateVAPID(path); err == nil {
		t.Fatal("a file that holds no key was accepted")
	}
}

// fakeService is a push service that keeps the last request and answers with a
// status. It never leaves the process.
type fakeService struct {
	status int
	req    *http.Request
	body   []byte
}

func (f *fakeService) RoundTrip(r *http.Request) (*http.Response, error) {
	f.req = r
	f.body, _ = io.ReadAll(r.Body)
	return &http.Response{StatusCode: f.status, Body: http.NoBody, Header: http.Header{}}, nil
}

func TestTheRequestCarriesAVAPIDTokenThatVerifiesAndMessageForThePhone(t *testing.T) {
	key, _ := webpush.LoadOrCreateVAPID(filepath.Join(t.TempDir(), "v.pem"))
	svc := &fakeService{status: 201}
	now := time.Unix(1_800_000_000, 0)
	s := &webpush.Sender{Key: key, Subject: "https://mac.test.ts.net:7843", Client: &http.Client{Transport: svc}, Now: func() time.Time { return now }}
	phone := webpushtest.NewPhone()
	sub := phone.Subscription("https://web.push.apple.com/QWERTY?x=1")
	if err := s.Send(context.Background(), sub, []byte(`{"nonce":"n"}`), 60*time.Second); err != nil {
		t.Fatal(err)
	}
	h := svc.req.Header
	if h.Get("TTL") != "60" || h.Get("Urgency") != "high" || h.Get("Content-Encoding") != "aes128gcm" {
		t.Fatalf("headers %v", h)
	}
	if got, err := phone.Decrypt(svc.body); err != nil || string(got) != `{"nonce":"n"}` {
		t.Fatalf("%q %v", got, err)
	}

	auth := h.Get("Authorization")
	token, k, ok := strings.Cut(strings.TrimPrefix(auth, "vapid t="), ", k=")
	if !ok || k != b64.EncodeToString(key.Public()) {
		t.Fatalf("authorization %q", auth)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q", token)
	}
	pub, err := ecdh.P256().NewPublicKey(unb64(t, k))
	if err != nil {
		t.Fatal(err)
	}
	raw := pub.Bytes()
	ecpub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(raw[1:33]), Y: new(big.Int).SetBytes(raw[33:])}
	sig := unb64(t, parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(ecpub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the signature does not verify with the public key")
	}
	if string(unb64(t, parts[0])) != `{"typ":"JWT","alg":"ES256"}` {
		t.Fatalf("header %s", unb64(t, parts[0]))
	}
	var claims struct {
		Aud, Sub string
		Exp      int64
	}
	if err := json.Unmarshal(unb64(t, parts[1]), &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Aud != "https://web.push.apple.com" || claims.Sub != "https://mac.test.ts.net:7843" ||
		claims.Exp <= now.Unix() || claims.Exp > now.Add(24*time.Hour).Unix() {
		t.Fatalf("claims %+v", claims)
	}
}

func TestAnErrorNeverHoldsTheEndpoint(t *testing.T) {
	key, _ := webpush.LoadOrCreateVAPID(filepath.Join(t.TempDir(), "v.pem"))
	phone := webpushtest.NewPhone()
	sub := phone.Subscription("https://web.push.apple.com/SECRETPATH")
	for status, wantGone := range map[int]bool{404: true, 410: true, 503: false} {
		s := &webpush.Sender{Key: key, Subject: "https://x", Client: &http.Client{Transport: &fakeService{status: status}}}
		err := s.Send(context.Background(), sub, []byte("x"), time.Minute)
		if errors.Is(err, webpush.ErrGone) != wantGone || err == nil {
			t.Fatalf("%d: %v", status, err)
		}
		if strings.Contains(err.Error(), "SECRETPATH") {
			t.Fatalf("the error holds the endpoint: %v", err)
		}
	}
	down := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) { return nil, errors.New("connection refused") })}
	err := (&webpush.Sender{Key: key, Subject: "https://x", Client: down}).Send(context.Background(), sub, []byte("x"), time.Minute)
	if err == nil || strings.Contains(err.Error(), "SECRETPATH") {
		t.Fatalf("%v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
