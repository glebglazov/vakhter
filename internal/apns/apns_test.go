package apns_test

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/apns"
	"github.com/glebglazov/vakhter/internal/apns/apnstest"
)

var phone = apns.Address{Token: strings.Repeat("ab", 32), App: "com.example.vakhter"}

func TestANoticeCarriesWhatAppleAsksFor(t *testing.T) {
	key, public := apnstest.NewKey(t)
	if err := key.Check(); err != nil {
		t.Fatal(err)
	}
	apple, now := apnstest.New(), time.Unix(1_800_000_000, 0)
	s := &apns.Sender{Key: key, Client: apple.Client(), Now: func() time.Time { return now }}
	send := func(to apns.Address) apnstest.Sent {
		t.Helper()
		if err := s.Send(t.Context(), to, apns.Push{Payload: []byte(`{"aps":{}}`), Collapse: "n1", Until: now.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		return apple.Next(t)
	}
	got := send(phone)
	if got.URL != "https://api.push.apple.com/3/device/"+phone.Token || got.Body != `{"aps":{}}` {
		t.Errorf("%s %s", got.URL, got.Body)
	}
	for name, want := range map[string]string{
		"apns-topic": phone.App, "apns-push-type": "alert", "apns-priority": "10", "apns-expiration": "1800000060", "apns-collapse-id": "n1",
	} {
		if v := got.Header.Get(name); v != want {
			t.Errorf("%s: %q, want %q", name, v, want)
		}
	}
	auth := got.Header.Get("Authorization")
	parts := strings.Split(strings.TrimPrefix(auth, "bearer "), ".")
	if len(parts) != 3 {
		t.Fatalf("authorization with %d parts", len(parts))
	}
	head, _ := base64.RawURLEncoding.DecodeString(parts[0])
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if string(head) != `{"alg":"ES256","kid":"KEY0000001"}` || string(claims) != `{"iat":1800000000,"iss":"TEAM000001"}` {
		t.Errorf("%s %s", head, claims)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("the signature does not fit the key")
	}

	// Apple refuses a new token within 20 minutes, and one older than an hour.
	now = now.Add(20 * time.Minute)
	if send(phone).Header.Get("Authorization") != auth {
		t.Error("a new token after 20 minutes")
	}
	now = now.Add(25 * time.Minute)
	if send(phone).Header.Get("Authorization") == auth {
		t.Error("the same token after 45 minutes")
	}
	xcode := phone
	xcode.Development = true
	if got := send(xcode); !strings.HasPrefix(got.URL, "https://api.sandbox.push.apple.com/") {
		t.Errorf("an app from Xcode: %s", got.URL)
	}
}

func TestAnErrorSaysTheReasonAndNotTheAddress(t *testing.T) {
	key, _ := apnstest.NewKey(t)
	key.Check()
	for _, c := range []struct {
		status     int
		body, want string
	}{
		{403, `{"reason":"InvalidProviderToken"}`, "do not go together"},
		{429, `{"reason":"TooManyRequests"}`, "429 TooManyRequests"},
		{500, "<html>" + phone.Token, "Apple answered 500"},
	} {
		apple := apnstest.New()
		apple.Answer = func(apnstest.Sent) (int, string) { return c.status, c.body }
		s := &apns.Sender{Key: key, Client: apple.Client()}
		if err := s.Send(t.Context(), phone, apns.Push{}); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), phone.Token) {
			t.Errorf("%d: %v", c.status, err)
		}
	}
	down := &apns.Sender{Key: key, Client: &http.Client{Transport: broken{}}}
	if err := down.Send(t.Context(), phone, apns.Push{}); err == nil || strings.Contains(err.Error(), phone.Token) {
		t.Errorf("no answer: %v", err)
	}
	gone := apnstest.New()
	gone.Answer = func(apnstest.Sent) (int, string) { return 410, `{"reason":"Unregistered"}` }
	if err := (&apns.Sender{Key: key, Client: gone.Client()}).Send(t.Context(), phone, apns.Push{}); !errors.Is(err, apns.ErrGone) {
		t.Errorf("410: %v", err)
	}
}

type broken struct{}

func (broken) RoundTrip(*http.Request) (*http.Response, error) { return nil, errors.New("no network") }

func TestBadKeysAndAddressesAreRefused(t *testing.T) {
	good, _ := apnstest.NewKey(t)
	for name, change := range map[string]func(*apns.Key){
		"team": func(k *apns.Key) { k.Team = "team" }, "key ID": func(k *apns.Key) { k.ID = "" }, "no PEM": func(k *apns.Key) { k.PEM = "secret text" },
		"half a PEM": func(k *apns.Key) { k.PEM = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" },
	} {
		k := good
		change(&k)
		if err := k.Check(); err == nil || strings.Contains(err.Error(), "secret text") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, a := range []apns.Address{{}, {Token: "../../x", App: phone.App}, {Token: phone.Token, App: "a\r\nb"}, {Token: strings.ToUpper(phone.Token), App: phone.App}} {
		if a.Check() == nil {
			t.Errorf("%+v was taken", a)
		}
	}
}
