package proof

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var party = Party{ID: "mac.tail1234.ts.net", Origin: "https://mac.tail1234.ts.net:7843"}

var challenge = []byte("one-time-challenge-bytes-0123456")

// authenticator makes real authenticator data, client data and signatures,
// the way a passkey does.
type authenticator struct {
	priv *ecdsa.PrivateKey
	id   []byte
}

func newAuthenticator(t *testing.T) authenticator {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return authenticator{priv: priv, id: []byte("credential-id-1")}
}

func (a authenticator) spki(t *testing.T) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&a.priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func clientDataJSON(t *testing.T, typ string, challenge []byte, origin string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"type":      typ,
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin":    origin,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func makeAuthData(rpID string, flags byte, count uint32, attested []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append([]byte{}, h[:]...)
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, count)
	return append(b, attested...)
}

// attestedData is AAGUID, credential ID length, credential ID and a stand-in
// for the COSE key.
func attestedData(id []byte) []byte {
	b := make([]byte, 16)
	b = binary.BigEndian.AppendUint16(b, uint16(len(id)))
	b = append(b, id...)
	return append(b, 0xa5, 0x01, 0x02)
}

const upuv = flagUP | flagUV

func (a authenticator) sign(t *testing.T, ad, cd []byte) []byte {
	t.Helper()
	ch := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func (a authenticator) registration(t *testing.T) Registration {
	t.Helper()
	return Registration{
		ID:                a.id,
		ClientDataJSON:    clientDataJSON(t, "webauthn.create", challenge, party.Origin),
		AuthenticatorData: makeAuthData(party.ID, upuv|flagAT, 0, attestedData(a.id)),
		PublicKey:         a.spki(t),
		Algorithm:         -7,
	}
}

func (a authenticator) assertion(t *testing.T, count uint32) Assertion {
	t.Helper()
	cd := clientDataJSON(t, "webauthn.get", challenge, party.Origin)
	ad := makeAuthData(party.ID, upuv, count, nil)
	return Assertion{ID: a.id, ClientDataJSON: cd, AuthenticatorData: ad, Signature: a.sign(t, ad, cd)}
}

func (a authenticator) key(t *testing.T, count uint32) Key {
	t.Helper()
	return Key{ID: a.id, PublicKey: a.spki(t), SignCount: count, Name: "phone"}
}

func wantFail(t *testing.T, err error, check string) {
	t.Helper()
	if err == nil {
		t.Fatalf("want a failure of %q, got success", check)
	}
	if !strings.Contains(err.Error(), check) {
		t.Fatalf("want error to name %q, got %q", check, err)
	}
}

func TestCheckRegistration(t *testing.T) {
	a := newAuthenticator(t)
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

	key, err := party.CheckRegistration(challenge, a.registration(t), "phone", now)
	if err != nil {
		t.Fatal(err)
	}
	if string(key.ID) != string(a.id) || key.Name != "phone" || !key.Added.Equal(now) || key.SignCount != 0 {
		t.Fatalf("unexpected key: %+v", key)
	}
	// The returned key must verify an assertion from the same passkey.
	if _, err := party.CheckAssertion(challenge, a.assertion(t, 0), []Key{key}); err != nil {
		t.Fatalf("enrolled key does not verify: %v", err)
	}

	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKIXPublicKey(edPub)

	cases := []struct {
		name   string
		mutate func(r *Registration)
		check  string
	}{
		{"wrong origin", func(r *Registration) {
			r.ClientDataJSON = clientDataJSON(t, "webauthn.create", challenge, "https://evil.example")
		}, "origin check"},
		{"wrong rpIdHash", func(r *Registration) {
			r.AuthenticatorData = makeAuthData("evil.example", upuv|flagAT, 0, attestedData(a.id))
		}, "rpIdHash check"},
		{"wrong challenge", func(r *Registration) {
			r.ClientDataJSON = clientDataJSON(t, "webauthn.create", []byte("other"), party.Origin)
		}, "challenge check"},
		{"wrong type", func(r *Registration) {
			r.ClientDataJSON = clientDataJSON(t, "webauthn.get", challenge, party.Origin)
		}, "type check"},
		{"UV unset", func(r *Registration) {
			r.AuthenticatorData = makeAuthData(party.ID, flagUP|flagAT, 0, attestedData(a.id))
		}, "user verified"},
		{"UP unset", func(r *Registration) {
			r.AuthenticatorData = makeAuthData(party.ID, flagUV|flagAT, 0, attestedData(a.id))
		}, "user present"},
		{"AT unset", func(r *Registration) {
			r.AuthenticatorData = makeAuthData(party.ID, upuv, 0, nil)
		}, "attested credential data flag"},
		{"credential ID differs from attested data", func(r *Registration) {
			r.ID = []byte("another-id")
		}, "credential ID check"},
		{"alg other than -7", func(r *Registration) { r.Algorithm = -257 }, "algorithm check"},
		{"non-P-256 key", func(r *Registration) { r.PublicKey = p384DER }, "not P-256"},
		{"non-ECDSA key", func(r *Registration) { r.PublicKey = edDER }, "not P-256"},
		{"key is not SPKI", func(r *Registration) { r.PublicKey = []byte("junk") }, "not valid SPKI"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := a.registration(t)
			c.mutate(&r)
			_, err := party.CheckRegistration(challenge, r, "phone", now)
			wantFail(t, err, c.check)
		})
	}
}

func TestCheckAssertion(t *testing.T) {
	a := newAuthenticator(t)
	keys := []Key{a.key(t, 0)}

	got, err := party.CheckAssertion(challenge, a.assertion(t, 0), keys)
	if err != nil {
		t.Fatal(err)
	}
	if got.SignCount != 0 || string(got.ID) != string(a.id) {
		t.Fatalf("unexpected key: %+v", got)
	}

	other := newAuthenticator(t)
	otherData := makeAuthData(party.ID, upuv, 7, nil)

	cases := []struct {
		name   string
		mutate func(as *Assertion)
		check  string
	}{
		{"wrong origin", func(as *Assertion) {
			as.ClientDataJSON = clientDataJSON(t, "webauthn.get", challenge, "https://evil.example")
			as.Signature = a.sign(t, as.AuthenticatorData, as.ClientDataJSON)
		}, "origin check"},
		{"wrong rpIdHash", func(as *Assertion) {
			as.AuthenticatorData = makeAuthData("evil.example", upuv, 0, nil)
			as.Signature = a.sign(t, as.AuthenticatorData, as.ClientDataJSON)
		}, "rpIdHash check"},
		{"wrong challenge", func(as *Assertion) {
			as.ClientDataJSON = clientDataJSON(t, "webauthn.get", []byte("other"), party.Origin)
			as.Signature = a.sign(t, as.AuthenticatorData, as.ClientDataJSON)
		}, "challenge check"},
		{"wrong type", func(as *Assertion) {
			as.ClientDataJSON = clientDataJSON(t, "webauthn.create", challenge, party.Origin)
			as.Signature = a.sign(t, as.AuthenticatorData, as.ClientDataJSON)
		}, "type check"},
		{"UV unset", func(as *Assertion) {
			as.AuthenticatorData = makeAuthData(party.ID, flagUP, 0, nil)
			as.Signature = a.sign(t, as.AuthenticatorData, as.ClientDataJSON)
		}, "user verified"},
		{"UP unset", func(as *Assertion) {
			as.AuthenticatorData = makeAuthData(party.ID, flagUV, 0, nil)
			as.Signature = a.sign(t, as.AuthenticatorData, as.ClientDataJSON)
		}, "user present"},
		{"signature over other data", func(as *Assertion) {
			as.Signature = a.sign(t, otherData, as.ClientDataJSON)
		}, "signature check"},
		{"signature from another key", func(as *Assertion) {
			as.Signature = other.sign(t, as.AuthenticatorData, as.ClientDataJSON)
		}, "signature check"},
		{"unknown credential ID", func(as *Assertion) { as.ID = []byte("nobody") }, "unknown passkey"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			as := a.assertion(t, 0)
			c.mutate(&as)
			_, err := party.CheckAssertion(challenge, as, keys)
			wantFail(t, err, c.check)
		})
	}
}

func TestAssertionSignCount(t *testing.T) {
	a := newAuthenticator(t)
	cases := []struct {
		name          string
		stored, sent  uint32
		wantErr       bool
		wantStoredNow uint32
	}{
		{"0 and 0 passes", 0, 0, false, 0},
		{"first nonzero count passes", 0, 4, false, 4},
		{"greater count passes", 5, 6, false, 6},
		{"lower nonzero count fails", 5, 3, true, 0},
		{"equal nonzero count fails", 5, 5, true, 0},
		{"zero after nonzero keeps the stored count", 5, 0, false, 5},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := party.CheckAssertion(challenge, a.assertion(t, c.sent), []Key{a.key(t, c.stored)})
			if c.wantErr {
				wantFail(t, err, "sign count check")
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.SignCount != c.wantStoredNow {
				t.Fatalf("sign count %d, want %d", got.SignCount, c.wantStoredNow)
			}
		})
	}
}

func TestErrorsHoldNoKeyOrSignatureBytes(t *testing.T) {
	a := newAuthenticator(t)
	as := a.assertion(t, 0)
	as.Signature = a.sign(t, makeAuthData(party.ID, upuv, 0, nil), []byte("other"))
	_, err := party.CheckAssertion(challenge, as, []Key{a.key(t, 0)})
	if err == nil {
		t.Fatal("want failure")
	}
	msg := err.Error()
	for _, secret := range [][]byte{as.Signature, a.spki(t)} {
		if strings.Contains(msg, string(secret)) || strings.Contains(msg, base64.StdEncoding.EncodeToString(secret)) {
			t.Fatalf("error holds secret bytes: %q", msg)
		}
	}
}
