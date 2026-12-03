package proof

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"path/filepath"
	"testing"
	"time"
)

func newTouchIDKey(t *testing.T) (*ecdsa.PrivateKey, TouchIDKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	return priv, TouchIDKey{PublicKey: spki, Added: time.Now()}
}

func sign(t *testing.T, priv *ecdsa.PrivateKey, message []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(message)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestATouchIDSignatureProvesOnlyItsOwnNonceAndText(t *testing.T) {
	priv, key := newTouchIDKey(t)
	sig := sign(t, priv, TouchIDMessage("nonce-1", "Approve the policy change"))
	if err := CheckTouchID(key, "nonce-1", "Approve the policy change", sig); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ nonce, text string }{
		"another nonce":             {"nonce-2", "Approve the policy change"},
		"another text":              {"nonce-1", "Approve something harmless"},
		"text moved into the nonce": {"nonce-1\nApprove", "the policy change"},
	} {
		if err := CheckTouchID(key, c.nonce, c.text, sig); err == nil {
			t.Errorf("%s: the signature was accepted", name)
		}
	}
}

func TestASignatureByAnotherKeyIsNoTouchIDProof(t *testing.T) {
	_, key := newTouchIDKey(t)
	other, _ := newTouchIDKey(t)
	sig := sign(t, other, TouchIDMessage("n", "t"))
	if err := CheckTouchID(key, "n", "t", sig); err == nil {
		t.Fatal("a signature by a key that is not enrolled was accepted")
	}
}

func TestOnlyAP256KeyCanBeEnrolledAndItMustSignTheEnrollment(t *testing.T) {
	priv, key := newTouchIDKey(t)
	now := time.Now()
	good := sign(t, priv, TouchIDMessage("n", "Enroll"))
	if _, err := CheckTouchIDEnrollment(key.PublicKey, "n", "Enroll", good, now); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckTouchIDEnrollment(key.PublicKey, "n", "Enroll", good[:len(good)-1], now); err == nil {
		t.Fatal("a cut signature enrolled a key")
	}
	if _, err := CheckTouchIDEnrollment([]byte("not a key"), "n", "Enroll", good, now); err == nil {
		t.Fatal("garbage enrolled as a key")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	if _, err := ParseTouchIDKey(spki, now); err == nil {
		t.Fatal("a P-384 key was accepted")
	}
}

func TestTheTouchIDStoreHoldsOneKeyInAPrivateFile(t *testing.T) {
	s := OpenTouchIDStore(filepath.Join(t.TempDir(), "state", "touchid-key.json"))
	if k, err := s.Load(); err != nil || k != nil {
		t.Fatalf("an empty store gave %v, %v", k, err)
	}
	_, first := newTouchIDKey(t)
	_, second := newTouchIDKey(t)
	if err := s.Set(first); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(second); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil || got == nil || string(got.PublicKey) != string(second.PublicKey) {
		t.Fatalf("enrolling again must replace the key: %v, %v", got, err)
	}
	if err := s.Remove(); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Load(); got != nil {
		t.Fatal("the key stayed after remove")
	}
	if err := s.Remove(); err != nil {
		t.Fatal("removing no key must not fail:", err)
	}
}
