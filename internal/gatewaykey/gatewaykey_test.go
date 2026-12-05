package gatewaykey

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTheKeyStaysTheSameAcrossStartsAndOnlyItsUserReadsIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "gateway-key.pem")
	first, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Public().Equal(again.Public()) {
		t.Fatal("a second start made a new key")
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
}

func TestThePublicKeyReadsBackFromItsText(t *testing.T) {
	k, err := LoadOrCreate(filepath.Join(t.TempDir(), "k.pem"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePublic(k.Public().String())
	if err != nil || !got.Equal(k.Public()) {
		t.Fatalf("%v, %v", got, err)
	}
	for _, bad := range []string{"", "ssh-ed25519 AAAA", "ed25519:", "ed25519:AAAA", "ed25519:!!"} {
		if _, err := ParsePublic(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestOnlyTheKeyThatSignedOpensThePayload(t *testing.T) {
	a, _ := LoadOrCreate(filepath.Join(t.TempDir(), "a.pem"))
	b, _ := LoadOrCreate(filepath.Join(t.TempDir(), "b.pem"))
	signed := a.Sign([]byte("send 2 secrets"))
	if got, err := signed.Open(a.Public()); err != nil || string(got) != "send 2 secrets" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := signed.Open(b.Public()); err != ErrSignature {
		t.Fatalf("another key opened it: %v", err)
	}
	signed.Payload = []byte("send 3 secrets")
	if _, err := signed.Open(a.Public()); err != ErrSignature {
		t.Fatalf("a changed payload opened: %v", err)
	}
	if _, err := signed.Open(PublicKey{}); err != ErrSignature {
		t.Fatalf("no key opened it: %v", err)
	}
}
