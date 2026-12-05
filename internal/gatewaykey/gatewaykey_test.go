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
