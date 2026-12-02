package proof

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKeysRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "proof-keys.json")
	keys := OpenKeys(path)

	if got, err := keys.Load(); err != nil || len(got) != 0 {
		t.Fatalf("missing file: got %v, %v", got, err)
	}

	a, b := newAuthenticator(t), newAuthenticator(t)
	b.id = []byte("credential-id-2")
	ka, kb := a.key(t, 0), b.key(t, 0)
	ka.Added = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	kb.Name = "ipad"
	for _, k := range []Key{ka, kb} {
		if err := keys.Add(k); err != nil {
			t.Fatal(err)
		}
	}
	if err := keys.Add(ka); err == nil {
		t.Fatal("a duplicate credential ID was accepted")
	}

	got, err := OpenKeys(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || string(got[0].ID) != string(ka.ID) || !got[0].Added.Equal(ka.Added) ||
		string(got[0].PublicKey) != string(ka.PublicKey) || got[1].Name != "ipad" {
		t.Fatalf("round trip changed the keys: %+v", got)
	}

	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", st.Mode().Perm())
	}
	// The atomic rename leaves no temporary file behind.
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("directory holds %d files, want 1", len(entries))
	}
}

func TestKeysUpdateAndRemove(t *testing.T) {
	keys := OpenKeys(filepath.Join(t.TempDir(), "proof-keys.json"))
	a, b := newAuthenticator(t), newAuthenticator(t)
	b.id = []byte("credential-id-2")
	ka, kb := a.key(t, 0), b.key(t, 0)
	kb.Name = "ipad"
	if err := keys.Add(ka); err != nil {
		t.Fatal(err)
	}
	if err := keys.Add(kb); err != nil {
		t.Fatal(err)
	}

	ka.SignCount = 9
	if err := keys.Update(ka); err != nil {
		t.Fatal(err)
	}
	if err := keys.Update(Key{ID: []byte("nobody")}); err == nil {
		t.Fatal("update of an unknown key succeeded")
	}
	got, _ := keys.Load()
	if got[0].SignCount != 9 {
		t.Fatalf("sign count %d, want 9", got[0].SignCount)
	}

	if n, err := keys.Remove("ipad"); err != nil || n != 1 {
		t.Fatalf("remove by name: %d, %v", n, err)
	}
	id := "Y3JlZGVudGlhbC1pZC0x" // base64url of "credential-id-1"
	if n, err := keys.Remove(id); err != nil || n != 1 {
		t.Fatalf("remove by ID: %d, %v", n, err)
	}
	if n, err := keys.Remove("phone"); err != nil || n != 0 {
		t.Fatalf("remove of nothing: %d, %v", n, err)
	}
	if got, _ := keys.Load(); len(got) != 0 {
		t.Fatalf("keys left: %+v", got)
	}
}
