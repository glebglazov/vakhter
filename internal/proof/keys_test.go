package proof

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

// A keys file of an older version kept the address of each key. The
// migration makes each address an approver device, removes a key that had no
// address, and does nothing on a second run.
func TestTheMigrationMakesEachKeyAddressAnApproverDevice(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "proof-keys.json")
	old := `[{"id":"Y3JlZA==","public_key":"cGs=","sign_count":3,"added":"2026-12-01T10:00:00Z","name":"phone","from":"100.64.0.7"},` +
		`{"id":"Y3JlZDI=","public_key":"cGs=","added":"2026-12-01T10:00:00Z","name":"phone","from":"100.64.0.8"},` +
		`{"id":"b2xk","public_key":"cGs=","added":"2026-11-01T10:00:00Z","name":"older"}]`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, approvers := OpenKeys(path), OpenApprovers(filepath.Join(dir, "approvers.json"))

	dropped, err := MigrateApprovers(keys, approvers)
	if err != nil || len(dropped) != 1 || dropped[0].Name != "older" {
		t.Fatalf("dropped %+v, %v", dropped, err)
	}
	got, _ := keys.Load()
	if len(got) != 2 || got[0].SignCount != 3 {
		t.Fatalf("keys after the migration: %+v", got)
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), `"from"`) {
		t.Fatalf("the keys file still holds addresses: %s", data)
	}
	devices, _ := approvers.Load()
	want := []Approver{
		{Name: "phone", From: netip.MustParseAddr("100.64.0.7"), Added: got[0].Added},
		{Name: "100.64.0.8", From: netip.MustParseAddr("100.64.0.8"), Added: got[1].Added},
	}
	if !slices.Equal(devices, want) {
		t.Fatalf("devices %+v, want %+v", devices, want)
	}

	if err := approvers.Add(Approver{Name: "ipad", From: netip.MustParseAddr("100.64.0.9")}); err != nil {
		t.Fatal(err)
	}
	if dropped, err := MigrateApprovers(keys, approvers); err != nil || dropped != nil {
		t.Fatalf("second run: %+v, %v", dropped, err)
	}
	if devices, _ := approvers.Load(); len(devices) != 3 {
		t.Fatalf("the second run changed the devices: %+v", devices)
	}
}

func TestApproverDevicesHaveOneNameAndOneAddressEach(t *testing.T) {
	approvers := OpenApprovers(filepath.Join(t.TempDir(), "approvers.json"))
	if dropped, err := MigrateApprovers(OpenKeys(filepath.Join(t.TempDir(), "none.json")), approvers); err != nil || dropped != nil {
		t.Fatalf("a gateway with no keys: %+v, %v", dropped, err)
	}
	ipad := Approver{Name: "ipad", From: netip.MustParseAddr("100.64.0.9")}
	if err := approvers.Add(ipad); err != nil {
		t.Fatal(err)
	}
	for _, d := range []Approver{{Name: "ipad", From: netip.MustParseAddr("100.64.0.10")}, {Name: "tablet", From: ipad.From}} {
		if err := approvers.Add(d); err == nil {
			t.Fatalf("%+v was added next to %+v", d, ipad)
		}
	}
	if ok, _ := approvers.Has(ipad.From); !ok {
		t.Fatal("the device is not there")
	}
	if _, err := approvers.Remove("phone"); err == nil {
		t.Fatal("removed a device that is not there")
	}
	if gone, err := approvers.Remove("ipad"); err != nil || gone != ipad {
		t.Fatalf("%+v, %v", gone, err)
	}
	if ok, _ := approvers.Has(ipad.From); ok {
		t.Fatal("the device is still there")
	}
}
