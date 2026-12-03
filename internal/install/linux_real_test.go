//go:build linux

package install

import "testing"

// These read the real user database through getent and change nothing, so
// they run as any user.
func TestLinuxReadsTheRealUserDatabase(t *testing.T) {
	if uid, ok, err := (Linux{}).UserID("root"); err != nil || !ok || uid != 0 {
		t.Fatalf("root: %d %v %v", uid, ok, err)
	}
	if _, ok, err := (Linux{}).UserID("_vakhter_no_such_user"); err != nil || ok {
		t.Fatalf("a missing user: %v %v", ok, err)
	}
	if err := (Linux{}).DeleteUser("_vakhter_no_such_user"); err != nil {
		t.Fatalf("deleting a missing user: %v", err)
	}
	id, err := (Linux{}).FreeSystemID()
	if err != nil || id < firstSystemID || id > lastLinuxID {
		t.Fatalf("free id %d: %v", id, err)
	}
	if uid, ok, _ := (Linux{}).UserID("root"); ok && uid == id {
		t.Fatal("the free id is root's")
	}
}
