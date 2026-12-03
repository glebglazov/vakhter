package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/proof"
)

func (w *world) fix(t *testing.T) (string, error) {
	t.Helper()
	isRoot = func() bool { return true }
	return w.doctor(t, "--fix")
}

func TestDoctorFixRefusesWithoutRootAndChangesNothing(t *testing.T) {
	w := newWorld(t, worldOptions{})
	delete(w.sys.loaded, install.Label)
	out, err := w.doctor(t, "--fix")
	if err == nil || !strings.Contains(err.Error(), "sudo vakhter doctor --fix") {
		t.Fatalf("%v", err)
	}
	if out != "" || len(w.sys.calls) != 0 || w.sys.loaded[install.Label] {
		t.Fatalf("a refused fix did something: %q %v", out, w.sys.calls)
	}
}

func TestDoctorFixStartsAStoppedDaemonAndChecksAgain(t *testing.T) {
	w := newWorld(t, worldOptions{})
	delete(w.sys.loaded, install.Label)
	out, err := w.fix(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	has(t, out, "+ daemon restarted", "Checking again:", "✓ daemon loaded", "✓ socket answers this user", "✓ approval page answers")
	if !slices.Equal(w.sys.calls, []string{"bootstrap " + install.Label}) || !w.sys.loaded[install.Label] {
		t.Fatalf("launchd calls: %v", w.sys.calls)
	}
}

func TestDoctorFixInstallsThisProgramWhenTheDaemonRunsAnotherOne(t *testing.T) {
	w := newWorld(t, worldOptions{})
	useOwner(t) // sudo's owner, and a program file of other bytes than the daemon's
	self, _ := selfPath()
	w.l.Binary = filepath.Join(t.TempDir(), "libexec", "vakhter")
	os.MkdirAll(filepath.Dir(w.l.Binary), 0o755)
	os.WriteFile(w.l.Binary, []byte("an older build"), 0o755)
	w.l.Renewal.File = filepath.Join(t.TempDir(), install.CertLabel+".plist")
	layout = w.l

	out, _ := w.fix(t)
	has(t, out, "+ installed this program at "+w.l.Binary)
	got, _ := os.ReadFile(w.l.Binary)
	want, _ := os.ReadFile(self)
	if string(got) != string(want) {
		t.Fatal("the installed program is not this CLI")
	}
	// Install stops the daemon before it replaces the program and starts it
	// after, and loads the renewal job that was not loaded.
	if !slices.Equal(w.sys.calls, []string{"bootout " + install.Label, "bootstrap " + install.Label, "bootstrap " + install.CertLabel}) {
		t.Fatalf("launchd calls: %v", w.sys.calls)
	}
	// The fake launchd cannot restart the real daemon in this test, so the
	// check afterwards still sees the old one, and the fix does not run twice.
	has(t, out, "✗ daemon binary is this CLI")
	if n := strings.Count(out, "installed this program"); n != 1 {
		t.Fatalf("the install ran %d times:\n%s", n, out)
	}
}

func TestDoctorFixRestartsTheDaemonWhenTheInstalledProgramIsAlreadyThisOne(t *testing.T) {
	w := newWorld(t, worldOptions{})
	useOwner(t)
	self, _ := selfPath()
	data, _ := os.ReadFile(self)
	w.l.Binary = filepath.Join(t.TempDir(), "vakhter")
	os.WriteFile(w.l.Binary, data, 0o755)
	layout = w.l
	out, _ := w.fix(t)
	has(t, out, "+ daemon restarted")
	if strings.Contains(out, "installed this program") || !slices.Equal(w.sys.calls, []string{"bootout " + install.Label, "bootstrap " + install.Label}) {
		t.Fatalf("%v\n%s", w.sys.calls, out)
	}
}

func TestDoctorFixRenewsAnApprovalCertificateWithLessThan14DaysLeft(t *testing.T) {
	w := newWorld(t, worldOptions{validFor: 5 * 24 * time.Hour})
	w.ts.validFor = 0 // Tailscale gives a 90 day certificate now
	out, err := w.fix(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	has(t, out, "+ certificate of the approval page for mac.tail1234.ts.net", "✓ approval certificate days left: 89 days left")
	if w.ts.certs != 1 {
		t.Fatalf("tailscale cert ran %d times", w.ts.certs)
	}
}

func TestDoctorFixRepairsTheOwnerAndModeOfTheFolders(t *testing.T) {
	w := newWorld(t, worldOptions{})
	os.Chmod(w.l.State, 0o755) // a state that others may read
	pathOwner = func(path string) (int, error) {
		if path == w.l.Public && !slices.Contains(w.sys.chowns, path) {
			return 0, nil
		}
		return 301, nil
	}
	pre, _ := w.doctor(t)
	has(t, pre, "has mode 0755, not 0700", "belongs to uid 0, not _vakhter (301)")

	out, err := w.fix(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	has(t, out, "+ owner and mode of the state, public and socket folders", "✓ state, public and socket folders", "✓ daemon loaded")
	if fi, _ := os.Stat(w.l.State); fi.Mode().Perm() != 0o700 {
		t.Fatalf("state mode %v", fi.Mode().Perm())
	}
}

// A fault that needs the owner's phone or the owner's keychain only gets its
// command printed, and the daemon is never asked for a proof, a passkey, a
// token or a source.
func TestDoctorFixNeverTouchesWhatNeedsAProofAndOnlyPrintsItsCommand(t *testing.T) {
	w := newWorld(t, worldOptions{})
	w.kc.verifyErr = os.ErrPermission // the CA is not trusted
	w.ts.peers = nil                  // the phone left the tailnet
	keysBefore, _ := os.ReadFile(filepath.Join(w.g.state, "proof-keys.json"))
	out, err := w.fix(t)
	if err == nil {
		t.Fatal("two faults remain, so doctor fails")
	}
	has(t, out, "security add-trusted-cert", "sudo vakhter proof reset")
	if strings.Contains(out, "Checking again") || len(w.sys.calls) != 0 || len(w.kc.trusted) != 0 {
		t.Fatalf("it fixed something it must not: %v %v\n%s", w.sys.calls, w.kc.trusted, out)
	}
	if after, _ := os.ReadFile(filepath.Join(w.g.state, "proof-keys.json")); string(after) != string(keysBefore) {
		t.Fatal("the passkeys changed")
	}
	reads := []string{"status", "proof.list", "token.list", "policy.show"}
	f, err := os.Open(filepath.Join(w.g.state, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan(); {
		var e struct{ Op string }
		json.Unmarshal(sc.Bytes(), &e)
		if e.Op != "" && !slices.Contains(reads, e.Op) {
			t.Errorf("doctor --fix sent %q to the gateway", e.Op)
		}
	}
	if keys, _ := proof.OpenKeys(filepath.Join(w.g.state, "proof-keys.json")).Load(); len(keys) != 1 {
		t.Fatalf("%d passkeys", len(keys))
	}
}
