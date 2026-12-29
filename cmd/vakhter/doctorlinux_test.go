package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/install"
)

// useLinux turns the healthy Mac of newWorld into a healthy Linux gateway: the
// systemd units are the jobs, the socket folder is
// gone until the unit makes it, and the CA is trusted through the run bundle.
func (w *world) useLinux(t *testing.T) {
	t.Helper()
	l := install.DefaultLayoutFor("linux")
	l.State, l.Public = w.l.State, w.l.Public
	l.SocketDir = filepath.Join(t.TempDir(), "missing")
	l.Daemon.File = filepath.Join(t.TempDir(), install.SystemdService)
	l.Renewal.File = filepath.Join(t.TempDir(), install.SystemdTimer)
	os.WriteFile(l.Daemon.File, []byte("unit"), 0o644)
	os.WriteFile(l.Renewal.File, []byte("unit"), 0o644)
	l.Upgrade, l.UpgraderRun = t.TempDir(), filepath.Join(t.TempDir(), install.SystemdUpgraderService)
	l.Upgrader = nil
	for _, unit := range []string{install.SystemdUpgraderPath, install.SystemdUpgraderTimer} {
		l.Upgrader = append(l.Upgrader, install.Service{Name: unit, File: filepath.Join(t.TempDir(), unit)})
		os.WriteFile(l.Upgrader[len(l.Upgrader)-1].File, []byte("unit"), 0o644)
		w.sys.loaded[unit] = true
	}
	layout, w.l = l, l
	delete(w.sys.loaded, install.Label)
	delete(w.sys.loaded, install.CertLabel)
	w.sys.loaded[install.SystemdService], w.sys.loaded[install.SystemdTimer] = true, true
	useKeychain(t, runBundle{})
	t.Setenv("SSL_CERT_FILE", filepath.Join(w.g.public, "ca.pem")) // a file of certificates stands in for the public roots
}

func TestDoctorPassesEveryCheckOnAHealthyLinuxGateway(t *testing.T) {
	w := newWorld(t, worldOptions{})
	w.useLinux(t)
	out, _ := w.doctor(t)
	has(t, out, "✓ state, public and socket folders", "✓ daemon loaded: vakhter.service",
		"✓ certificate renewal job loaded: vakhter-cert.timer", "✓ socket answers this user", "✓ gateway CA trusted by this user")
	for _, not := range []string{"keychain", "✗"} {
		if strings.Contains(out, not) {
			t.Errorf("a healthy Linux gateway shows %q:\n%s", not, out)
		}
	}
}

func TestDoctorNamesSystemdAndTheJournalWhenTheLinuxDaemonIsDown(t *testing.T) {
	w := newWorld(t, worldOptions{})
	w.useLinux(t)
	delete(w.sys.loaded, install.SystemdService)
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✗ daemon loaded: systemd does not have vakhter.service", doctorFixCommand)

	w.sys.loaded[install.SystemdService], w.sys.proxyBusy = true, false
	out, _ = w.doctor(t)
	has(t, out, "journalctl -u vakhter.service")
}

func TestDoctorFixLoadsTheRenewalJobThatIsNotLoaded(t *testing.T) {
	w := newWorld(t, worldOptions{})
	delete(w.sys.loaded, install.CertLabel)
	out, err := w.fix(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	has(t, out, "+ certificate renewal job "+install.CertLabel+" loaded", "✓ certificate renewal job loaded")
	if len(w.sys.calls) != 1 || w.sys.calls[0] != "bootstrap "+install.CertLabel {
		t.Fatalf("calls: %v", w.sys.calls)
	}
}

func TestTheRunBundleTrustsTheCAOnlyWhenItIsACertificateAndPublicRootsExist(t *testing.T) {
	w := newWorld(t, worldOptions{})
	ca := filepath.Join(w.g.public, "ca.pem")
	t.Setenv("SSL_CERT_FILE", ca)
	if err := (runBundle{}).Verify(ca); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", filepath.Join(t.TempDir(), "no-roots.pem"))
	if err := (runBundle{}).Verify(ca); err == nil {
		t.Error("missing roots were accepted")
	}
	notPEM := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(notPEM, []byte("nope"), 0o644)
	t.Setenv("SSL_CERT_FILE", ca)
	if err := (runBundle{}).Verify(notPEM); err == nil {
		t.Error("a file that is no certificate was accepted")
	}
}
