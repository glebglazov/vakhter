package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCertRenewWritesTheCertificateAndGivesItToTheSystemUser(t *testing.T) {
	f, ts, l := useMac(t)
	f.users["_vakhter"] = 301
	if err := os.MkdirAll(filepath.Join(l.Root, l.State), 0o700); err != nil {
		t.Fatal(err)
	}
	out, _, err := run0(t, "cert", "renew")
	if err != nil || !strings.Contains(out, "mac.tail1234.ts.net") {
		t.Fatalf("%q %v", out, err)
	}
	cert, key := l.CertFiles()
	for _, path := range []string{cert, key} {
		if _, err := os.Stat(filepath.Join(l.Root, path)); err != nil {
			t.Errorf("%s: %v", path, err)
		}
		if !strings.Contains(strings.Join(f.chowns, "\n"), filepath.Join(l.Root, path)) {
			t.Errorf("%s is not chowned", path)
		}
	}
	if ts.certs != 1 {
		t.Errorf("tailscale cert ran %d times", ts.certs)
	}
}

func TestCertRenewIsForRoot(t *testing.T) {
	_, ts, _ := useMac(t)
	isRoot = func() bool { return false }
	if _, _, err := run0(t, "cert", "renew"); err == nil || !strings.Contains(err.Error(), "needs root") {
		t.Fatalf("%v", err)
	}
	if ts.certs != 0 {
		t.Error("tailscale cert ran for a user")
	}
}

func TestCertRenewSaysWhyTailscaleCannotGiveACertificate(t *testing.T) {
	f, ts, _ := useMac(t)
	f.users["_vakhter"] = 301
	ts.err = errNoTailnet
	if _, _, err := run0(t, "cert", "renew"); err != errNoTailnet {
		t.Fatalf("%v", err)
	}
}
