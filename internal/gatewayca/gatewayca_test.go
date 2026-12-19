package gatewayca

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pool(t *testing.T, ca *CA) *x509.CertPool {
	pem, err := os.ReadFile(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(pem) {
		t.Fatal("bad pem")
	}
	return p
}

func verify(t *testing.T, ca *CA, host string) error {
	leaf, err := ca.Leaf(host)
	if err != nil {
		t.Fatal(err)
	}
	_, err = leaf.Leaf.Verify(x509.VerifyOptions{Roots: pool(t, ca), DNSName: host})
	return err
}

func TestLeafVerifiesOnlyForPolicyHosts(t *testing.T) {
	ca, err := LoadOrCreate(t.TempDir(), t.TempDir(), []string{"api.github.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, ca, "api.github.com"); err != nil {
		t.Fatalf("policy host: %v", err)
	}
	if err := verify(t, ca, "evil.example.com"); err == nil {
		t.Fatal("leaf for a host outside the policy verified")
	}
}

func TestLeafIsCached(t *testing.T) {
	ca, _ := LoadOrCreate(t.TempDir(), t.TempDir(), []string{"a.com"})
	x, _ := ca.Leaf("a.com")
	y, _ := ca.Leaf("a.com")
	if x != y {
		t.Fatal("leaf made twice")
	}
}

func TestReloadAndCoverage(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreate(dir, dir, []string{"a.com"})
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadOrCreate(dir, dir, []string{"a.com"})
	if err != nil || !again.cert.Equal(first.cert) {
		t.Fatalf("reload: %v", err)
	}
	_, err = LoadOrCreate(dir, dir, []string{"a.com", "b.com"})
	sum := sha1.Sum(first.cert.Raw)
	oldCert := strings.ToUpper(hex.EncodeToString(sum[:]))
	if err == nil || !strings.Contains(err.Error(), "vakhter ca renew") || !strings.Contains(err.Error(), "b.com") ||
		!strings.Contains(err.Error(), first.cert.Subject.CommonName) || !strings.Contains(err.Error(), oldCert) {
		t.Fatalf("err = %v", err)
	}
	fi, _ := os.Stat(dir + "/ca-key.pem")
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", fi.Mode())
	}
}

func TestEachNewCAHasItsOwnVakhterName(t *testing.T) {
	a, _ := LoadOrCreate(t.TempDir(), t.TempDir(), []string{"a.com"})
	b, _ := LoadOrCreate(t.TempDir(), t.TempDir(), []string{"a.com"})
	for _, ca := range []*CA{a, b} {
		s := ca.cert.Subject
		if len(s.Organization) != 1 || s.Organization[0] != "vakhter" ||
			len(s.OrganizationalUnit) != 1 || !strings.Contains(s.OrganizationalUnit[0], "@") ||
			!strings.HasPrefix(s.CommonName, "vakhter gateway CA "+time.Now().UTC().Format("2006-01-02")+" ") {
			t.Fatalf("subject %v", s)
		}
	}
	if a.cert.Subject.CommonName == b.cert.Subject.CommonName {
		t.Fatalf("two CAs share the name %q", a.cert.Subject.CommonName)
	}
}

func TestHalfCAIsAnError(t *testing.T) {
	dir := t.TempDir()
	LoadOrCreate(dir, dir, []string{"a.com"})
	os.Remove(dir + "/ca.pem")
	if _, err := LoadOrCreate(dir, dir, []string{"a.com"}); err == nil {
		t.Fatal("half CA accepted")
	}
}

func TestRenewKeepsTheOldCAAsideAndMakesOneForTheNewHosts(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreate(dir, dir, []string{"a.com"})
	if err != nil {
		t.Fatal(err)
	}
	renewed, old, err := renew(dir, dir, []string{"a.com", "b.com"})
	if err != nil || old == nil || old.SHA1() != first.SHA1() || renewed.SHA1() == first.SHA1() {
		t.Fatalf("renew: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "old-ca", first.SHA1(), "ca-key.pem")); err != nil {
		t.Fatalf("the old key is not kept: %v", err)
	}
	loaded, err := LoadOrCreate(dir, dir, []string{"a.com", "b.com"})
	if err != nil || loaded.SHA1() != renewed.SHA1() {
		t.Fatalf("the new CA does not load or cover: %v", err)
	}
	if err := verify(t, loaded, "b.com"); err != nil {
		t.Fatalf("new host: %v", err)
	}

	empty := t.TempDir()
	if renewed, old, err := renew(empty, empty, []string{"a.com"}); err != nil || old != nil || renewed == nil {
		t.Fatalf("renew with no CA: %v %v", old, err)
	}
}

func TestKeyAndOldCAsStayPrivateWhileTheCertificateIsPublic(t *testing.T) {
	state, public := t.TempDir(), t.TempDir()
	first, err := LoadOrCreate(state, public, []string{"a.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(public, "ca-key.pem")); err == nil {
		t.Fatal("the key is in the public folder")
	}
	if first.CertPath() != filepath.Join(public, "ca.pem") {
		t.Fatalf("cert path %s", first.CertPath())
	}
	renewed, old, err := renew(state, public, []string{"a.com"})
	if err != nil || old.SHA1() != first.SHA1() {
		t.Fatalf("renew: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "old-ca", first.SHA1(), "ca-key.pem")); err != nil {
		t.Fatalf("old key not kept in state: %v", err)
	}
	opened, err := Open(state, public)
	if err != nil || opened.SHA1() != renewed.SHA1() {
		t.Fatalf("open: %v", err)
	}
}

// A policy can have no host at all, for example when its only tool is an aws
// tool. Its CA must still sign for no host, not for every host.
func TestACAWithNoPolicyHostSignsForNoHost(t *testing.T) {
	ca, err := LoadOrCreate(t.TempDir(), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, ca, "evil.example.com"); err == nil {
		t.Fatal("a CA made for no host signed a leaf that verifies for any host")
	}
}

func renew(keyDir, certDir string, hosts []string) (renewed, old *CA, err error) {
	if renewed, err = New(keyDir, certDir, hosts); err != nil {
		return nil, nil, err
	}
	old, err = renewed.Keep()
	return renewed, old, err
}

func TestANewCAIsNotOnDiskUntilItIsKept(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreate(dir, dir, []string{"a.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(dir, dir, []string{"a.com", "b.com"}); err != nil {
		t.Fatal(err)
	}
	if opened, err := Open(dir, dir); err != nil || opened.SHA1() != first.SHA1() {
		t.Fatalf("a CA that was not kept replaced the one on disk: %v", err)
	}
}
