package install

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const statusRunning = `{
  "BackendState": "Running",
  "CertDomains": ["mac.tail1234.ts.net"],
  "Self": {"DNSName": "mac.tail1234.ts.net.", "TailscaleIPs": ["fd7a:115c:a1e0::1", "100.64.0.1"]}
}`

func TestTheTailnetIsReadFromTheStatus(t *testing.T) {
	got, err := parseTailnet([]byte(statusRunning))
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "mac.tail1234.ts.net" || got.IP != netip.MustParseAddr("100.64.0.1") || got.ApproveAddr() != "100.64.0.1:7843" {
		t.Fatalf("%+v", got)
	}
}

func TestTheStatusSaysWhatToFixWhenThereIsNoCertificate(t *testing.T) {
	for want, status := range map[string]string{
		"HTTPS certificates are off": strings.Replace(statusRunning, `["mac.tail1234.ts.net"]`, `null`, 1),
		"start it and sign in":       strings.Replace(statusRunning, "Running", "Stopped", 1),
		"no tailnet name":            `{"BackendState":"Running","Self":{}}`,
		"no tailnet IPv4":            strings.Replace(statusRunning, `"100.64.0.1"`, `"fd7a:115c:a1e0::2"`, 1),
		"tailscale status":           `not json`,
	} {
		if _, err := parseTailnet([]byte(status)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}
}

// fakeTailscale writes the files as `tailscale cert` does.
type fakeTailscale struct {
	tn     Tailnet
	err    error
	called []string
}

func (f *fakeTailscale) Peers() ([]Peer, error)    { return nil, nil }
func (f *fakeTailscale) Tailnet() (Tailnet, error) { return f.tn, f.err }
func (f *fakeTailscale) Cert(name, certFile, keyFile string) error {
	f.called = append(f.called, name)
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(certFile, []byte("CERT "+name), 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyFile, []byte("KEY "+name), 0o600)
}

func TestRenewingTheCertificateWritesBothFilesAndGivesThemToTheSystemUser(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	ts := &fakeTailscale{tn: Tailnet{Name: "mac.tail1234.ts.net", IP: netip.MustParseAddr("100.64.0.1")}}
	tn, err := RenewCert(f, ts, w.layout)
	if err != nil || tn != ts.tn {
		t.Fatalf("%+v %v", tn, err)
	}
	cert, key := w.layout.CertFiles()
	if w.read(t, cert) != "CERT mac.tail1234.ts.net" || w.read(t, key) != "KEY mac.tail1234.ts.net" {
		t.Fatal("the files are not written")
	}
	for _, path := range []string{cert, key} {
		if got := f.owners[strings.TrimPrefix(path, "/")]; got != "301:301" {
			t.Errorf("owner of %s = %q", path, got)
		}
	}
}

func TestRenewingNeedsTheSystemUserAndATailnetWithCertificates(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	ts := &fakeTailscale{}
	if _, err := RenewCert(f, ts, w.layout); err == nil || !strings.Contains(err.Error(), "setup") {
		t.Fatalf("no system user: %v", err)
	}
	f.users[User] = 301
	ts.err = errors.New("HTTPS certificates are off")
	if _, err := RenewCert(f, ts, w.layout); err == nil || len(ts.called) != 0 {
		t.Fatalf("%v %v", err, ts.called)
	}
}

func TestAChangedRenewalPlistRestartsOnlyTheRenewalJob(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	w.put(filepath.Join(w.root, w.layout.Renewal.File), "an old plist", 0o644)
	f.calls = nil
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	if !f.called("UnloadService") || !f.loaded[CertLabel] || !f.loaded[Label] {
		t.Fatalf("%v %v", f.calls, f.loaded)
	}
	if strings.Contains(w.read(t, w.layout.Renewal.File), "an old plist") {
		t.Fatal("the plist is not replaced")
	}
}

func TestPeersComeFromTheStatusWithTheirOnlineState(t *testing.T) {
	status := `{"Peer": {
	  "k1": {"HostName": "localhost", "DNSName": "localhost.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.31", "fd7a:115c:a1e0::31"], "Online": true},
	  "k2": {"HostName": "ipad", "DNSName": "", "TailscaleIPs": ["100.64.0.32"], "Online": false}}}`
	got, err := parsePeers([]byte(status))
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if got[0].Name != "ipad" || got[0].Online || got[0].IPs[0] != netip.MustParseAddr("100.64.0.32") {
		t.Errorf("%+v", got[0])
	}
	if got[1].Name != "localhost.tail1234.ts.net" || !got[1].Online || len(got[1].IPs) != 2 {
		t.Errorf("%+v", got[1])
	}
}
