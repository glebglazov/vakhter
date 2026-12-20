package main

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/install"
)

// fakeSystem is the Mac for the root commands: a user table and the launchd
// services in memory. Chown only records, so tests run as a normal user.
type fakeSystem struct {
	users  map[string]int
	loaded map[string]bool
	owners map[string]string
	chowns []string
	// The approval page answers after PortBusy has been asked this many times.
	portClosedFor, portAsked int
	noSession                bool     // the owner has no graphical session
	proxyBusy                bool     // something listens on the proxy port
	calls                    []string // "bootstrap LABEL" and "bootout LABEL", in order
}

func (f *fakeSystem) UserID(name string) (int, bool, error) {
	uid, ok := f.users[name]
	return uid, ok, nil
}
func (f *fakeSystem) CreateUser(name string, uid, gid int) error {
	f.users[name] = uid
	return nil
}
func (f *fakeSystem) FreeSystemID() (int, error) { return 301, nil }
func (f *fakeSystem) DeleteUser(name string) error {
	delete(f.users, name)
	return nil
}
func (f *fakeSystem) Chown(path string, uid, gid int) error {
	f.chowns = append(f.chowns, path)
	return nil
}
func (f *fakeSystem) ServiceLoaded(label string) (bool, error) { return f.loaded[label], nil }
func (f *fakeSystem) LoadService(_, plist string) error {
	f.calls = append(f.calls, "bootstrap "+strings.TrimSuffix(filepath.Base(plist), ".plist"))
	f.loaded[strings.TrimSuffix(filepath.Base(plist), ".plist")] = true
	return nil
}
func (f *fakeSystem) UnloadService(label string) error {
	f.calls = append(f.calls, "bootout "+label)
	delete(f.loaded, label)
	return nil
}
func (f *fakeSystem) AgentLoaded(uid int, label string) (bool, error) {
	return f.loaded[fmt.Sprintf("gui/%d/%s", uid, label)], nil
}
func (f *fakeSystem) BootstrapAgent(uid int, plist string) error {
	if f.noSession {
		return errors.New("no graphical session")
	}
	label := strings.TrimSuffix(filepath.Base(plist), ".plist")
	f.calls = append(f.calls, "bootstrap agent "+label)
	f.loaded[fmt.Sprintf("gui/%d/%s", uid, label)] = true
	return nil
}
func (f *fakeSystem) BootoutAgent(uid int, label string) error {
	f.calls = append(f.calls, "bootout agent "+label)
	delete(f.loaded, fmt.Sprintf("gui/%d/%s", uid, label))
	return nil
}
func (f *fakeSystem) PortBusy(addr string) (bool, error) {
	if !strings.HasSuffix(addr, ":7843") {
		return f.proxyBusy, nil
	}
	f.portAsked++
	return f.portAsked > f.portClosedFor, nil
}

// fakeTailscale writes the files as `tailscale cert` does.
type fakeTailscale struct {
	tn    install.Tailnet
	err   error
	certs int
	peers []install.Peer
	// validFor is how long the certificates it writes last; 0 means 90 days.
	validFor time.Duration
}

func (f *fakeTailscale) Peers() ([]install.Peer, error) { return f.peers, nil }

func (f *fakeTailscale) Tailnet() (install.Tailnet, error) { return f.tn, f.err }
func (f *fakeTailscale) Cert(name, certFile, keyFile string) error {
	f.certs++
	os.MkdirAll(filepath.Dir(certFile), 0o700)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(cmp.Or(f.validFor, 90*24*time.Hour)),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

// useMac puts a fake Mac, a fake Tailscale and a temp layout in place of the
// real ones, and makes the process root.
func useMac(t *testing.T) (*fakeSystem, *fakeTailscale, install.Layout) {
	t.Helper()
	oldSys, oldAgents, oldTS, oldLayout, oldRoot, oldPrompt := system, agents, tailscale, layout, isRoot, promptInstaller
	t.Cleanup(func() {
		system, agents, tailscale, layout, isRoot, promptInstaller = oldSys, oldAgents, oldTS, oldLayout, oldRoot, oldPrompt
	})
	// The real one needs swiftc. A Mac without it must still set up.
	promptInstaller = func(context.Context, int) (install.PromptReport, error) {
		return install.PromptReport{}, errors.New("swiftc is missing")
	}
	root, err := os.MkdirTemp("", "vk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	f := &fakeSystem{users: map[string]int{}, loaded: map[string]bool{}, owners: map[string]string{}}
	ts := &fakeTailscale{tn: install.Tailnet{Name: "mac.tail1234.ts.net", IP: netip.MustParseAddr("100.64.0.1")}}
	l := install.DefaultLayoutFor("darwin")
	l.Root = root
	// The LaunchAgents load in the fake: never in the session of the person
	// who runs the tests.
	system, agents, tailscale, layout, isRoot = f, f, ts, l, func() bool { return true }
	return f, ts, l
}

var errNoTailnet = errors.New("this machine has no tailnet name")
