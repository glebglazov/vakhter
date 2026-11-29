package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeKeychain struct {
	trusted, removed []string
	removeErr        error
}

func (k *fakeKeychain) Trust(p string) error  { k.trusted = append(k.trusted, p); return nil }
func (k *fakeKeychain) Remove(s string) error { k.removed = append(k.removed, s); return k.removeErr }

func useKeychain(t *testing.T, k keychain) {
	old := userKeychain
	userKeychain = k
	t.Cleanup(func() { userKeychain = old })
}

func TestCARenewWhileServeRunsNeedsNoRestart(t *testing.T) {
	k := &fakeKeychain{}
	useKeychain(t, k)
	g := serveHome(t, testPolicy)
	token, _, _ := issue(t, g.home, "--as", "gleb")
	oldPEM, _ := os.ReadFile(filepath.Join(g.home, "ca.pem"))

	withUploads := strings.Replace(testPolicy, "hosts: [api.github.com]", "hosts: [api.github.com, uploads.github.com]", 1)
	if line := g.rewrite(t, withUploads); line["outcome"] != "error" || !strings.Contains(g.out.String(), "run vakhter ca renew") {
		t.Fatalf("new host: %v, serve said %q", line, g.out.String())
	}

	before := len(auditLines(t, g.home))
	out, err := vakhter(t, "ca", "renew", "--home", g.home)
	if err != nil || !strings.Contains(out, "old CA removed from the keychain") {
		t.Fatalf("%q %v", out, err)
	}
	newPEM, _ := os.ReadFile(filepath.Join(g.home, "ca.pem"))
	if len(k.trusted) != 1 || k.trusted[0] != filepath.Join(g.home, "ca.pem") || len(k.removed) != 1 || string(newPEM) == string(oldPEM) {
		t.Fatalf("keychain %+v", k)
	}
	var reloaded map[string]any
	for _, l := range waitLines(t, g, before) {
		if l["outcome"] == "reloaded" {
			reloaded = l
		}
	}
	if reloaded == nil || !hasChangePrefix(reloaded, "new gateway CA ") {
		t.Fatalf("no reload with the new CA; serve said %q", g.out.String())
	}

	// The new host now gets a leaf of the new CA, which a client that trusts
	// only the new CA accepts.
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(newPEM)
	g.client = &http.Client{Transport: &http.Transport{Proxy: g.client.Transport.(*http.Transport).Proxy, TLSClientConfig: &tls.Config{RootCAs: roots}}}
	req, _ := http.NewRequest("GET", "https://uploads.github.com/x", nil)
	req.Header.Set("Authorization", "token "+token+"#agent")
	resp, err := g.client.Do(req)
	if err != nil {
		t.Fatalf("the new CA is not in use: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestCARenewSaysHowToRemoveTheOldCAWhenTheKeychainFails(t *testing.T) {
	useKeychain(t, &fakeKeychain{removeErr: errors.New("not found")})
	home := homeWithPolicy(t, testPolicy)
	if out, err := vakhter(t, "ca", "renew", "--home", home); err != nil || strings.Contains(out, "old CA") {
		t.Fatalf("first renew, no old CA: %q %v", out, err)
	}
	out, err := vakhter(t, "ca", "renew", "--home", home)
	if err != nil || !strings.Contains(out, "security delete-certificate -Z ") {
		t.Fatalf("%q %v", out, err)
	}
}

// waitLines waits until the audit log has a reloaded line after before.
func waitLines(t *testing.T, g *servedGateway, before int) []map[string]any {
	t.Helper()
	for i := 0; i < 500; i++ {
		lines := auditLines(t, g.home)[before:]
		for _, l := range lines {
			if l["outcome"] == "reloaded" {
				return lines
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil
}

func hasChangePrefix(line map[string]any, prefix string) bool {
	changes, _ := line["changes"].([]any)
	for _, c := range changes {
		if s, _ := c.(string); strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}
