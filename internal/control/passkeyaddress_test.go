package control

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/proof"
)

// otherKey is the export line of a passkey that the rig does not have.
func otherKey(t *testing.T, name string) ExportedKey {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	b64 := base64.RawURLEncoding.EncodeToString
	return ExportedKey{Name: name, ID: b64([]byte("id-of-" + name)), PublicKey: b64(spki), RPID: party.ID}
}

func TestAPasskeyExportedOnOneGatewayApprovesOnAnotherAfterRootImportsIt(t *testing.T) {
	mac := newRig(t, defaultFiles())
	exported := result[[]ExportedKey](t, mac.open(mac.owner, "proof.export", ExportArgs{Name: "phone"}))
	if len(exported) != 1 || exported[0].RPID != party.ID {
		t.Fatalf("%+v", exported)
	}
	if got := mac.open(mac.owner, "proof.export", ExportArgs{Name: "ipad"}).errorText(); !strings.Contains(got, "no passkey named") {
		t.Fatalf("%q", got)
	}

	// A new gateway with no passkey: root is the proof, as for proof.enroll.
	hetzner := newRig(t, defaultFiles())
	os.Remove(filepath.Join(hetzner.state, "proof-keys.json"))
	os.Remove(filepath.Join(hetzner.state, "approvers.json"))
	hetzner.phone = mac.phone // one passkey, in 1Password
	res := result[ImportResult](t, hetzner.open(0, "proof.import", ImportArgs{Keys: exported}))
	if len(res.Added) != 1 || res.Added[0] != "phone" {
		t.Fatalf("%+v", res)
	}
	if hetzner.srv.MayApprove(phoneIP) {
		t.Fatal("an import made an approver device")
	}
	// The phone signs a device link, and root needs no proof: no device can
	// approve yet.
	hetzner.addDevice(0, "phone", phoneIP)
	s := hetzner.open(hetzner.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	if err := hetzner.srv.Prove(ch.Nonce, hetzner.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	result[IssueResult](t, s)

	// The same import again changes nothing and needs no proof.
	res = result[ImportResult](t, hetzner.open(hetzner.owner, "proof.import", ImportArgs{Keys: exported}))
	if len(res.Added) != 0 || len(res.Already) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestAnImportOfAKeyForAnotherPasskeyAddressOrWithAnotherKeyIsRefused(t *testing.T) {
	r := newRig(t, defaultFiles())
	k := otherKey(t, "ipad")
	k.RPID = "test.ts.net"
	if got := r.open(0, "proof.import", ImportArgs{Keys: []ExportedKey{k}}).errorText(); !strings.Contains(got, "passkey address") {
		t.Fatalf("%q", got)
	}
	mine := result[[]ExportedKey](t, r.open(r.owner, "proof.export", nil))[0]
	mine.PublicKey = otherKey(t, "x").PublicKey
	if got := r.open(0, "proof.import", ImportArgs{Keys: []ExportedKey{mine}}).errorText(); !strings.Contains(got, "credential ID already") {
		t.Fatalf("%q", got)
	}
}

func TestStatusCountsTheKeysOfAnotherPasskeyAddressAsUnableToSign(t *testing.T) {
	sharedParty := proof.Party{ID: "test.ts.net", Origin: party.Origin}
	r := newRig(t, defaultFiles(), func(c *Config) { c.Party = sharedParty })
	st := result[Status](t, r.open(r.owner, "status", nil))
	if st.PasskeyAddress != "test.ts.net" || st.Passkeys != 0 || st.OtherAddress != 1 {
		t.Fatalf("%+v", st)
	}
	if len(r.srv.Credentials()) != 0 {
		t.Fatal("a passkey of the old address may sign")
	}
	// No passkey can sign, so root enrolls the new one with no proof.
	if ch := r.open(0, "proof.enroll", nil).challenge(); ch.Nonce != "" {
		t.Fatalf("%+v", ch)
	}
}

func TestAGatewayWithASharedPasskeyAddressFindsAnotherGatewayByItsPageName(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.Party = proof.Party{ID: "test.ts.net", Origin: party.Origin} })
	got, err := r.srv.gatewayURL("hetzner")
	if err != nil || got != "https://hetzner.test.ts.net:7843" {
		t.Fatalf("%q %v", got, err)
	}
}
