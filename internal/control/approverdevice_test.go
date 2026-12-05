package control

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
)

var ipadIP = netip.MustParseAddr("100.64.0.9")

// addDevice runs device.add as uid, proves it with the phone when the gateway
// asks, signs the link with the phone's passkey from the address from, and
// confirms it.
func (r *rig) addDevice(uid int, name string, from netip.Addr) ConfirmResult {
	r.t.Helper()
	s := r.open(uid, "device.add", DeviceArgs{Name: name})
	ch := s.challenge()
	if ch.Nonce != "" {
		if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
			r.t.Fatal(err)
		}
		ch = s.challenge()
	}
	id, ok := strings.CutPrefix(ch.Link, party.Origin+"/device/")
	if !ok {
		r.t.Fatalf("no device link: %+v", ch)
	}
	l, ok := r.srv.DeviceLink(id)
	if !ok {
		r.t.Fatal("the device link is not open")
	}
	if err := r.srv.AddDevice(id, from, r.phone.assert(r.t, l.Challenge, atomic.AddUint32(&r.count, 1))); err != nil {
		r.t.Fatal(err)
	}
	res := result[EnrollResult](r.t, s)
	if res.Name != name || res.From != from.String() {
		r.t.Fatalf("%+v", res)
	}
	if r.srv.MayApprove(from) {
		r.t.Fatal("the device may approve before the person confirms its address")
	}
	return result[ConfirmResult](r.t, r.open(uid, "proof.confirm", ConfirmArgs{Confirm: res.Confirm}))
}

func TestAKnownPasskeyFromAnUnknownDeviceGets403UntilTheDeviceIsAdded(t *testing.T) {
	r := newRig(t, defaultFiles())
	ipad := httptest.NewServer(tailnetPeer(approve.Handler(r.srv), ipadIP.String()))
	defer ipad.Close()
	proveFromIPad := func() int {
		s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
		ch := s.challenge()
		a := r.assertion(ch.Nonce)
		code := post(t, ipad.URL+"/op/"+ch.Nonce, phoneBody(a.ID, a.ClientDataJSON, a.AuthenticatorData, a.Signature, nil, 0))
		if code < 300 {
			result[IssueResult](t, s)
		}
		return code
	}
	if code := proveFromIPad(); code != http.StatusForbidden {
		t.Fatalf("a known passkey from an unknown device: %d", code)
	}

	if got := r.addDevice(r.owner, "ipad", ipadIP); got.Device != "ipad" || got.Passkey != "" {
		t.Fatalf("%+v", got)
	}
	if code := proveFromIPad(); code >= 300 {
		t.Fatalf("the added device was refused: %d", code)
	}
	list := result[[]DeviceInfo](t, r.open(r.owner, "device.list", nil))
	if len(list) != 2 || list[1].Name != "ipad" || list[1].From != ipadIP.String() {
		t.Fatalf("%+v", list)
	}
	if got := r.open(r.owner, "device.add", DeviceArgs{Name: "ipad"}).errorText(); !strings.Contains(got, "exists already") {
		t.Fatalf("%q", got)
	}
}

func TestTheDeviceLinkRefusesAnAddressThatIsAnApproverAlreadyAndAnUnknownPasskey(t *testing.T) {
	r := newRig(t, defaultFiles())
	s := r.open(0, "device.add", DeviceArgs{Name: "ipad"})
	ch := s.challenge()
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	id := strings.TrimPrefix(s.challenge().Link, party.Origin+"/device/")
	l, _ := r.srv.DeviceLink(id)
	if err := r.srv.AddDevice(id, phoneIP, r.phone.assert(t, l.Challenge, atomic.AddUint32(&r.count, 1))); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("the phone was added twice: %v", err)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stranger := authenticator{priv: priv, id: []byte("stranger")}
	if err := r.srv.AddDevice(id, ipadIP, stranger.assert(t, l.Challenge, 1)); err == nil {
		t.Fatal("an unknown passkey added a device")
	}
}

func TestRemovingTheLastDeviceStopsTheApprovalsAndRootAddsOneAgain(t *testing.T) {
	r := newRig(t, defaultFiles())
	s := r.open(r.owner, "device.remove", DeviceArgs{Name: "phone"})
	ch := s.challenge()
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	if got := result[DeviceInfo](t, s); got.From != phoneIP.String() {
		t.Fatalf("%+v", got)
	}
	if r.srv.MayApprove(phoneIP) {
		t.Fatal("a removed device may approve")
	}
	st := result[Status](t, r.open(r.owner, "status", nil))
	if st.Passkeys != 1 || st.Devices != 0 {
		t.Fatalf("%+v", st)
	}
	r.addDevice(0, "phone", phoneIP)
	if !r.srv.MayApprove(phoneIP) {
		t.Fatal("the device was not added again")
	}
}

// A keys file of an older version kept the address of each key. After the
// update, that address is an approver device and the key approves from it as
// before; a key with no address is gone, and the audit log says so.
func TestTheMigrationKeepsAnOldKeyApprovingFromItsAddress(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) {
		keys := filepath.Join(c.State, "proof-keys.json")
		var old []map[string]any
		data, _ := os.ReadFile(keys)
		json.Unmarshal(data, &old)
		old[0]["from"] = phoneIP.String()
		old = append(old, map[string]any{"id": "b2xk", "public_key": old[0]["public_key"], "added": time.Now(), "name": "older"})
		data, _ = json.Marshal(old)
		os.WriteFile(keys, data, 0o600)
		os.Remove(filepath.Join(c.State, "approvers.json"))
	})
	if !r.srv.MayApprove(phoneIP) {
		t.Fatal("the address of the old key may not approve")
	}
	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	result[IssueResult](t, s)
	if list := result[[]PasskeyInfo](t, r.open(r.owner, "proof.list", nil)); len(list) != 1 || list[0].Name != "phone" {
		t.Fatalf("%+v", list)
	}
	audit, _ := os.ReadFile(filepath.Join(r.state, "audit.log"))
	if !strings.Contains(string(audit), "removed the passkey older") {
		t.Fatalf("the audit log does not name the removed key:\n%s", audit)
	}
}
