package control

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proof"
)

func (r *rig) passkeys() int {
	r.t.Helper()
	keys, err := r.srv.keys.Load()
	if err != nil {
		r.t.Fatal(err)
	}
	devices, err := r.srv.approvers.Load()
	if err != nil {
		r.t.Fatal(err)
	}
	return len(keys) + len(devices)
}

func TestAPairingTakesThePasskeysAwayAndNoNewOneComes(t *testing.T) {
	p := newSignedPair(t)
	r, url := p.startWithApps("macbook-tds-1")
	if r.passkeys() == 0 {
		t.Fatal("this test needs a gateway with a passkey")
	}
	// The passkey approves until the digits are right.
	if got := r.srv.accepts(); !slices.Equal(got, []policy.ProofKind{policy.Passkey}) {
		t.Fatalf("before the pairing: %v", got)
	}
	a := newApp(p)
	a.sign(p.listed("macbook-tds-1"))
	a.pairWith(r, url)

	if n := r.passkeys(); n != 0 {
		t.Errorf("%d passkeys and approver devices stay", n)
	}
	if got := r.srv.accepts(); !slices.Equal(got, []policy.ProofKind{policy.App}) {
		t.Errorf("after the pairing: %v", got)
	}
	for op, args := range map[string]any{
		"proof.enroll": EnrollArgs{Name: "new"},
		"device.add":   DeviceArgs{Name: "new"},
		"proof.import": ImportArgs{Keys: []ExportedKey{{Name: "new"}}},
	} {
		if got := r.open(0, op, args).errorText(); !strings.Contains(got, "takes no passkey") {
			t.Errorf("%s as root: %q", op, got)
		}
	}
}

func TestAPasskeyThatWaitsForItsConfirmationDoesNotOutliveAPairing(t *testing.T) {
	_, r, _, _ := pairedMac(t)
	r.srv.pmu.Lock()
	r.srv.waiting["late"] = &registration{uid: r.owner, expires: time.Now().Add(time.Minute)}
	r.srv.pmu.Unlock()
	if _, err := r.srv.confirm("late", Peer{UID: r.owner}); err == nil || !strings.Contains(err.Error(), "takes no passkey") {
		t.Errorf("%v", err)
	}
}

func TestResetTakesTheAppsAwayAndKeepsThePolicy(t *testing.T) {
	p, r, url, a := pairedMac(t)
	before := r.srv.view.Load().approvedFiles
	// The lost phone approved this for a while.
	r.srv.uses.given[useKey{token: "tok"}] = &access{at: time.Now()}

	if got := r.open(r.owner, "reset", nil).errorText(); !strings.Contains(got, "root") {
		t.Fatalf("the owner without root: %q", got)
	}
	gone := result[ResetResult](t, r.open(0, "reset", nil))
	if len(gone.Apps) != 1 || len(gone.Passkeys) != 0 {
		t.Errorf("gone: %+v", gone)
	}
	if _, err := os.Stat(filepath.Join(r.state, "roster.json")); !os.IsNotExist(err) || r.srv.rosterNow().Version != 0 {
		t.Errorf("the roster stays: %v", err)
	}
	if len(r.srv.uses.given) != 0 {
		t.Error("an approval of the lost phone stays")
	}
	if !sameFiles(before, r.srv.view.Load().approvedFiles) {
		t.Error("the policy changed")
	}
	// Another gateway that still has the old roster cannot bring it back.
	if err := r.srv.TakeRoster(a.versions); err == nil || r.srv.paired() {
		t.Errorf("the old roster came back: %v", err)
	}
	// Nobody can approve, and a new phone can pair.
	if err := requireErr(r.srv, context.Background(), useRequest("tok-aaaa", policy.ApprovalFor(time.Minute))); err == nil || !strings.Contains(err.Error(), "nobody can approve") {
		t.Errorf("a call after the reset: %v", err)
	}
	b := newApp(p)
	b.sign(p.listed("macbook-tds-1"))
	b.pairWith(r, url)
	if r.srv.rosterNow().Hash() != b.now.Hash() {
		t.Error("the new phone is not on the roster")
	}
}

func TestAPairedGatewayOfAnOlderVakhterLosesItsPasskeysAtTheStart(t *testing.T) {
	_, r, _, _ := pairedMac(t)
	if err := r.srv.keys.Add(proof.Key{ID: []byte{1}, PublicKey: []byte{2}, Name: "phone"}); err != nil {
		t.Fatal(err)
	}
	if r.passkeys() == 0 {
		t.Fatal("no passkey was put back")
	}
	cfg := r.srv.cfg
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if keys, _ := s.keys.Load(); len(keys) != 0 || !s.appsReady() {
		t.Errorf("keys %d, the app can approve: %v", len(keys), s.appsReady())
	}
	if !slices.ContainsFunc(auditLines(t, r.state), func(l map[string]any) bool {
		reason, _ := l["reason"].(string)
		return l["op"] == "proof.migrate" && strings.Contains(reason, "passkeys phone")
	}) {
		t.Error("the audit log does not name the passkey")
	}
}
