package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/policy"
)

func touchDoctor(proofs []policy.ProofKind, t control.TouchIDStatus) *doctor {
	return &doctor{status: control.Status{Proofs: proofs, TouchID: t}}
}

func TestDoctorTouchIDSaysNothingForAMacThatDoesNotWantIt(t *testing.T) {
	useMac(t)
	got := touchDoctor([]policy.ProofKind{policy.Passkey}, control.TouchIDStatus{}).checkTouchID()
	if len(got) != 1 || got[0].verdict != skip {
		t.Fatalf("%+v", got)
	}
}

func TestDoctorTouchIDNamesTheFirstThingThatIsWrongAndItsFix(t *testing.T) {
	_, _, l := useMac(t)
	both := []policy.ProofKind{policy.Passkey, policy.TouchID}
	cases := []struct {
		name    string
		proofs  []policy.ProofKind
		t       control.TouchIDStatus
		files   bool
		detail  string
		fix     string
		verdict verdict
	}{
		{"policy lists it, nothing pinned", both, control.TouchIDStatus{}, false, "no prompt program is pinned", "sudo vakhter setup", fail},
		{"pinned, files gone", both, control.TouchIDStatus{Pinned: true}, false, "is missing", "sudo vakhter setup", fail},
		{"files owned by a test user", both, control.TouchIDStatus{Pinned: true}, true, "not root", "sudo vakhter setup", fail},
	}
	if os.Getuid() == 0 {
		t.Skip("the owner check needs a user that is not root")
	}
	t.Cleanup(func() { ownerOfFile = realOwner })
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.files {
				for _, p := range []string{l.PromptBinary, l.PromptPlist} {
					full := filepath.Join(l.Root, p)
					os.MkdirAll(filepath.Dir(full), 0o755)
					os.WriteFile(full, []byte("x"), 0o644)
				}
			}
			got := touchDoctor(c.proofs, c.t).checkTouchID()
			if got[0].verdict != c.verdict || !strings.Contains(got[0].detail, c.detail) || got[0].fix != c.fix {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func TestDoctorTouchIDAsksForANewKeyWhenTheFingerprintsChanged(t *testing.T) {
	useMac(t)
	got := touchDoctorFilesOK(t, control.TouchIDStatus{Pinned: true, Attached: true, Enrolled: true, Failure: "key_unusable"}).checkTouchID()
	if got[0].verdict != fail || got[0].fix != "vakhter proof enroll --touch-id" || !strings.Contains(got[0].detail, "fingerprints") {
		t.Fatalf("%+v", got)
	}
	got = touchDoctorFilesOK(t, control.TouchIDStatus{Pinned: true, Attached: true}).checkTouchID()
	if got[0].fix != "vakhter proof enroll --touch-id" {
		t.Fatalf("%+v", got)
	}
	got = touchDoctorFilesOK(t, control.TouchIDStatus{Pinned: true}).checkTouchID()
	if got[0].fix != "sudo vakhter setup" || !strings.Contains(got[0].detail, "not connected") {
		t.Fatalf("%+v", got)
	}
	got = touchDoctorFilesOK(t, control.TouchIDStatus{Pinned: true, Attached: true, Enrolled: true}).checkTouchID()
	if got[0].verdict != pass {
		t.Fatalf("%+v", got)
	}
}

var realOwner = ownerOfFile

// touchDoctorFilesOK is a doctor on a Mac whose prompt files are right, with
// every file owned by root as far as the check can tell.
func touchDoctorFilesOK(t *testing.T, st control.TouchIDStatus) *doctor {
	t.Helper()
	l := layout
	for _, p := range []string{l.PromptBinary, l.PromptPlist} {
		full := filepath.Join(l.Root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte("x"), 0o644)
	}
	ownerOfFile = func(string) (int, error) { return 0, nil }
	t.Cleanup(func() { ownerOfFile = realOwner })
	return touchDoctor([]policy.ProofKind{policy.Passkey, policy.TouchID}, st)
}

func TestStatusPrintsTheTouchIDState(t *testing.T) {
	var out strings.Builder
	c := &cli{out: &out}
	for st, want := range map[control.TouchIDStatus]string{
		{}:                             "",
		{Pinned: true}:                 "not connected",
		{Pinned: true, Attached: true}: "no key enrolled",
		{Pinned: true, Attached: true, Enrolled: true}:                    "touch id: ready",
		{Pinned: true, Attached: true, Enrolled: true, Failure: "no_key"}: "no_key",
	} {
		out.Reset()
		c.printTouchIDStatus(st)
		if !strings.Contains(out.String(), want) || (want == "" && out.Len() != 0) {
			t.Errorf("%+v: %q", st, out.String())
		}
	}
}

func TestTheChallengeSaysTheSensorWorksOnlyWhenThePolicyAcceptsTouchID(t *testing.T) {
	var errOut strings.Builder
	c := &cli{errOut: &errOut}
	f := socketFlags{}
	exp := time.Now().Add(time.Minute)
	c.onChallenge(f)(control.Challenge{Nonce: "n", Text: "x", Expires: exp, Accepts: []policy.ProofKind{policy.Passkey}})
	if strings.Contains(errOut.String(), "sensor") {
		t.Fatal(errOut.String())
	}
	c.onChallenge(f)(control.Challenge{Nonce: "n", Text: "x", Expires: exp, Accepts: []policy.ProofKind{policy.Passkey, policy.TouchID}})
	if !strings.Contains(errOut.String(), "touch the sensor at the Mac") {
		t.Fatal(errOut.String())
	}
}
