package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
)

func TestStatusShowsTheShortHashOfTheDaemonsProgramFile(t *testing.T) {
	g := startGateway(t, map[string]string{"all.yaml": testPolicy})
	self, _ := selfPath()
	full, err := install.FileSHA256(self)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := g.vk("", "status")
	if err != nil || !strings.Contains(out, "daemon binary: SHA-256 "+full[:12]+"\n") {
		t.Fatalf("%q %v", out, err)
	}
}

const inviteSecret = "GAYTEMZUGU3DOOBZMFRGGZDFMY"

// pairAnswers is the gateway's part of a pairing, for the fake gateway.
func pairAnswers(op string) []control.Reply {
	if op == "pair.start" {
		return []control.Reply{
			{Challenge: &control.Challenge{Expires: time.Now().Add(time.Minute), Invite: &control.InviteText{Code: "VAKHTER-GATEWAY/1 laptop:7843 key " + inviteSecret, Host: "laptop:7843", Secret: inviteSecret}}},
			result(control.PairOffer{Expires: time.Now().Add(time.Minute)}),
		}
	}
	return []control.Reply{result(*newRoster("iPhone"))}
}

func newRoster(app string) *control.RosterStatus {
	return &control.RosterStatus{Version: 1, Hash: "abc", Listed: true, Approvers: []control.ApproverStatus{{Name: app}}, Gateways: []string{"laptop"}}
}

func (g *fakeGateway) ops() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, r := range g.got {
		out = append(out, r.Op)
	}
	return out
}

func startResetGateway(t *testing.T, st control.Status) *fakeGateway {
	t.Helper()
	useMac(t)
	return startFakeGateway(t, func(r control.Request) []control.Reply {
		switch r.Op {
		case "status":
			return []control.Reply{result(st)}
		case "reset":
			gone := control.ResetResult{}
			if st.Roster != nil {
				gone.Apps = appNames(st.Roster)
			}
			if st.Passkeys > 0 {
				gone.Passkeys, gone.Devices = []string{"phone"}, []string{"phone"}
			}
			st = control.Status{}
			return []control.Reply{result(gone)}
		case "pair.start", "pair.confirm":
			return pairAnswers(r.Op)
		case "proof.enroll":
			return []control.Reply{result(control.EnrollResult{Name: "phone", From: "100.64.0.31", Confirm: "tok"})}
		case "proof.confirm":
			return []control.Reply{result(control.ConfirmResult{Passkey: "phone", Device: "phone", From: "100.64.0.31"})}
		}
		return []control.Reply{{Error: "unexpected " + r.Op}}
	})
}

func runReset(t *testing.T, g *fakeGateway, stdin string, args ...string) (out, errOut string, err error) {
	t.Helper()
	var o, e strings.Builder
	err = run(context.Background(), append([]string{"reset", "--socket", g.socket}, args...), &cli{out: &o, errOut: &e, in: strings.NewReader(stdin)})
	return o.String(), e.String(), err
}

func TestResetNamesWhoGoesThenPairsANewPhone(t *testing.T) {
	g := startResetGateway(t, control.Status{Roster: newRoster("lost iPhone")})
	out, errOut, err := runReset(t, g, "y\n1\n012 345\n")
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	for _, want := range []string{"can approve on this gateway now: lost iPhone.", "Reset? [y/N]", "Type 1 or 2", "█", "laptop:7843", "GAYT-EMZU-GU3D-OOBZ-MFRG-GZDF-MY", "Type the 6 digits"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("no %q in:\n%s", want, errOut)
		}
	}
	if want := "removed the apps: lost iPhone\npaired. roster: version 1 (abc), approvers: iPhone, gateways: laptop\n+ paired with the vakhter app\n"; out != want {
		t.Errorf("got %q, want %q", out, want)
	}
	if got, want := g.ops(), []string{"status", "reset", "status", "pair.start", "pair.confirm"}; !slices.Equal(got, want) {
		t.Errorf("asked %q, want %q", got, want)
	}
	var confirm control.PairConfirmArgs
	json.Unmarshal(g.got[4].Args, &confirm)
	if confirm.Digits != "012345" {
		t.Errorf("sent the digits %q", confirm.Digits)
	}
}

func TestResetChangesFromPasskeysToTheAppAndBack(t *testing.T) {
	g := startResetGateway(t, control.Status{Passkeys: 1, Devices: 1})
	out, _, err := runReset(t, g, "y\n012345\n", "--with", "app")
	if err != nil || !strings.Contains(out, "removed the passkeys: phone\nremoved the approver devices: phone\npaired.") {
		t.Errorf("to the app: %v\n%s", err, out)
	}
	g = startResetGateway(t, control.Status{Roster: newRoster("iPhone")})
	out, _, err = runReset(t, g, "y\n2\ny\n")
	if err != nil || !strings.Contains(out, "+ passkey enrolled") {
		t.Errorf("to a passkey: %v\n%s", err, out)
	}
}

func TestResetChangesNothingUnlessTheAnswerIsYes(t *testing.T) {
	for _, answer := range []string{"\n", "n\n", ""} {
		g := startResetGateway(t, control.Status{Roster: newRoster("iPhone")})
		if _, _, err := runReset(t, g, answer); err == nil || slices.Contains(g.ops(), "reset") {
			t.Errorf("answer %q: err %v, asked %q", answer, err, g.requests())
		}
	}
}

func TestResetOfAGatewayWithNobodyAsksNoQuestionFirst(t *testing.T) {
	g := startResetGateway(t, control.Status{})
	if _, errOut, err := runReset(t, g, "012345\n", "--with", "app"); err != nil || strings.Contains(errOut, "Reset?") || slices.Contains(g.ops(), "reset") {
		t.Errorf("%v, asked %q\n%s", err, g.requests(), errOut)
	}
}

func TestResetNeedsRootAndAKnownWayBeforeItTouchesTheSocket(t *testing.T) {
	g := startResetGateway(t, control.Status{Roster: newRoster("iPhone")})
	if _, _, err := runReset(t, g, "y\n", "--with", "fax"); err == nil || !strings.Contains(err.Error(), "--with is app or passkey") {
		t.Errorf("%v", err)
	}
	isRoot = func() bool { return false }
	if _, _, err := runReset(t, g, "y\n"); err == nil || !strings.Contains(err.Error(), "sudo vakhter reset") {
		t.Errorf("%v", err)
	}
	if ops := g.requests(); len(ops) != 0 {
		t.Errorf("requests: %q", ops)
	}
}
