package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
)

// vaultGateway is a daemon that holds two owner secrets and a restart that
// forgets them. It notes the launchd calls that had happened at each request,
// so a test sees which side of the restart the request came on.
type vaultGateway struct {
	mu       sync.Mutex
	calls    func() []string // the launchd calls so far
	held     []control.HandoffValue
	handoff  control.Reply // what vault.handoff answers
	receive  control.Reply // what vault.receive answers
	received []control.HandoffValue
	seen     map[string][]string // op -> launchd calls when it came
}

var madeUp = []control.HandoffValue{
	{ID: "github/agent", Source: "personal", Reference: "op://Gateway/github-agent/token", Value: "made-up-agent-value"},
	{ID: "github/you", Source: "personal", Reference: "op://Private/github-you/token", Value: "made-up-you-value"},
}

func newVaultGateway(t *testing.T, calls func() []string) (*vaultGateway, *fakeGateway) {
	v := &vaultGateway{calls: calls, held: madeUp, seen: map[string][]string{}}
	v.handoff = result(control.HandoffResult{Values: madeUp})
	v.receive = result(control.ReceiveResult{Accepted: 2})
	return v, startFakeGateway(t, v.answer)
}

func (v *vaultGateway) answer(req control.Request) []control.Reply {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.seen[req.Op] = v.calls()
	switch req.Op {
	case "status":
		return []control.Reply{result(control.Status{})}
	case "vault.handoff":
		return []control.Reply{v.handoff}
	case "vault.receive":
		var a control.ReceiveArgs
		if err := json.Unmarshal(req.Args, &a); err == nil {
			v.received = a.Values
		}
		return []control.Reply{v.receive}
	}
	return []control.Reply{{Error: "unexpected " + req.Op}}
}

func keepVaultOver(t *testing.T, g *fakeGateway, restart func() error) (out, errOut string, err error) {
	t.Helper()
	setupWait, setupPoll = 2*time.Second, time.Millisecond
	var o, e bytes.Buffer
	c := &cli{out: &o, errOut: &e}
	err = c.keepVault(context.Background(), socketFlags{socket: &g.socket}, restart)
	return o.String(), e.String(), err
}

func TestAGatewayRestartGivesTheNewDaemonTheOwnersSecretsThroughTheCLI(t *testing.T) {
	var launchd []string
	v, g := newVaultGateway(t, func() []string { return slices.Clone(launchd) })
	out, errOut, err := keepVaultOver(t, g, func() error { launchd = append(launchd, "bootout", "bootstrap"); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(v.seen["vault.handoff"]) != 0 || len(v.seen["vault.receive"]) != 2 {
		t.Errorf("the handoff must come before the restart and the receive after it: %v", v.seen)
	}
	if !slices.Equal(v.received, madeUp) {
		t.Errorf("the new daemon got %+v", v.received)
	}
	if !strings.Contains(out, "2 loaded secrets kept across the restart") {
		t.Errorf("stdout:\n%s", out)
	}
	if strings.Contains(out+errOut, "made-up") {
		t.Errorf("a value is printed:\n%s\n%s", out, errOut)
	}
}

func TestAFailedRestartStillReturnsItsOwnErrorAndTriesToGiveTheSecretsBack(t *testing.T) {
	v, g := newVaultGateway(t, func() []string { return nil })
	boom := errors.New("launchd said no")
	_, _, err := keepVaultOver(t, g, func() error { return boom })
	if err != boom {
		t.Fatalf("err = %v", err)
	}
	if !slices.Equal(v.received, madeUp) {
		t.Errorf("the daemon that came back got %+v", v.received)
	}
}

func TestADaemonThatCannotHandOffOrReceiveNeverStopsTheRestart(t *testing.T) {
	for name, tc := range map[string]struct {
		handoff, receive control.Reply
		wantNote         string
		wantReceived     bool
	}{
		"an old daemon without the operation": {handoff: control.Reply{Error: `unknown operation "vault.handoff"`}},
		"a handoff that fails":                {handoff: control.Reply{Error: "boom"}, wantNote: "not kept across the restart: boom"},
		"a receive that fails":                {receive: control.Reply{Error: "bad"}, wantNote: "not given back: bad", wantReceived: true},
		"a policy that grants nothing now":    {receive: result(control.ReceiveResult{Refused: 2}), wantReceived: true},
	} {
		t.Run(name, func(t *testing.T) {
			v, g := newVaultGateway(t, func() []string { return nil })
			if tc.handoff.Error != "" {
				v.handoff = tc.handoff
			}
			if tc.receive.Error != "" || tc.receive.Result != nil {
				v.receive = tc.receive
			}
			restarted := false
			out, errOut, err := keepVaultOver(t, g, func() error { restarted = true; return nil })
			if err != nil || !restarted {
				t.Fatalf("restarted %v, err %v", restarted, err)
			}
			if (v.received != nil) != tc.wantReceived {
				t.Errorf("received %v, want a receive: %v", v.received, tc.wantReceived)
			}
			if tc.wantNote != "" && !strings.Contains(errOut, tc.wantNote) {
				t.Errorf("stderr lacks %q:\n%s", tc.wantNote, errOut)
			}
			if strings.Contains(out, "kept across") || strings.Contains(out+errOut, "made-up") {
				t.Errorf("stdout:\n%s\nstderr:\n%s", out, errOut)
			}
		})
	}
}

func TestADaemonWithNothingLoadedAsksForNothingBack(t *testing.T) {
	v, g := newVaultGateway(t, func() []string { return nil })
	v.handoff = result(control.HandoffResult{})
	if _, _, err := keepVaultOver(t, g, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, asked := v.seen["vault.receive"]; asked {
		t.Error("it gave back nothing, and still asked")
	}
}

func TestSetupThatReplacesTheProgramKeepsTheOwnersSecrets(t *testing.T) {
	f, _, _ := useMac(t)
	useOwner(t)
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}}
	v, _ := newVaultGateway(t, func() []string { return slices.Clone(f.calls) })
	g2 := startFakeGateway(t, func(req control.Request) []control.Reply {
		if strings.HasPrefix(req.Op, "vault.") {
			return v.answer(req)
		}
		return state.answer(req)
	})
	if _, _, err := runSetup(t, g2, "2\ny\n"); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	self, _ := selfPath()
	os.WriteFile(self, []byte("a newer build"), 0o755) // the daemon runs an older program
	out, errOut, err := runSetup(t, g2, "")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if !slices.Equal(v.received, madeUp) || len(v.seen["vault.handoff"]) != 0 || !slices.Contains(v.seen["vault.receive"], "bootstrap dev.glebglazov.vakhter") {
		t.Errorf("received %v, seen %v", v.received, v.seen)
	}
	if !strings.Contains(out, "2 loaded secrets kept across the restart") || strings.Contains(out+errOut, "made-up") {
		t.Errorf("stdout:\n%s", out)
	}
}
