package main

import (
	"context"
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

func resetAnswers(keys int, removed *bool) func(control.Request) []control.Reply {
	return func(req control.Request) []control.Reply {
		switch req.Op {
		case "proof.list":
			list := make([]control.PasskeyInfo, keys)
			for i := range list {
				list[i] = control.PasskeyInfo{Name: "phone", From: "100.64.0.31", Added: time.Now()}
			}
			return []control.Reply{result(list)}
		case "proof.reset":
			*removed = true
			return []control.Reply{result(control.ResetResult{Removed: keys, Names: []string{"phone", "ipad"}})}
		}
		return []control.Reply{{Error: "unexpected " + req.Op}}
	}
}

func runReset(t *testing.T, g *fakeGateway, stdin string) (out, errOut string, err error) {
	t.Helper()
	var o, e strings.Builder
	err = run(context.Background(), []string{"proof", "reset", "--socket", g.socket}, &cli{out: &o, errOut: &e, in: strings.NewReader(stdin)})
	return o.String(), e.String(), err
}

func TestProofResetAsksFirstThenRemovesAndSaysHowToEnrollAgain(t *testing.T) {
	useMac(t)
	var removed bool
	g := startFakeGateway(t, resetAnswers(2, &removed))
	out, errOut, err := runReset(t, g, "y\n")
	if err != nil || !removed {
		t.Fatalf("%v removed=%v", err, removed)
	}
	if !strings.Contains(errOut, "Remove all 2 passkeys? [y/N]") {
		t.Errorf("stderr: %q", errOut)
	}
	if !strings.Contains(out, "removed 2 passkeys: phone, ipad") || !strings.Contains(out, "sudo vakhter setup") {
		t.Errorf("stdout: %q", out)
	}
}

func TestProofResetRemovesNothingUnlessTheAnswerIsYes(t *testing.T) {
	useMac(t)
	for _, answer := range []string{"\n", "n\n", ""} {
		var removed bool
		g := startFakeGateway(t, resetAnswers(2, &removed))
		if _, _, err := runReset(t, g, answer); err == nil || removed {
			t.Errorf("answer %q: err %v removed %v", answer, err, removed)
		}
	}
}

func TestProofResetNeedsRootBeforeItTouchesTheSocket(t *testing.T) {
	useMac(t)
	isRoot = func() bool { return false }
	var removed bool
	g := startFakeGateway(t, resetAnswers(2, &removed))
	if _, _, err := runReset(t, g, "y\n"); err == nil || !strings.Contains(err.Error(), "sudo vakhter proof reset") {
		t.Fatalf("%v", err)
	}
	if ops := g.requests(); len(ops) != 0 {
		t.Fatalf("requests without root: %q", ops)
	}
}

func TestProofResetWithNoPasskeyOnlyPointsToSetup(t *testing.T) {
	useMac(t)
	var removed bool
	g := startFakeGateway(t, resetAnswers(0, &removed))
	out, _, err := runReset(t, g, "")
	if err != nil || removed || !strings.Contains(out, "sudo vakhter setup") {
		t.Fatalf("%v %v %q", err, removed, out)
	}
}
