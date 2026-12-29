package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/roster"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

func upgraderCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	err := run(context.Background(), append([]string{"upgrader"}, args...), &cli{out: &out, errOut: &out, in: strings.NewReader("")})
	return out.String(), err
}

func TestOnlyRootRunsTheUpgraderAndOnlyWithAPartOfIt(t *testing.T) {
	useMac(t)
	if _, err := upgraderCmd(t, "all"); err == nil {
		t.Error("upgrader all runs")
	}
	if _, err := upgraderCmd(t, "place"); err == nil || !strings.Contains(err.Error(), "sudo vakhter setup") {
		t.Errorf("place with no setup before: %v", err)
	}
	isRoot = func() bool { return false }
	for _, part := range []string{"run", "place", "finish"} {
		if _, err := upgraderCmd(t, part); err == nil || !strings.Contains(err.Error(), "root") {
			t.Errorf("%s: %v", part, err)
		}
	}
}

// The new program places itself with the answers of the last setup, and finish
// starts the SSH agent of the owner again, because that runs the old program.
func TestAProgramPlacesAndFinishesItself(t *testing.T) {
	f, _, l := useMac(t)
	owner := useOwner(t)
	g := startFakeGateway(t, (&gatewayState{approvePg: true, humans: []string{"gleb"}}).answer)
	if _, _, err := runSetup(t, g, "2\ny\n"); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(l.At(l.Daemon.File))
	if err := errors.Join(os.WriteFile(l.At(l.Binary), []byte("the old program"), 0o755), os.WriteFile(l.At(l.Daemon.File), []byte("old"), 0o644)); err != nil {
		t.Fatal(err)
	}
	if out, err := upgraderCmd(t, "place"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	self, _ := selfPath()
	want, _ := install.FileSHA256(self)
	if got, _ := install.FileSHA256(l.At(l.Binary)); got != want {
		t.Errorf("installed %s, want this program", got)
	}
	if after, _ := os.ReadFile(l.At(l.Daemon.File)); string(after) != string(before) {
		t.Errorf("the service changed:\n%s", after)
	}
	agent := fmt.Sprintf("gui/%d/%s", owner.uid, install.SSHAgentLabel)
	f.loaded[agent] = false
	if out, err := upgraderCmd(t, "finish"); err != nil || !f.loaded[agent] {
		t.Errorf("%v, agent loaded %v\n%s", err, f.loaded[agent], out)
	}
	stays := upgraderStays
	upgraderStays = 0
	t.Cleanup(func() { upgraderStays = stays })
	if out, err := upgraderCmd(t, "run"); err != nil || strings.Contains(out, "went-back") {
		t.Errorf("a run with no release: %v\n%s", err, out)
	}
}

func TestStatusTellsAnUpgradeThatDidNotWork(t *testing.T) {
	at := func(u upgrade.Result) control.GatewayState { return control.GatewayState{Roster: 3, Upgrade: &u} }
	for _, c := range []struct {
		state control.GatewayState
		want  string
	}{
		{control.GatewayState{Roster: 3}, ""}, // no upgrader there
		{at(upgrade.Result{Release: 4, Outcome: upgrade.Installed, Roster: 3}), ""},
		{at(upgrade.Result{Release: 4, Outcome: upgrade.Installed, Roster: 3, Reason: "no agent"}), "a part of it failed: no agent"},
		{at(upgrade.Result{Release: 4, Commit: "0123456789", Outcome: upgrade.WentBack, Roster: 3, Reason: "no answer"}), "release 4 (0123456) did not start, so the old program runs again: no answer"},
		{at(upgrade.Result{Release: 4, Outcome: upgrade.Refused, Roster: 3, Reason: "older"}), "release 4 is not installed: older"},
		{at(upgrade.Result{Roster: 2}), "does not have the newest roster"},
	} {
		got := strings.Join(upgraderNews(c.state), "\n")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q, want %q", c.state.Upgrade, got, c.want)
		}
	}
}

func TestDoctorLoadsTheUpgraderAndTellsItsLastResult(t *testing.T) {
	w := newWorld(t, worldOptions{})
	name := w.l.Upgrader[0].Name
	w.sys.loaded[name] = false
	if out, _ := w.doctor(t); !strings.Contains(out, "does not have "+name) {
		t.Errorf("no fault for a job that is not loaded:\n%s", out)
	}
	w.fix(t)
	if !w.sys.loaded[name] {
		t.Error("doctor --fix did not load the upgrader")
	}
	put := func(result string) string {
		if err := os.WriteFile(filepath.Join(w.l.Upgrade, "result.json"), []byte(result), 0o644); err != nil {
			t.Fatal(err)
		}
		out, _ := w.doctor(t)
		return out
	}
	if out := put(`{"release":3,"outcome":"installed"}`); !strings.Contains(out, "release 3 installed") {
		t.Errorf("an installed release:\n%s", out)
	}
	if out := put(`{"release":3,"outcome":"went-back","reason":"no answer"}`); !strings.Contains(out, "did not start, so the old program runs again: no answer") {
		t.Errorf("a release that went back:\n%s", out)
	}
	w.sys.loaded[name] = false
	os.Remove(w.l.Upgrader[0].File)
	if out, _ := w.doctor(t); !strings.Contains(out, "the upgrader is not installed") {
		t.Errorf("no job file:\n%s", out)
	}
}

// A lost phone must not sign a release after a reset.
func TestResetTakesTheRosterFromTheUpgraderToo(t *testing.T) {
	g := startResetGateway(t, control.Status{Roster: newRoster("lost iPhone")})
	dir := layout.At(layout.Upgrade)
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"install":{}}`), 0o644)
	at := filepath.Join(dir, "roster.json")
	os.WriteFile(at, []byte("the lost iPhone"), 0o644)
	_, errOut, err := runReset(t, g, "y\n1\n012 345\n")
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	if b, err := os.ReadFile(at); err == nil {
		t.Errorf("the upgrader still has the roster %s", b)
	}
}

// systemd starts no second job for what changes while the job runs.
func TestTheUpgraderLooksAgainWhenAWatchedFileChangedWhileItRan(t *testing.T) {
	_, _, l := useMac(t)
	files := filepath.Join(l.At(l.State), "release", "files")
	if err := os.MkdirAll(files, 0o755); err != nil {
		t.Fatal(err)
	}
	before := l.UpgraderSees()
	if l.UpgraderSees() != before {
		t.Error("a change with no change")
	}
	tmp := filepath.Join(t.TempDir(), "x")
	for name, to := range map[string]string{"a whole file": filepath.Join(files, "x"), "a release": filepath.Join(files, "..", "release.json"), "a roster": filepath.Join(files, "..", "..", "roster.json")} {
		os.WriteFile(tmp, []byte("x"), 0o600)
		if err := os.Rename(tmp, to); err != nil {
			t.Fatal(err)
		}
		if now := l.UpgraderSees(); now == before {
			t.Errorf("%s is not seen", name)
		} else {
			before = now
		}
	}
}

// The program of a release can come just after the job looked for it.
func TestTheUpgraderStaysAMomentForTheLastFile(t *testing.T) {
	_, _, l := useMac(t)
	files := filepath.Join(l.At(l.State), "release", "files")
	if err := os.MkdirAll(files, 0o755); err != nil {
		t.Fatal(err)
	}
	before := l.UpgraderSees()
	go func() {
		time.Sleep(100 * time.Millisecond)
		os.WriteFile(filepath.Join(files, "x"), []byte("x"), 0o600)
	}()
	if !seesMore(context.Background(), before) {
		t.Error("the job ended before the file came")
	}
	stays := upgraderStays
	upgraderStays = 60 * time.Millisecond
	t.Cleanup(func() { upgraderStays = stays })
	if seesMore(context.Background(), l.UpgraderSees()) {
		t.Error("a change with no change")
	}
}

// putRoster gives the gateway a roster that a new iPhone signed.
func putRoster(t *testing.T, l install.Layout, name string) approval.Signed {
	t.Helper()
	k := approvaltest.NewKey(t)
	gw, err := gatewaykey.LoadOrCreate(filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	signed := k.Sign(approval.KindRoster, roster.Roster{Version: 1,
		Approvers: []roster.Approver{{Name: name, Kind: roster.Phone, Approve: k.Public(), Read: approvaltest.NewKey(t).Public()}},
		Gateways:  []roster.Gateway{{Name: "laptop", Key: gw.Public()}}})
	data, _ := json.Marshal(roster.File{Versions: []approval.Signed{signed}})
	if err := errors.Join(os.MkdirAll(l.At(l.State), 0o700), os.WriteFile(filepath.Join(l.At(l.State), "roster.json"), data, 0o600)); err != nil {
		t.Fatal(err)
	}
	return signed
}

// A gateway that somebody took over can write any roster, also when it says that
// it has none. Root takes it only after the owner compared it with the app.
func TestRootTakesARosterOnlyWhenTheOwnerSaysSo(t *testing.T) {
	_, _, l := useMac(t)
	useOwner(t)
	g := startFakeGateway(t, (&gatewayState{approvePg: true, passkeys: 1, humans: []string{"gleb"}}).answer)
	signed := putRoster(t, l, "iPhone")
	own := filepath.Join(l.At(l.Upgrade), "roster.json")

	for _, no := range []string{"", "n\n"} {
		out, errOut, err := runSetup(t, g, no)
		if err != nil {
			t.Fatalf("%v\n%s", err, errOut)
		}
		if _, err := os.Stat(own); err == nil {
			t.Fatalf("root took the roster after %q", no)
		}
		if !strings.Contains(errOut, "list version 1 ("+signed.Hash().String()[:12]+")") || !strings.Contains(out, "trusts no iPhone or iPad yet") {
			t.Errorf("said\n%s\n%s", out, errOut)
		}
	}
	if out, errOut, err := runSetup(t, g, "y\n"); err != nil || !strings.Contains(out, "+ the upgrader trusts the roster of iPhone") {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if out, errOut, err := runSetup(t, g, ""); err != nil || !strings.Contains(out, "✓ the upgrader trusts the roster of iPhone") || strings.Contains(errOut, "list version") {
		t.Errorf("asked again: %v\n%s\n%s", err, out, errOut)
	}
	before, _ := os.ReadFile(own)
	putRoster(t, l, "other iPhone")
	out, _, err := runSetup(t, g, "y\n")
	if after, _ := os.ReadFile(own); err != nil || string(after) != string(before) || !strings.Contains(out, "this gateway has another one, of other iPhone") {
		t.Errorf("another roster with the same number: %v\n%s", err, out)
	}
}

func TestResetForgetsTheRosterAlsoWhenTheGatewaySaysThatNobodyApproves(t *testing.T) {
	g := startResetGateway(t, control.Status{})
	dir := layout.At(layout.Upgrade)
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"install":{}}`), 0o644)
	at := filepath.Join(dir, "roster.json")
	os.WriteFile(at, []byte("the lost iPhone"), 0o644)
	if _, errOut, err := runReset(t, g, "1\n012 345\n"); err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	if _, err := os.Stat(at); err == nil {
		t.Error("the upgrader still trusts the lost iPhone")
	}
}

// A new program can take the question and never answer. That is a release that
// does not work, and the upgrader must come to its way back.
func TestAGatewayThatNeverAnswersDoesNotHoldTheUpgrader(t *testing.T) {
	useMac(t)
	wait := setupWait
	setupWait = 200 * time.Millisecond
	t.Cleanup(func() { setupWait = wait })
	hang := make(chan struct{})
	g := startFakeGateway(t, func(control.Request) []control.Reply { <-hang; return nil })
	t.Cleanup(func() { close(hang) })
	_, f := newFlags("test")
	*f.socket = g.socket
	c := &cli{out: io.Discard, errOut: io.Discard, in: strings.NewReader("")}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if held := c.takeVault(ctx, f); held != nil {
		t.Error("secrets from nowhere")
	}
	if err := c.programUp(ctx, f, approval.Hash{}); err == nil || ctx.Err() != nil {
		t.Errorf("%v, the test itself ended the wait: %v", err, ctx.Err())
	}
}

// No person looks at what the upgrader copies, and each program of the owner can
// put a link in their home.
func TestAProgramThatPlacesItselfReadsNothingInTheHomeOfTheOwner(t *testing.T) {
	_, _, l := useMac(t)
	owner := useOwner(t)
	g := startFakeGateway(t, (&gatewayState{approvePg: true, humans: []string{"gleb"}}).answer)
	if _, _, err := runSetup(t, g, "2\ny\n"); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "root-only")
	link := filepath.Join(install.OwnerDataDir(owner.home), "ca.pem")
	public := filepath.Join(l.At(l.Public), "ca.pem")
	os.RemoveAll(filepath.Join(l.At(l.State), "policy.d"))
	os.Remove(link)
	os.Remove(public)
	if err := errors.Join(os.WriteFile(secret, []byte("secret"), 0o600), os.MkdirAll(filepath.Dir(link), 0o755), os.Symlink(secret, link)); err != nil {
		t.Fatal(err)
	}
	if out, err := upgraderCmd(t, "place"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got, err := os.ReadFile(public); err == nil {
		t.Errorf("root made this public: %q", got)
	}
}
