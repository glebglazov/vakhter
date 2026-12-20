package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// owner is the account that ran sudo, in a temp home, owned by this process.
func useOwner(t *testing.T) account {
	t.Helper()
	home := t.TempDir()
	o := account{uid: os.Getuid(), gid: os.Getgid(), home: home}
	old, oldSelf, oldLoad, oldRun, oldBin := sudoOwner, selfPath, loadAsOwner, runAsOwner, vakhterBinary
	sudoOwner = func() (account, error) { return o, nil }
	loadAsOwner = func(account, string, string, bool, *cli) error {
		t.Error("setup loaded secrets as the owner, and no secret waits for it")
		return nil
	}
	binary := filepath.Join(home, "vakhter-build")
	os.WriteFile(binary, []byte("binary"), 0o755)
	binary, _ = filepath.EvalSymlinks(binary)
	selfPath = func() (string, error) { return binary, nil }
	// A command that setup runs as the owner runs here, as the program file
	// that setup names.
	vakhterBinary = selfPath
	runAsOwner = func(_ account, _ string, args, _ []string, c *cli) error { return run(context.Background(), args, c) }
	useKeychain(t, &fakeKeychain{})
	setupWait, setupPoll = 2*time.Second, time.Millisecond
	t.Cleanup(func() {
		sudoOwner, selfPath, loadAsOwner, runAsOwner, vakhterBinary = old, oldSelf, oldLoad, oldRun, oldBin
	})
	return o
}

// gatewayState is what the scripted gateway remembers between runs.
type gatewayState struct {
	mu        sync.Mutex
	passkeys  int
	tokens    []control.TokenInfo
	humans    []string
	approvePg bool
	needs     control.NeedsResult // what secrets.needs says
	notLoaded map[string][]string // what status says, by source
	owner     []string            // the sources that status says the owner reads
	touchID   control.TouchIDStatus
	enrolls   int // how many touchid.enroll calls
}

func (g *gatewayState) answer(req control.Request) []control.Reply {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch req.Op {
	case "status":
		return []control.Reply{result(control.Status{ApprovePage: g.approvePg, Passkeys: g.passkeys, Devices: g.passkeys, NotLoadedSources: g.notLoaded, OwnerSources: g.owner, TouchID: g.touchID})}
	case "touchid.enroll":
		g.enrolls++
		g.touchID.Enrolled = true
		return []control.Reply{
			{Challenge: &control.Challenge{Nonce: "t", Text: "Enroll Touch ID.", Link: "https://mac.tail1234.ts.net:7843/op/t", Expires: time.Now().Add(time.Minute), Accepts: []policy.ProofKind{policy.Passkey}}},
			result(control.TouchIDEnrolled{Added: time.Now()}),
		}
	case "secrets.needs":
		return []control.Reply{result(g.needs)}
	case "proof.enroll":
		return []control.Reply{
			{Challenge: &control.Challenge{Text: "Open this link on the phone.", Link: "https://mac.tail1234.ts.net:7843/enroll/abc", Expires: time.Now().Add(time.Minute)}},
			result(control.EnrollResult{Name: "phone", From: "100.64.0.31", Confirm: "tok"}),
		}
	case "proof.confirm":
		g.passkeys++
		return []control.Reply{result(control.ConfirmResult{Passkey: "phone", Device: "phone", From: "100.64.0.31"})}
	case "policy.show":
		var show control.PolicyShow
		for _, h := range g.humans {
			show.Running.Callers = append(show.Running.Callers, policy.Caller{Name: h, Kind: policy.Human})
		}
		return []control.Reply{result(show)}
	case "token.list":
		return []control.Reply{result(g.tokens)}
	case "token.issue":
		exp := time.Now().Add(30 * 24 * time.Hour)
		g.tokens = append(g.tokens, control.TokenInfo{ID: "deadbeef", Name: "gleb", Expires: &exp})
		return []control.Reply{
			{Challenge: &control.Challenge{Nonce: "n", Text: "Issue a gateway token for the human caller gleb.", Link: "https://mac.tail1234.ts.net:7843/op/n", Expires: time.Now().Add(time.Minute)}},
			result(control.IssueResult{Token: "vkt_the-human-token", Kind: policy.Human, Expires: exp}),
		}
	}
	return []control.Reply{{Error: "unexpected " + req.Op}}
}

func runSetup(t *testing.T, g *fakeGateway, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut strings.Builder
	c := &cli{out: &out, errOut: &errOut, in: strings.NewReader(stdin)}
	err = run(context.Background(), append([]string{"setup", "--socket", g.socket}, args...), c)
	return out.String(), errOut.String(), err
}

func TestSetupDoesEveryStepOnABareMacAndPrintsHowToLoadTheToken(t *testing.T) {
	f, ts, l := useMac(t)
	owner := useOwner(t)
	kc := &fakeKeychain{verifyErr: errors.New("not trusted")}
	useKeychain(t, kc)
	f.portClosedFor = 3 // the page needs three looks to come up
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}}
	g := startFakeGateway(t, state.answer)

	out, errOut, err := runSetup(t, g, "y\n")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	for _, want := range []string{
		"✓ tailnet name mac.tail1234.ts.net, address 100.64.0.1",
		"+ system user _vakhter", "+ gateway LaunchDaemon", "+ certificate renewal LaunchDaemon", "+ gateway running",
		"+ certificate of the approval page for mac.tail1234.ts.net",
		"✓ the approval page at 100.64.0.1:7843 answers",
		"enrolled the passkey phone from 100.64.0.31", "+ passkey enrolled",
		"token file: " + filepath.Join(owner.dataDir(), "gleb.token"), "+ token for gleb",
		`export VAKHTER_TOKEN="$(cat '` + filepath.Join(owner.dataDir(), "gleb.token") + `')"`,
		"+ gateway CA trusted in the login keychain",
		"+ shims gh, npm in " + shimsDir(owner.dataDir()),
		"+ agent shims claude, codex, opencode, pi in " + agentShimsDir(owner.dataDir()),
		`eval "$(vakhter shell-init zsh)"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	if !f.loaded["dev.glebglazov.vakhter"] || !f.loaded["dev.glebglazov.vakhter.cert"] {
		t.Errorf("services: %v", f.loaded)
	}
	if ts.certs != 1 {
		t.Errorf("tailscale cert ran %d times", ts.certs)
	}
	plist, _ := os.ReadFile(filepath.Join(l.Root, l.Daemon.File))
	for _, want := range []string{"<string>mac.tail1234.ts.net</string>", "<string>100.64.0.1:7843</string>"} {
		if !strings.Contains(string(plist), want) {
			t.Errorf("plist lacks %q", want)
		}
	}
	// The phone steps print the link and a code, the passkey and the token proof both.
	if n := strings.Count(errOut, "▀") + strings.Count(errOut, "█"); n == 0 || !strings.Contains(errOut, "/enroll/abc") || !strings.Contains(errOut, "/op/n") {
		t.Errorf("stderr:\n%s", errOut)
	}
	if ca := filepath.Join(l.Root, l.Public, "ca.pem"); len(kc.trusted) != 1 || kc.trusted[0] != ca {
		t.Errorf("trusted %v, want %s", kc.trusted, ca)
	}
	self, _ := selfPath()
	for _, link := range []string{filepath.Join(shimsDir(owner.dataDir()), "gh"), filepath.Join(agentShimsDir(owner.dataDir()), "claude")} {
		if got, _ := os.Readlink(link); got != self {
			t.Errorf("%s -> %q, want %s", link, got, self)
		}
	}
	data, _ := os.ReadFile(filepath.Join(owner.dataDir(), "gleb.token"))
	if strings.TrimSpace(string(data)) != "vkt_the-human-token" || strings.Contains(out+errOut, "vkt_the-human-token") {
		t.Errorf("token file %q, or the token is printed", data)
	}
}

func TestARerunSaysEveryStepIsDoneAndAsksNothingOfThePhone(t *testing.T) {
	_, ts, _ := useMac(t)
	useOwner(t)
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}}
	g := startFakeGateway(t, state.answer)
	if _, _, err := runSetup(t, g, "y\n"); err != nil {
		t.Fatal(err)
	}
	before := len(g.requests())
	out, errOut, err := runSetup(t, g, "")
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	for _, line := range strings.Split(strings.TrimSpace(strings.SplitN(out, "\nSetup is done", 2)[0]), "\n") {
		if !strings.HasPrefix(line, "✓ ") {
			t.Errorf("a rerun does %q", line)
		}
	}
	if ts.certs != 1 {
		t.Errorf("the certificate was asked for again: %d", ts.certs)
	}
	for _, op := range g.requests()[before:] {
		if strings.HasPrefix(op, "proof.") || strings.HasPrefix(op, "token.issue") {
			t.Errorf("a rerun asked the phone: %s", op)
		}
	}
	if strings.Contains(errOut, "scan") {
		t.Errorf("a rerun showed a link: %s", errOut)
	}
}

func TestSetupNeedsRootAndTheAccountThatRanSudo(t *testing.T) {
	useMac(t)
	useOwner(t)
	g := startFakeGateway(t, (&gatewayState{}).answer)
	isRoot = func() bool { return false }
	if _, _, err := runSetup(t, g, ""); err == nil || !strings.Contains(err.Error(), "needs root") {
		t.Fatalf("%v", err)
	}
	isRoot = func() bool { return true }
	sudoOwner = func() (account, error) { return account{}, os.ErrNotExist }
	if _, _, err := runSetup(t, g, ""); err == nil {
		t.Fatal("setup ran without an owner")
	}
}

func TestSetupStopsBeforeTheInstallWhenTailscaleCannotGiveACertificate(t *testing.T) {
	f, ts, _ := useMac(t)
	useOwner(t)
	ts.err = errNoTailnet
	g := startFakeGateway(t, (&gatewayState{}).answer)
	if _, _, err := runSetup(t, g, ""); err != errNoTailnet {
		t.Fatalf("%v", err)
	}
	if len(f.users) != 0 {
		t.Error("the install ran")
	}
}

func TestSetupNamesTheHumanCallerOrAsksWhichOne(t *testing.T) {
	for name, tc := range map[string]struct {
		humans []string
		args   []string
		want   string
	}{
		"none":               {nil, nil, "no human caller"},
		"several":            {[]string{"gleb", "ops"}, nil, "--as"},
		"several, one named": {[]string{"gleb", "ops"}, []string{"--as", "gleb"}, ""},
		"unknown name":       {[]string{"gleb"}, []string{"--as", "nobody"}, "no human caller"},
	} {
		t.Run(name, func(t *testing.T) {
			useMac(t)
			useOwner(t)
			g := startFakeGateway(t, (&gatewayState{approvePg: true, passkeys: 1, humans: tc.humans}).answer)
			_, _, err := runSetup(t, g, "", tc.args...)
			switch {
			case tc.want == "" && err != nil:
				t.Fatal(err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestSetupStopsWhenTheApprovalPageNeverAnswers(t *testing.T) {
	f, _, _ := useMac(t)
	useOwner(t)
	setupWait = 30 * time.Millisecond
	f.portClosedFor = 1 << 30
	g := startFakeGateway(t, (&gatewayState{approvePg: true}).answer)
	_, _, err := runSetup(t, g, "")
	if err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Fatalf("%v", err)
	}
	for _, op := range g.requests() { // only the handoff of the secrets, which comes before the install
		if !strings.HasPrefix(op, "vault.handoff") {
			t.Errorf("setup asked the gateway %q before the page was up", op)
		}
	}
}

func TestSetupRefusesWhenThePasskeyIsNotConfirmed(t *testing.T) {
	useMac(t)
	useOwner(t)
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}}
	g := startFakeGateway(t, state.answer)
	out, _, err := runSetup(t, g, "n\n")
	if err == nil || state.passkeys != 0 || strings.Contains(out, "Setup is done") {
		t.Fatalf("%v passkeys=%d\n%s", err, state.passkeys, out)
	}
}

var personalNeeds = control.NeedsResult{Sources: []control.NeedsSource{
	{Source: secrets.Source{Name: "personal", Kind: "1password", Account: "my.1password.com", ReadBy: secrets.ByOwner}, Needs: []control.Need{{ID: "github/you", Reference: "op://Private/gh/token"}}},
}}

func TestSetupLoadsTheSecretsOfASourceTheOwnerReadsAsTheOwnerAsItsLastStep(t *testing.T) {
	useMac(t)
	owner := useOwner(t)
	var ranAs account
	var ranSocket string
	var ranPassword bool
	loadAsOwner = func(o account, self, socket string, passwordSignIn bool, c *cli) error {
		ranAs, ranSocket, ranPassword = o, socket, passwordSignIn
		return nil
	}
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}, needs: personalNeeds}
	g := startFakeGateway(t, state.answer)
	out, errOut, err := runSetup(t, g, "y\n")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if ranAs != owner || ranSocket != g.socket || ranPassword {
		t.Errorf("the load ran as %+v on %q, password sign-in %v", ranAs, ranSocket, ranPassword)
	}
	if !strings.Contains(out, "the secrets of personal are read by you: loading them as your user") ||
		strings.Index(out, "loading them") < strings.Index(out, "+ token for gleb") || strings.Index(out, "loading them") > strings.Index(out, "Setup is done") {
		t.Errorf("the load is not the last step:\n%s", out)
	}
}

func TestSetupWithPasswordSignInLoadsWithTheOpPasswordAndNotTheApp(t *testing.T) {
	useMac(t)
	useOwner(t)
	var ranPassword bool
	loadAsOwner = func(_ account, _, _ string, passwordSignIn bool, _ *cli) error {
		ranPassword = passwordSignIn
		return nil
	}
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}, needs: personalNeeds}
	g := startFakeGateway(t, state.answer)
	if out, errOut, err := runSetup(t, g, "y\n", "--password-signin"); err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if !ranPassword {
		t.Error("the load did not get password sign-in")
	}
}

// sudo drops the owner's OP_BIOMETRIC_UNLOCK_ENABLED, so the load that setup
// starts must get it from setup.
func TestTheOwnersLoadWithPasswordSignInRunsWithTheAppIntegrationOff(t *testing.T) {
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "")
	dir := t.TempDir()
	envFile := filepath.Join(dir, "env")
	self := filepath.Join(dir, "vakhter")
	os.WriteFile(self, []byte("#!/bin/sh\n{ echo \"args=$*\"; env; } > "+envFile+"\n"), 0o755)
	owner := account{uid: os.Getuid(), gid: os.Getgid(), home: dir}
	for _, password := range []bool{true, false} {
		c := &cli{out: io.Discard, errOut: io.Discard, in: strings.NewReader("")}
		if err := loadAsOwner(owner, self, "/run/x.sock", password, c); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(envFile)
		got := string(b)
		if !strings.Contains(got, "args=secrets load --socket /run/x.sock\n") {
			t.Errorf("the load ran with other args:\n%s", got)
		}
		if off := strings.Contains(got, "\nOP_BIOMETRIC_UNLOCK_ENABLED=false\n"); off != password {
			t.Errorf("password sign-in %v: integration off is %v:\n%s", password, off, got)
		}
	}
}

func TestSetupWhoseLoadFailsStillFinishesAndNamesTheCommandThatLoads(t *testing.T) {
	useMac(t)
	useOwner(t)
	loadAsOwner = func(account, string, string, bool, *cli) error { return errors.New("op is not signed in") }
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}, needs: personalNeeds,
		notLoaded: map[string][]string{"personal": {"github/you (op://Private/gh/token in personal): read by the owner"}, "work": {"x"}}, owner: []string{"personal"}}
	g := startFakeGateway(t, state.answer)
	out, errOut, err := runSetup(t, g, "y\n")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if !strings.Contains(errOut, "the secrets are not loaded: op is not signed in") ||
		!strings.Contains(out, "Still to do: run vakhter secrets load for source personal, which you read") ||
		!strings.Contains(out, "Still to do: give source work its secret zero with sudo vakhter source set work") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", out, errOut)
	}
}

func TestSetupWithNoSwiftSaysTouchIDIsOffAndStillFinishes(t *testing.T) {
	useMac(t)
	useOwner(t)
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}}
	g := startFakeGateway(t, state.answer)
	out, errOut, err := runSetup(t, g, "y\n")
	if err != nil || !strings.Contains(out, "Setup is done") {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if !strings.Contains(errOut, "Touch ID is not set up: swiftc is missing") || !strings.Contains(errOut, "passkey on the phone still works") {
		t.Errorf("stderr: %s", errOut)
	}
	if state.enrolls != 0 {
		t.Error("enrolled a key with no program")
	}
}

func TestSetupEnrollsTheTouchIDKeyOnceTheProgramConnects(t *testing.T) {
	useMac(t)
	useOwner(t)
	var built int
	promptInstaller = func(context.Context, int) (install.PromptReport, error) {
		built++
		return install.PromptReport{Steps: []install.Step{{Name: "Touch ID prompt program", Already: false}}}, nil
	}
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}, touchID: control.TouchIDStatus{Pinned: true, Attached: true}}
	g := startFakeGateway(t, state.answer)
	out, errOut, err := runSetup(t, g, "y\n")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if built != 1 || state.enrolls != 1 || !strings.Contains(out, "+ Touch ID key enrolled") {
		t.Fatalf("built %d, enrolls %d\n%s", built, state.enrolls, out)
	}
	// A second run finds the key and asks nothing.
	out, _, err = runSetup(t, g, "y\n")
	if err != nil || state.enrolls != 1 || !strings.Contains(out, "✓ Touch ID key enrolled") {
		t.Fatalf("%v enrolls %d\n%s", err, state.enrolls, out)
	}
}

func TestSetupSaysTheProgramIsNotConnectedWhenNobodyIsLoggedIn(t *testing.T) {
	useMac(t)
	useOwner(t)
	setupWait, setupPoll = 50*time.Millisecond, 10*time.Millisecond
	promptInstaller = func(context.Context, int) (install.PromptReport, error) {
		return install.PromptReport{NotRunning: "no graphical session"}, nil
	}
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}, touchID: control.TouchIDStatus{Pinned: true}}
	g := startFakeGateway(t, state.answer)
	out, errOut, err := runSetup(t, g, "y\n")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if !strings.Contains(out, "does not run yet: no graphical session") || !strings.Contains(out, "run vakhter proof enroll --touch-id") || state.enrolls != 0 {
		t.Errorf("%s", out)
	}
}

func TestSetupOnLinuxStartsSystemdUnitsAndHasNoTouchIDStep(t *testing.T) {
	f, _, mac := useMac(t)
	linux := install.DefaultLayoutFor("linux")
	linux.Root = mac.Root
	layout = linux
	promptInstaller = func(context.Context, int) (install.PromptReport, error) {
		t.Error("setup on Linux built a prompt program")
		return install.PromptReport{}, nil
	}
	useOwner(t)
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}}
	g := startFakeGateway(t, state.answer)

	out, errOut, err := runSetup(t, g, "y\n")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	for _, want := range []string{"+ system user _vakhter", "+ gateway systemd unit", "+ certificate renewal systemd unit", "+ gateway running", "+ token for gleb"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out+errOut, "Touch ID") {
		t.Errorf("Touch ID is mentioned:\n%s\n%s", out, errOut)
	}
	if !f.loaded[install.SystemdService] || !f.loaded[install.SystemdTimer] {
		t.Errorf("services: %v", f.loaded)
	}
	unit, _ := os.ReadFile(filepath.Join(linux.Root, linux.Daemon.File))
	if !strings.Contains(string(unit), `"--approve-name" "mac.tail1234.ts.net"`) {
		t.Errorf("unit:\n%s", unit)
	}
}

// An install before the system user kept the CA key in the owner's folder,
// where any process of the owner reads it. Setup copies it into the state,
// then removes it there, and says to renew the CA that it signed for.
func TestSetupRemovesTheOwnersCAKeysAfterTheCopyAndSaysToRenewTheCA(t *testing.T) {
	_, _, l := useMac(t)
	owner := useOwner(t)
	data := owner.dataDir()
	for path, content := range map[string]string{
		"ca-key.pem": "CA KEY",
		"ca.pem":     "CA CERT",
		filepath.Join("old-ca", "ab12", "ca-key.pem"): "OLD KEY",
		filepath.Join("policy.d", "tools.yaml"):       "tools",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(data, path)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(data, path), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}}
	g := startFakeGateway(t, state.answer)

	out, errOut, err := runSetup(t, g, "y\n")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if got, _ := os.ReadFile(filepath.Join(l.Root, l.State, "ca-key.pem")); string(got) != "CA KEY" {
		t.Errorf("state ca-key.pem = %q", got)
	}
	for _, gone := range []string{"ca-key.pem", "old-ca"} {
		if _, err := os.Lstat(filepath.Join(data, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still in the owner's folder: %v", gone, err)
		}
	}
	for _, kept := range []string{"ca.pem", filepath.Join("policy.d", "tools.yaml")} {
		if _, err := os.Stat(filepath.Join(data, kept)); err != nil {
			t.Errorf("%s was removed: %v", kept, err)
		}
	}
	for _, want := range []string{"+ your old CA keys removed from your folder", "vakhter ca renew"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}

	out, _, err = runSetup(t, g, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "✓ your old CA keys removed from your folder") || strings.Contains(out, "ca renew") {
		t.Errorf("a rerun:\n%s", out)
	}
}

// A removal that fails leaves setup to finish, names the error, and still
// says to renew the CA when the key itself went.
func TestSetupWhoseKeyRemovalFailsStillFinishes(t *testing.T) {
	useMac(t)
	owner := useOwner(t)
	key := filepath.Join(owner.dataDir(), "ca-key.pem")
	if err := os.MkdirAll(filepath.Join(owner.dataDir(), "old-ca"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("CA KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := removeAsOwner
	removeAsOwner = func(account, []string) error {
		os.Remove(key)
		return errors.New("rm: old-ca: Operation not permitted")
	}
	t.Cleanup(func() { removeAsOwner = old })
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}}
	g := startFakeGateway(t, state.answer)

	out, errOut, err := runSetup(t, g, "y\n")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if !strings.Contains(errOut, "the old CA keys are still in your folder: rm: old-ca: Operation not permitted") {
		t.Errorf("stderr:\n%s", errOut)
	}
	if !strings.Contains(out, "vakhter ca renew") || !strings.Contains(out, "+ token for gleb") {
		t.Errorf("stdout:\n%s", out)
	}
}

func TestSetupWritesTheSharedPasskeyAddressAndARerunWithoutTheFlagKeepsIt(t *testing.T) {
	_, _, l := useMac(t)
	useOwner(t)
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}}
	g := startFakeGateway(t, state.answer)
	if _, _, err := runSetup(t, g, "y\n", "--approve-rp-id", "other.ts.net"); err == nil || !strings.Contains(err.Error(), "passkey address") {
		t.Fatalf("a passkey address that does not fit the name: %v", err)
	}
	out, errOut, err := runSetup(t, g, "y\n", "--approve-rp-id", "tail1234.ts.net")
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	if !strings.Contains(out, "passkey address tail1234.ts.net") {
		t.Errorf("stdout:\n%s", out)
	}
	plist := func() string {
		b, _ := os.ReadFile(filepath.Join(l.Root, l.Daemon.File))
		return string(b)
	}
	if !strings.Contains(plist(), "<string>--approve-rp-id</string>\n\t\t<string>tail1234.ts.net</string>") {
		t.Fatalf("plist:\n%s", plist())
	}
	if _, _, err := runSetup(t, g, ""); err != nil || !strings.Contains(plist(), "<string>tail1234.ts.net</string>") {
		t.Fatalf("a rerun lost the passkey address: %v\n%s", err, plist())
	}
	// The machine's own name is the way back to the default.
	if _, _, err := runSetup(t, g, "", "--approve-rp-id", "mac.tail1234.ts.net"); err != nil || strings.Contains(plist(), "--approve-rp-id") {
		t.Fatalf("%v\n%s", err, plist())
	}
}

func TestSetupKeepsTheShimsTheOwnerHasAndPrintsTheTrustCommandWhenTheTrustFails(t *testing.T) {
	useMac(t)
	owner := useOwner(t)
	useKeychain(t, &failingKeychain{fakeKeychain{verifyErr: errors.New("not trusted")}})
	shims := shimsDir(owner.dataDir())
	os.MkdirAll(shims, 0o755)
	for _, n := range []string{"ssh", "gem"} {
		os.Symlink("/old/place/vakhter", filepath.Join(shims, n))
	}
	g := startFakeGateway(t, (&gatewayState{approvePg: true, humans: []string{"gleb"}}).answer)
	out, errOut, err := runSetup(t, g, "y\n")
	if err != nil || !strings.Contains(out, "Setup is done") {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	has(t, out, "+ shims gem, ssh in "+shims)
	if _, err := os.Lstat(filepath.Join(shims, "gh")); !os.IsNotExist(err) {
		t.Error("setup added a default shim to a folder that has its own")
	}
	has(t, errOut, "the gateway CA is not trusted", "run as yourself: security add-trusted-cert")
}

type failingKeychain struct{ fakeKeychain }

func (failingKeychain) Trust(string) error { return errors.New("the user said no") }
