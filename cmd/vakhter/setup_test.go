package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/policy"
)

// owner is the account that ran sudo, in a temp home, owned by this process.
func useOwner(t *testing.T) account {
	t.Helper()
	home := t.TempDir()
	o := account{uid: os.Getuid(), gid: os.Getgid(), home: home}
	old, oldSelf := sudoOwner, selfPath
	sudoOwner = func() (account, error) { return o, nil }
	binary := filepath.Join(home, "vakhter-build")
	os.WriteFile(binary, []byte("binary"), 0o755)
	selfPath = func() (string, error) { return binary, nil }
	setupWait, setupPoll = 2*time.Second, time.Millisecond
	t.Cleanup(func() { sudoOwner, selfPath = old, oldSelf })
	return o
}

// gatewayState is what the scripted gateway remembers between runs.
type gatewayState struct {
	mu        sync.Mutex
	passkeys  int
	tokens    []control.TokenInfo
	humans    []string
	approvePg bool
}

func (g *gatewayState) answer(req control.Request) []control.Reply {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch req.Op {
	case "status":
		return []control.Reply{result(control.Status{ApprovePage: g.approvePg, Passkeys: g.passkeys})}
	case "proof.enroll":
		return []control.Reply{
			{Challenge: &control.Challenge{Text: "Open this link on the phone.", Link: "https://mac.tail1234.ts.net:7843/enroll/abc", Expires: time.Now().Add(time.Minute)}},
			result(control.EnrollResult{Name: "phone", From: "100.64.0.31", Confirm: "tok"}),
		}
	case "proof.confirm":
		g.passkeys++
		return []control.Reply{result(control.PasskeyInfo{Name: "phone", From: "100.64.0.31"})}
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
	plist, _ := os.ReadFile(filepath.Join(l.Root, l.Plist))
	for _, want := range []string{"<string>mac.tail1234.ts.net</string>", "<string>100.64.0.1:7843</string>"} {
		if !strings.Contains(string(plist), want) {
			t.Errorf("plist lacks %q", want)
		}
	}
	// The phone steps print the link and a code, the passkey and the token proof both.
	if n := strings.Count(errOut, "▀") + strings.Count(errOut, "█"); n == 0 || !strings.Contains(errOut, "/enroll/abc") || !strings.Contains(errOut, "/op/n") {
		t.Errorf("stderr:\n%s", errOut)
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
	if len(g.requests()) != 0 {
		t.Error("setup asked the gateway before the page was up")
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
