package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// world is a Mac where everything is right: a real daemon on its socket, the
// fake launchd, Tailscale and keychain, a real TLS listener for the approval
// page, and a human token. A test breaks one part and reads what doctor says.
type world struct {
	sys *fakeSystem
	ts  *fakeTailscale
	kc  *fakeKeychain
	g   *gateway
	l   install.Layout
	// token is the gateway token of the shell that runs doctor.
	token string
}

type worldOptions struct {
	noPage   bool
	policy   string
	resolve  secrets.Resolver
	validFor time.Duration // of the approval page's certificate
}

var phone = netip.MustParseAddr("100.64.0.31")

func newWorld(t *testing.T, o worldOptions) *world {
	t.Helper()
	sys, ts, l := useMac(t)
	isRoot = func() bool { return false }
	ts.validFor = o.validFor
	ts.peers = []install.Peer{{Name: "iphone", IPs: []netip.Addr{phone}, Online: true}}
	w := &world{sys: sys, ts: ts, kc: &fakeKeychain{}}
	useKeychain(t, w.kc)
	useOpAccounts(t, []secrets.OPAccount{{URL: "work.1password.com"}})
	if o.policy == "" {
		o.policy = testPolicy
	}
	if o.resolve == nil {
		o.resolve = func(context.Context, secrets.Location) (string, error) { return "s3cr3t", nil }
	}
	var flags []string
	if !o.noPage {
		flags = []string{"--approve-name", ts.tn.Name, "--approve-addr", "127.0.0.1:0"}
	}
	w.g = startGatewayWith(t, map[string]string{"all.yaml": o.policy}, o.resolve, flags...)

	l.Root, l.State, l.Public = "", w.g.state, w.g.public
	l.SocketDir = t.TempDir()
	os.Chmod(l.SocketDir, 0o755)
	l.Daemon.File = filepath.Join(t.TempDir(), install.Label+".plist")
	os.WriteFile(l.Daemon.File, []byte("plist"), 0o644)
	l.Renewal.File = filepath.Join(t.TempDir(), install.CertLabel+".plist")
	os.WriteFile(l.Renewal.File, []byte("plist"), 0o644)
	l.Upgrade = t.TempDir()
	l.Upgrader = []install.Service{{Name: install.UpgraderLabel, File: filepath.Join(t.TempDir(), install.UpgraderLabel+".plist")}}
	os.WriteFile(l.Upgrader[0].File, []byte("plist"), 0o644)
	l.SSHAgentPlist = filepath.Join(t.TempDir(), install.SSHAgentLabel+".plist")
	os.WriteFile(l.SSHAgentPlist, []byte("plist"), 0o644)
	// With no layout root, the program and the command of this computer are in
	// reach of a fix: give the test its own.
	installed := t.TempDir()
	l.Binary, l.Command = filepath.Join(installed, "libexec-vakhter"), filepath.Join(installed, "vakhter")
	os.WriteFile(l.Binary, []byte("the installed program"), 0o755)
	os.Symlink(l.Binary, l.Command)
	layout, w.l = l, l
	sys.users["_vakhter"], sys.loaded[install.Label], sys.loaded[install.CertLabel], sys.loaded[install.UpgraderLabel], sys.proxyBusy = 301, true, true, true, true
	sys.loaded[fmt.Sprintf("gui/%d/%s", os.Getuid(), install.SSHAgentLabel)] = true
	oldOwner := pathOwner
	pathOwner = func(string) (int, error) { return 301, nil }
	t.Cleanup(func() { pathOwner = oldOwner })

	w.servePage(t)
	err := proof.OpenKeys(filepath.Join(w.g.state, "proof-keys.json")).Add(proof.Key{ID: []byte("id1"), PublicKey: []byte("pk"), Name: "phone", Added: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := proof.OpenApprovers(filepath.Join(w.g.state, "approvers.json")).Add(proof.Approver{Name: "phone", From: phone, Added: time.Now()}); err != nil {
		t.Fatal(err)
	}
	w.token = w.issueToken(t, "gleb", 30*24*time.Hour)

	// A short home: the socket of the owner SSH agent is in it, and a socket
	// path has a limit of about 100 bytes.
	home, err := os.MkdirTemp("/tmp", "vkh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	t.Setenv("HOME", home)
	w.runOwnerAgent(t, install.OwnerAgentSocket(home))
	bin := filepath.Join(defaultHome(), "shims")
	os.MkdirAll(bin, 0o755)
	self, err := vakhterBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"gh", "npm"} {
		os.Symlink(self, filepath.Join(bin, tool))
	}
	t.Setenv("PATH", bin)
	t.Setenv("SHELL", "/bin/zsh")
	os.WriteFile(filepath.Join(home, ".zshrc"), []byte("eval \"$(vakhter shell-init zsh)\"\n"), 0o644)
	return w
}

// runOwnerAgent listens on the socket of the owner SSH agent, and makes
// launchd give apps that socket.
func (w *world) runOwnerAgent(t *testing.T, sock string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(sock), 0o700)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	useLaunchdEnv(t, sock)
}

// useLaunchdEnv makes launchd give apps SSH_AUTH_SOCK=sock.
func useLaunchdEnv(t *testing.T, sock string) {
	old := launchdGetenv
	launchdGetenv = func(name string) (string, error) {
		if name != "SSH_AUTH_SOCK" {
			return "", nil
		}
		return sock, nil
	}
	t.Cleanup(func() { launchdGetenv = old })
}

// servePage serves the certificate that Tailscale made for the approval page
// on a local port, and sends doctor's TLS probe there.
func (w *world) servePage(t *testing.T) {
	t.Helper()
	cert, key := w.l.CertFiles()
	if err := w.ts.Cert(w.ts.tn.Name, cert, key); err != nil {
		t.Fatal(err)
	}
	w.ts.certs = 0
	// Like the approval page, the listener serves the pair on disk as it is
	// at each handshake, so a renewed certificate shows at once.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		pair, err := tls.LoadX509KeyPair(cert, key)
		return &pair, err
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { conn.(*tls.Conn).Handshake(); conn.Close() }()
		}
	}()
	real := tlsDial
	tlsDial = func(_, name string) (*x509.Certificate, error) { return real(ln.Addr().String(), name) }
	t.Cleanup(func() { tlsDial = real })
}

func (w *world) issueToken(t *testing.T, name string, ttl time.Duration) string {
	t.Helper()
	token, err := callers.Open(filepath.Join(w.g.state, "tokens.json")).Issue(name, "", "", ttl, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (w *world) doctor(t *testing.T, args ...string) (string, error) {
	t.Helper()
	t.Setenv("VAKHTER_TOKEN", w.token)
	out, errOut, err := w.g.vk("", append([]string{"doctor"}, args...)...)
	if errOut != "" {
		t.Logf("stderr: %s", errOut)
	}
	return out, err
}

// has fails the test for each line that the output lacks.
func has(t *testing.T, out string, lines ...string) {
	t.Helper()
	for _, want := range lines {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestDoctorPassesEveryCheckOnAHealthyMacAndPrintsNoToken(t *testing.T) {
	w := newWorld(t, worldOptions{})
	out, err := w.doctor(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	has(t, out,
		"✓ state, public and socket folders", "✓ daemon loaded: "+install.Label, "✓ daemon running: 127.0.0.1:7841 is in use",
		"✓ socket answers this user", "✓ daemon binary is this CLI: SHA-256 ", "✓ secrets loaded", "✓ you can approve: 1 passkey(s)",
		"✓ tailnet: mac.tail1234.ts.net, 100.64.0.1", "✓ approval page answers: TLS to 100.64.0.1:7843",
		"✓ approval certificate name: mac.tail1234.ts.net", "✓ approval certificate days left: 8", // 89 days or 90
		"✓ approver device phone (100.64.0.31): iphone is online", "✓ notice hub: none: this gateway sends its own notices", "✓ policy version: 0 (no app has signed a policy here yet)", "✓ gateway CA trusted by this user", "✓ VAKHTER_TOKEN is set",
		"✓ token known to the gateway: gleb, 29 days left", "✓ shim for gh", "✓ shim for npm", "✓ owner SSH agent for apps", "Every check passed.")
	if strings.Contains(out, w.token) {
		t.Fatal("doctor printed the gateway token")
	}
}

func TestDoctorStopsAChainAtItsFirstFailureAndStillRunsTheOtherChains(t *testing.T) {
	w := newWorld(t, worldOptions{})
	delete(w.sys.loaded, install.Label)
	out, err := w.doctor(t)
	if err == nil || !strings.Contains(err.Error(), "1 check(s) failed") {
		t.Fatalf("%v", err)
	}
	has(t, out,
		"✗ daemon loaded: launchd does not have "+install.Label,
		"– daemon running (skipped: daemon loaded failed)", "– socket answers this user (skipped: daemon loaded failed)",
		"– daemon binary is this CLI (skipped: daemon loaded failed)", "– secrets loaded (skipped: daemon loaded failed)",
		"– approval page answers (skipped: daemon loaded failed)", "– approver devices (skipped: daemon loaded failed)",
		"– token known to the gateway (skipped: daemon loaded failed)",
		// Independent chains still run.
		"✓ tailnet", "✓ VAKHTER_TOKEN is set", "✓ shim for gh",
		"Root cause: daemon loaded: launchd does not have "+install.Label,
		"✗ daemon loaded: "+doctorFixCommand+"  (⚙ mechanical")
	if strings.Index(out, "Root cause") < strings.LastIndex(out, "–") {
		t.Error("the summary comes before the lines")
	}
}

func TestDoctorSaysSetupWhenTheDaemonIsNotInstalledAtAll(t *testing.T) {
	w := newWorld(t, worldOptions{})
	delete(w.sys.loaded, install.Label)
	os.Remove(w.l.Daemon.File)
	os.MkdirAll(defaultPolicyDir(), 0o700)
	os.WriteFile(filepath.Join(defaultPolicyDir(), "gateway.yaml"), []byte("gateway:\n  proofs: [passkey]\n"), 0o600)
	out, err := w.doctor(t)
	if err == nil || !strings.Contains(err.Error(), "1 check(s) failed") {
		t.Fatalf("a missing install is one failure, not a cascade: %v\n%s", err, out)
	}
	has(t, out, "✗ gateway installed: no gateway is installed", "– daemon loaded (skipped: gateway installed failed)", "– tailnet (skipped: gateway installed failed)",
		"Next step (sudo): sudo vakhter setup")
	if strings.Contains(out, "mechanical") {
		t.Errorf("a missing install is not mechanical:\n%s", out)
	}
}

// emptyHome is a user with nothing: no policy, no gateway, no profile.
func emptyHome(t *testing.T) {
	t.Helper()
	useMac(t)
	isRoot = func() bool { return false }
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SHELL", "/bin/zsh")
	t.Setenv("PATH", "/usr/bin")
	t.Setenv("VAKHTER_SOCKET", filepath.Join(shortTempDir(t), "none.sock"))
	t.Setenv("VAKHTER_TOKEN", "")
}

func doctorJSONOf(t *testing.T) (doctorJSON, string) {
	t.Helper()
	var out bytes.Buffer
	c := &cli{out: &out, errOut: &out, in: strings.NewReader("")}
	if err := run(context.Background(), []string{"doctor", "--json"}, c); err != nil {
		t.Fatal(err)
	}
	var got doctorJSON
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	return got, out.String()
}

func TestDoctorLeadsANewUserFromNothingToInitThenSetup(t *testing.T) {
	emptyHome(t)
	var out bytes.Buffer
	run(context.Background(), []string{"doctor"}, &cli{out: &out, errOut: &out, in: strings.NewReader("")})
	has(t, out.String(), "✗ policy source: no policy source at", "– gateway installed (skipped: policy source failed)", "Next step (agent): vakhter init")
	if strings.Contains(out.String(), "daemon running") && strings.Contains(out.String(), "✗ daemon") {
		t.Errorf("not a cascade:\n%s", out.String())
	}

	if err := os.MkdirAll(defaultPolicyDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(defaultPolicyDir(), "gateway.yaml"), []byte("gateway:\n  proofs: [passkey]\n"), 0o600)
	out.Reset()
	run(context.Background(), []string{"doctor"}, &cli{out: &out, errOut: &out, in: strings.NewReader("")})
	has(t, out.String(), "✓ policy source", "✗ gateway installed", "Next step (sudo): sudo vakhter setup")
}

func TestDoctorJSONHasAStableShapeAndNextIsTheFirstStep(t *testing.T) {
	emptyHome(t)
	got, raw := doctorJSONOf(t)
	if got.Next == nil || got.Next.Fix != "vakhter init" || got.Next.Who != "agent" || got.Next.Name != "policy source" {
		t.Fatalf("%+v", got.Next)
	}
	var keys map[string]json.RawMessage
	json.Unmarshal([]byte(raw), &keys)
	if len(keys) != 2 || keys["checks"] == nil || keys["next"] == nil {
		t.Fatalf("top-level keys: %s", raw)
	}
	var first map[string]string
	var checks []json.RawMessage
	json.Unmarshal(keys["checks"], &checks)
	json.Unmarshal(checks[0], &first)
	for _, k := range []string{"name", "verdict", "detail", "fix", "who"} {
		if _, ok := first[k]; !ok || len(first) != 5 {
			t.Fatalf("check keys: %v", first)
		}
	}
	if got.Checks[0].Verdict != "fail" || got.Checks[1].Verdict != "skip" {
		t.Fatalf("%+v", got.Checks[:2])
	}
}

func TestDoctorJSONNextIsNullWhenEveryCheckPasses(t *testing.T) {
	w := newWorld(t, worldOptions{})
	t.Setenv("VAKHTER_TOKEN", w.token)
	got, raw := doctorJSONOf(t)
	if got.Next != nil || !strings.Contains(raw, `"next": null`) {
		t.Fatalf("%s", raw)
	}
	if strings.Contains(raw, w.token) {
		t.Fatal("doctor --json printed the gateway token")
	}
}

func TestDoctorSaysWhoMustDoEachStep(t *testing.T) {
	for fix, want := range map[string]string{
		"vakhter init": whoAgent, "vakhter shims sync gh npm": whoAgent, "sudo vakhter setup": whoSudo, "sudo vakhter doctor --fix": whoSudo,
		"vakhter policy approve": whoPhone, "vakhter token issue --as gleb": whoPhone, "vakhter proof enroll": whoPhone,
		`add eval "$(vakhter shell-init zsh)" to ~/.zshrc`: whoPerson, "vakhter ca trust": whoPerson, "": "",
	} {
		if got := whoOf(fix); got != want {
			t.Errorf("%q: %q, want %q", fix, got, want)
		}
	}
}

func TestDoctorNamesTheShellInitLineWhenTheProfileLacksIt(t *testing.T) {
	w := newWorld(t, worldOptions{})
	t.Setenv("SHELL", "/bin/bash")
	os.Remove(filepath.Join(os.Getenv("HOME"), ".zshrc"))
	t.Setenv("PATH", "/usr/bin")
	out, _ := w.doctor(t)
	has(t, out, `add eval "$(vakhter shell-init bash)" to ~/.bashrc`, "Next step (person): add eval")
}

func TestDoctorNamesEachVakhterOnPathThatAnUpgradeDoesNotChange(t *testing.T) {
	w := newWorld(t, worldOptions{})
	out, _ := w.doctor(t)
	has(t, out, "✓ one vakhter on PATH: "+w.l.Command)

	dir := t.TempDir()
	other := filepath.Join(dir, "vakhter")
	os.WriteFile(other, []byte("an old copy"), 0o755)
	list := string(os.PathListSeparator)
	t.Setenv("PATH", os.Getenv("PATH")+list+filepath.Dir(w.l.Command)+list+dir+list+dir)
	out, err := w.doctor(t)
	if err != nil {
		t.Fatalf("a copy is a warning, not a fault: %v", err)
	}
	fix := "ln -sf " + w.l.Command + " '" + other + "'"
	has(t, out, "! one vakhter on PATH: "+other+" is a copy of its own", fix)
	if n := strings.Count(out, "is a copy of its own"); n != 1 {
		t.Errorf("the copy is named %d times:\n%s", n, out)
	}
	if b, err := exec.Command("/bin/sh", "-c", "PATH=/usr/bin:/bin; "+fix).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	out, _ = w.doctor(t)
	has(t, out, "✓ one vakhter on PATH")

	os.Remove(w.l.Command)
	out, _ = w.doctor(t)
	has(t, out, "! one vakhter on PATH: "+w.l.Command+" is not a link to the installed program", "sudo vakhter setup")
}

func TestDoctorChecksTheAgentShimsOnlyWhenTheFolderExists(t *testing.T) {
	w := newWorld(t, worldOptions{})
	out, _ := w.doctor(t)
	has(t, out, "– agent shims (no agent shims folder")
	dir := agentShimsDir(defaultHome())
	os.MkdirAll(dir, 0o755)
	self, _ := vakhterBinary()
	os.Symlink(self, filepath.Join(dir, "claude"))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	// claude is not installed, so the shim is what PATH finds.
	out, _ = w.doctor(t)
	has(t, out, "✓ agent shim for claude")
	os.Remove(filepath.Join(dir, "claude"))
	os.Symlink("/bin/sh", filepath.Join(dir, "claude"))
	out, _ = w.doctor(t)
	has(t, out, "! agent shim for claude", "vakhter shims sync --agent claude")
}

func TestDoctorNamesAnOldServeWhenThePortIsInUseAndTheSocketIsSilent(t *testing.T) {
	w := newWorld(t, worldOptions{})
	out, err := w.doctor(t, "--socket", shortTempDir(t)+"/none.sock")
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✓ daemon running: 127.0.0.1:7841 is in use", "✗ socket answers this user: 127.0.0.1:7841 is in use but nothing answers", "a vakhter serve that runs as you",
		"– daemon binary is this CLI (skipped: socket answers this user failed)")
}

func TestDoctorSaysTheDaemonIsLoadedButNotRunningWhenNothingListens(t *testing.T) {
	w := newWorld(t, worldOptions{})
	w.sys.proxyBusy = false
	out, _ := w.doctor(t)
	has(t, out, "✗ daemon running: the daemon is loaded and nothing listens on 127.0.0.1:7841", "– socket answers this user (skipped: daemon running failed)", "Root cause: daemon running")
}

func TestDoctorComparesTheDaemonsProgramHashWithThisCLIsNotTheBuildNumber(t *testing.T) {
	w := newWorld(t, worldOptions{})
	other := filepath.Join(t.TempDir(), "vakhter")
	os.WriteFile(other, []byte("a newer build"), 0o755)
	old := selfPath
	selfPath = func() (string, error) { return other, nil }
	t.Cleanup(func() { selfPath = old })
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✗ daemon binary is this CLI: the daemon runs another program: its SHA-256 is ",
		// A stale daemon does not stop the checks that do not depend on it.
		"✓ secrets loaded", "✓ approval page answers", "Root cause: daemon binary is this CLI")
}

func TestDoctorGroupsSecretsThatDidNotLoadBySourceAndGivesEachSourcesFix(t *testing.T) {
	policy := "sources:\n  work: {kind: 1password, account: work.1password.com}\n" + testPolicy
	w := newWorld(t, worldOptions{policy: policy, resolve: func(context.Context, secrets.Location) (string, error) {
		return "", errors.New("source work has no secret zero: run sudo vakhter source set work")
	}})
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	lines, summary, _ := strings.Cut(out, "\n\n")
	if n := strings.Count(lines, "✗ secrets of source work: "); n != 1 {
		t.Errorf("want one line for the source, got %d:\n%s", n, out)
	}
	// Both secrets share the reason, so the line counts them and names it once.
	has(t, lines, "✗ secrets of source work: 2 not loaded: source work has no secret zero")
	if n := strings.Count(lines, "has no secret zero"); n != 1 {
		t.Errorf("want the shared reason once, got %d:\n%s", n, out)
	}
	has(t, summary, "✗ secrets of source work: sudo vakhter source set work")
}

func TestDoctorSaysASourceReadByTheOwnerNeedsSecretsLoadAndNotASecretZero(t *testing.T) {
	policy := "sources:\n  work: {kind: 1password, account: work.1password.com, read_by: owner}\n" + testPolicy
	w := newWorld(t, worldOptions{policy: policy, resolve: func(context.Context, secrets.Location) (string, error) {
		t.Error("the gateway read a source that the owner reads")
		return "", errors.New("must not be read")
	}})
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✗ secrets of source work: 2 not loaded, read by the owner", "✗ secrets of source work: vakhter secrets load")
	if strings.Contains(out, "source set") {
		t.Errorf("doctor offers a secret zero for a source that the owner reads:\n%s", out)
	}
}

func TestDoctorFailsAnApprovalCertificateWithLessThan14DaysLeft(t *testing.T) {
	w := newWorld(t, worldOptions{validFor: 5 * 24 * time.Hour})
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✓ approval certificate name", "✗ approval certificate days left: 4 days left, less than 14")
}

func TestDoctorFailsACertificateForAnotherName(t *testing.T) {
	w := newWorld(t, worldOptions{})
	w.ts.tn.Name = "renamed.tail1234.ts.net" // the page still serves the old name
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✗ approval certificate name: the certificate is not for renamed.tail1234.ts.net",
		"– approval certificate days left (skipped: approval certificate name failed)")
}

func TestDoctorFailsWhenTheDaemonHasNoApprovalPage(t *testing.T) {
	w := newWorld(t, worldOptions{noPage: true})
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✗ approval page answers: the daemon runs with no approval page", "– approval certificate name (skipped: approval page answers failed)", "✓ socket answers this user")
}

func TestDoctorWarnsForAnOfflinePhoneAndFailsForAnAddressOffTheTailnet(t *testing.T) {
	w := newWorld(t, worldOptions{})
	w.ts.peers[0].Online = false
	out, err := w.doctor(t)
	if err != nil {
		t.Fatalf("a warning must not fail doctor: %v\n%s", err, out)
	}
	has(t, out, "! approver device phone (100.64.0.31): iphone is offline", "switch on the device", "Fixes:")
	if strings.Contains(out, "Root cause") {
		t.Errorf("a warning is no root cause:\n%s", out)
	}

	w.ts.peers = nil
	out, err = w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✗ approver device phone (100.64.0.31): its address is not a device of this tailnet", "vakhter proof device remove phone")
}

func TestDoctorFailsWithNoPasskeyThatMayApproveAndSkipsThePhones(t *testing.T) {
	w := newWorld(t, worldOptions{})
	os.Remove(filepath.Join(w.g.state, "proof-keys.json"))
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✗ you can approve: no app and no passkey can approve", "– approver devices (skipped: you can approve failed)", "sudo vakhter setup")
}

func TestDoctorFailsWhenTheUsersKeychainDoesNotTrustTheGatewayCA(t *testing.T) {
	w := newWorld(t, worldOptions{})
	w.kc.verifyErr = errors.New("security verify-cert: exit status 1")
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✗ gateway CA trusted by this user: security verify-cert", "security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db '"+filepath.Join(w.g.public, "ca.pem")+"'")
}

func TestDoctorChecksTheTokenOfTheShell(t *testing.T) {
	w := newWorld(t, worldOptions{})
	w.token = ""
	tokenFile := filepath.Join(defaultHome(), "gleb.token")
	os.MkdirAll(filepath.Dir(tokenFile), 0o700)
	os.WriteFile(tokenFile, []byte("x"), 0o600)
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✗ VAKHTER_TOKEN is set: it is not set in this shell", `export VAKHTER_TOKEN="$(cat '`+tokenFile+`')"`, "– token known to the gateway (skipped: VAKHTER_TOKEN is set failed)")

	w.token = "vkt_not-a-token-of-this-gateway"
	out, _ = w.doctor(t)
	has(t, out, "✓ VAKHTER_TOKEN is set", "✗ token known to the gateway: the gateway does not know this token")
	if strings.Contains(out, w.token) {
		t.Error("doctor printed the token")
	}

	w.token = w.issueToken(t, "gleb", 36*time.Hour)
	out, err = w.doctor(t)
	if err != nil {
		t.Fatalf("a token near its end only warns: %v", err)
	}
	has(t, out, "! token known to the gateway: the token of gleb ends in 36h0m0s", "vakhter token issue --as gleb")
}

func TestDoctorWarnsWhenARealToolComesBeforeTheShimOnPath(t *testing.T) {
	w := newWorld(t, worldOptions{})
	shims := filepath.Dir(mustLookPath(t, "gh"))
	real := t.TempDir()
	os.WriteFile(filepath.Join(real, "gh"), []byte("#!/bin/sh\n"), 0o755)
	t.Setenv("PATH", real+string(os.PathListSeparator)+shims)
	out, err := w.doctor(t)
	if err != nil {
		t.Fatalf("a warning must not fail doctor: %v", err)
	}
	has(t, out, "! shim for gh: gh on PATH is "+filepath.Join(real, "gh")+", not the shim", `add eval "$(vakhter shell-init zsh)" to your shell profile`, "✓ shim for npm")
}

func TestDoctorWarnsWhenAShimPointsAtAnotherProgramAndNamesTheSyncCommand(t *testing.T) {
	w := newWorld(t, worldOptions{})
	shims := filepath.Dir(mustLookPath(t, "gh"))
	os.Remove(filepath.Join(shims, "gh"))
	os.Symlink("/bin/sh", filepath.Join(shims, "gh"))
	out, err := w.doctor(t)
	if err != nil {
		t.Fatalf("a warning must not fail doctor: %v", err)
	}
	has(t, out, "! shim for gh: "+filepath.Join(shims, "gh")+" does not point at this vakhter", "vakhter shims sync gh npm", "✓ shim for npm")
	if strings.Contains(out, "chezmoi") {
		t.Errorf("the fix must name a vakhter command:\n%s", out)
	}
}

func TestDoctorWarnsWhenThereIsNoShimsFolder(t *testing.T) {
	w := newWorld(t, worldOptions{})
	os.RemoveAll(filepath.Join(defaultHome(), "shims"))
	out, err := w.doctor(t)
	if err != nil {
		t.Fatalf("a warning must not fail doctor: %v", err)
	}
	has(t, out, "! shims: no shims folder at "+filepath.Join(defaultHome(), "shims"), "vakhter shims sync gh npm")
}

func TestDoctorUnderSudoDoesNotJudgeTheTokenOrThePathItCannotSee(t *testing.T) {
	w := newWorld(t, worldOptions{})
	isRoot = func() bool { return true }
	out, err := w.doctor(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	has(t, out, "! VAKHTER_TOKEN is set: not checked: sudo clears your environment", "! shims: not checked: sudo changes PATH")
}

func TestDoctorFailsWhenAFolderBelongsToTheWrongUserAndSaysRootCanFixIt(t *testing.T) {
	w := newWorld(t, worldOptions{})
	pathOwner = func(path string) (int, error) {
		if path == w.l.State {
			return 0, nil
		}
		return 301, nil
	}
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✗ state, public and socket folders: "+w.l.State+" belongs to uid 0, not _vakhter (301)", "– daemon loaded (skipped: state, public and socket folders failed)", doctorFixCommand+"  (⚙")
}

func mustLookPath(t *testing.T, tool string) string {
	t.Helper()
	p, err := exec.LookPath(tool)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// shortTempDir is a folder whose path is short enough for a socket.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "vk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// useOpAccounts puts a fake op CLI that has these accounts added.
func useOpAccounts(t *testing.T, accounts []secrets.OPAccount) {
	t.Helper()
	old := opAccounts
	t.Cleanup(func() { opAccounts = old })
	opAccounts = func(context.Context) ([]secrets.OPAccount, error) { return accounts, nil }
}

const ownerWork = "sources:\n  work: {kind: 1password, account: work.1password.com, read_by: owner}\n"

func TestDoctorPassesAnOwnerSourceWhoseAccountIsAddedToOp(t *testing.T) {
	w := newWorld(t, worldOptions{policy: ownerWork + testPolicy})
	out, _ := w.doctor(t)
	has(t, out, "✓ op account of source work: work.1password.com")
}

func TestDoctorWarnsOfAnOwnerAccountNotAddedToOpAlsoOverSSH(t *testing.T) {
	w := newWorld(t, worldOptions{policy: ownerWork + testPolicy})
	useOpAccounts(t, nil)
	t.Setenv("SSH_CONNECTION", "1.2.3.4 5 6.7.8.9 22")
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "")
	out, _ := w.doctor(t)
	has(t, out, "! op account of source work: work.1password.com is not added to the op CLI, so a load works only where the 1Password app can sign op in",
		"! op account of source work: op account add --address work.1password.com")
}

func TestDoctorFailsAnOwnerAccountNotAddedToOpWithTheAppOff(t *testing.T) {
	w := newWorld(t, worldOptions{policy: ownerWork + testPolicy})
	useOpAccounts(t, nil)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "false")
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("no error")
	}
	has(t, out, "✗ op account of source work: work.1password.com is not added to the op CLI",
		"✗ op account of source work: op account add --address work.1password.com")
}

// A CA key in the owner's folder signs certificates that the owner's system
// trusts, for any process of the owner. Older installs left it there.
func TestDoctorFailsWhenACAKeyIsInTheOwnersFolder(t *testing.T) {
	w := newWorld(t, worldOptions{})
	out, err := w.doctor(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	has(t, out, "✓ no CA key in your folder")

	dir := install.OwnerDataDir(os.Getenv("HOME"))
	if err := os.MkdirAll(filepath.Join(dir, "old-ca", "ab12"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "old-ca", "ab12", "ca-key.pem"), []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = w.doctor(t)
	if err == nil {
		t.Fatalf("doctor passed:\n%s", out)
	}
	has(t, out, "✗ no CA key in your folder: "+filepath.Join(dir, "old-ca"),
		"✗ no CA key in your folder: sudo vakhter setup\n")

	if err := os.WriteFile(filepath.Join(dir, "ca-key.pem"), []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = w.doctor(t)
	has(t, out, "✗ no CA key in your folder: sudo vakhter setup, then vakhter ca renew")
}

// relayedWork makes the gateway "mac" get its owner secrets from "big".
func relayedWork(ownerLoad string) string {
	return "gateways:\n  big: {key: ed25519:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=}\n" +
		"  mac: {key: ed25519:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, secrets_from: big" + ownerLoad + "}\n" +
		"sources:\n  work: {kind: 1password, account: work.1password.com, read_by: owner}\n" + testPolicy
}

func TestDoctorNamesTheGatewayThatSendsTheOwnerSecrets(t *testing.T) {
	w := newWorld(t, worldOptions{policy: relayedWork("")})
	out, _ := w.doctor(t)
	has(t, out, "✗ secrets of source work: 2 not loaded, asked big for them",
		"✗ secrets of source work: tap the notice of big, or run vakhter secrets load here",
		"✓ op account of source work: work.1password.com")
}

func TestDoctorDoesNotOfferALoadThatThePolicyRefuses(t *testing.T) {
	w := newWorld(t, worldOptions{policy: relayedWork(", owner_load: refused")})
	useOpAccounts(t, nil)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "false")
	out, _ := w.doctor(t)
	has(t, out, "✗ secrets of source work: start big and tap its notice: the policy refuses a load here",
		"✓ owner source accounts added to op: not needed: the owner secrets come only from big")
}

func TestDoctorWarnsOfPolicyChangesThatRunOnThisGatewayOnly(t *testing.T) {
	v := control.PolicyVersion{Runs: 3, Files: "0123456789ab"}
	if got := (&doctor{status: control.Status{PolicyVersion: v}}).checkPolicyVersion(); len(got) != 1 || got[0].verdict != pass || got[0].detail != "3 (files 0123456789ab)" {
		t.Fatalf("%+v", got)
	}
	v.Local = []string{"+  coding:"}
	if got := (&doctor{status: control.Status{PolicyVersion: v}}).checkPolicyVersion(); len(got) != 1 || got[0].verdict != warn || !strings.Contains(got[0].detail, "on this gateway only") {
		t.Fatalf("%+v", got)
	}
}

func TestDoctorInAnAgentSessionNeverOffersTheOwnerToken(t *testing.T) {
	w := newWorld(t, worldOptions{})
	t.Setenv("VAKHTER_SESSION", "claude-1")
	t.Setenv("CLAUDECODE", "1")
	t.Setenv("VAKHTER_TOKEN", "")
	out, errOut, _ := w.g.vk("", "doctor", "--json")
	if errOut != "" {
		t.Logf("stderr: %s", errOut)
	}
	var rep struct {
		Checks []checkJSON `json:"checks"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	seen := 0
	for _, c := range rep.Checks {
		if strings.Contains(c.Fix, "VAKHTER_TOKEN") || strings.Contains(c.Fix, ".token") {
			t.Errorf("fix offers the owner token: %+v", c)
		}
		if strings.HasPrefix(c.Name, "VAKHTER_TOKEN is set") || strings.HasPrefix(c.Name, "token known") {
			seen++
			if c.Verdict == "fail" {
				t.Errorf("token check fails in an agent session: %+v", c)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("saw %d token checks:\n%s", seen, out)
	}
}

// Each part of the owner SSH agent that fails names its own fix, and says
// that an app that runs must start again.
func TestDoctorSaysWhyAppsDoNotGetTheOwnerSSHAgent(t *testing.T) {
	w := newWorld(t, worldOptions{})
	job := fmt.Sprintf("gui/%d/%s", os.Getuid(), install.SSHAgentLabel)

	useLaunchdEnv(t, "/private/tmp/com.apple.launchd.x/Listeners")
	out, err := w.doctor(t)
	if err == nil {
		t.Fatal("doctor passes while launchd gives apps another socket")
	}
	has(t, out, `✗ owner SSH agent for apps: launchd gives apps SSH_AUTH_SOCK="/private/tmp/com.apple.launchd.x/Listeners"`,
		"Next step (person): launchctl kickstart -k "+job+", then quit and start again each app that uses ssh")

	delete(w.sys.loaded, job)
	out, _ = w.doctor(t)
	has(t, out, "✗ owner SSH agent for apps: launchd does not run it in your session",
		fmt.Sprintf("Next step (person): launchctl bootstrap gui/%d '%s'", os.Getuid(), w.l.SSHAgentPlist))

	os.Remove(w.l.SSHAgentPlist)
	out, _ = w.doctor(t)
	has(t, out, "✗ owner SSH agent for apps: it is not installed, so apps cannot use your SSH keys", "Next step (sudo): sudo vakhter setup")
}
