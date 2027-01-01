package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/secrets"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

const testPolicy = `
tools:
  github:
    hosts: [api.github.com]
    header: Authorization
    secrets:
      agent: op://Gateway/github-agent/token
      you: op://Gateway/github-you/token
callers:
  gleb:
    kind: human
    grants: {github/you: free}
  coding:
    kind: agent
    session_ttl: 12h
    grants: {github/agent: free}
`

type fakeKeychain struct {
	trusted, removed []string
	removeErr        error
	verifyErr        error // what Verify says: nil is trusted
}

func (k *fakeKeychain) Where() string { return "the login keychain" }
func (k *fakeKeychain) Fix(p string) string {
	return "security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db '" + p + "'"
}
func (k *fakeKeychain) Trust(p string) error  { k.trusted = append(k.trusted, p); return nil }
func (k *fakeKeychain) Verify(string) error   { return k.verifyErr }
func (k *fakeKeychain) Remove(s string) error { k.removed = append(k.removed, s); return k.removeErr }

// gateway is a serve that runs in the test with a state folder whose owner is
// this process, and its socket in a short temp folder.
type gateway struct {
	state, public, socket string
	stop                  func() error
}

func startGateway(t *testing.T, files map[string]string) *gateway {
	t.Helper()
	return startGatewayWith(t, files, func(context.Context, secrets.Location) (string, error) { return "s3cr3t", nil })
}

// startGatewayWith is startGateway with the resolver of its secrets and more
// flags of serve.
func startGatewayWith(t *testing.T, files map[string]string, resolve secrets.Resolver, extra ...string) *gateway {
	t.Helper()
	root, err := os.MkdirTemp("", "vk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	g := &gateway{state: filepath.Join(root, "state"), public: filepath.Join(root, "public"), socket: filepath.Join(root, "s")}
	os.MkdirAll(filepath.Join(g.state, "policy.d"), 0o700)
	os.MkdirAll(g.public, 0o755)
	os.WriteFile(filepath.Join(g.state, "owner"), []byte(strconv.Itoa(os.Getuid())), 0o600)
	for name, body := range files {
		os.WriteFile(filepath.Join(g.state, "policy.d", name), []byte(body), 0o600)
	}
	t.Setenv("VAKHTER_SOCKET", g.socket)
	ctx, cancel := context.WithCancel(context.Background())
	out := &syncBuf{}
	done := make(chan error, 1)
	go func() {
		c := &cli{out: out, errOut: out, in: strings.NewReader(""), resolve: resolve}
		done <- run(ctx, append([]string{"serve", "--state", g.state, "--public", g.public, "--socket", g.socket, "--listen", "127.0.0.1:0"}, extra...), c)
	}()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), "listening on"); time.Sleep(10 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("serve stopped: %v %s", err, out.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve did not start: %q", out.String())
		}
	}
	var once sync.Once
	var stopErr error
	g.stop = func() error {
		once.Do(func() { cancel(); stopErr = <-done })
		return stopErr
	}
	t.Cleanup(func() { g.stop() })
	return g
}

// vk runs one client command against the gateway.
func (g *gateway) vk(stdin string, args ...string) (stdout, stderr string, err error) {
	var out, errOut bytes.Buffer
	c := &cli{out: &out, errOut: &errOut, in: strings.NewReader(stdin)}
	err = run(context.Background(), args, c)
	return out.String(), errOut.String(), err
}

func useKeychain(t *testing.T, k keychain) {
	old := userKeychain
	userKeychain = k
	t.Cleanup(func() { userKeychain = old })
}

func TestServeAnswersTheSocketAndStatusSaysWhatRuns(t *testing.T) {
	g := startGateway(t, map[string]string{"all.yaml": testPolicy})
	out, _, err := g.vk("", "status")
	if err != nil || !strings.Contains(out, "accepted proofs: passkey") || !strings.Contains(out, "approval page: not running") {
		t.Fatalf("%q %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(g.public, "ca.pem")); err != nil {
		t.Fatalf("no ca.pem in the public folder: %v", err)
	}
	if err := g.stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(g.socket); err == nil {
		t.Fatal("the socket stays after serve stops")
	}
}

func TestAgentTokenNeedsNoProofAndIsListedAndRevoked(t *testing.T) {
	g := startGateway(t, map[string]string{"all.yaml": testPolicy})
	token, stderr, err := g.vk("", "token", "issue", "--as", "coding")
	token = strings.TrimSpace(token)
	if err != nil || !strings.HasPrefix(token, "vkt_") || stderr != "" {
		t.Fatalf("%q %q %v", token, stderr, err)
	}
	list, _, err := g.vk("", "token", "list")
	if err != nil || !strings.Contains(list, "coding") || strings.Contains(list, token) {
		t.Fatalf("%q %v", list, err)
	}
	id := strings.Fields(list)[0]
	if out, _, err := g.vk("", "token", "revoke", id); err != nil || !strings.Contains(out, "revoked "+id) {
		t.Fatalf("%q %v", out, err)
	}
	if list, _, _ := g.vk("", "token", "list"); strings.Contains(list, "coding") {
		t.Fatalf("still listed: %q", list)
	}
}

func TestTokenCommandsCheckTheirFlags(t *testing.T) {
	g := startGateway(t, map[string]string{"all.yaml": testPolicy})
	for name, args := range map[string][]string{
		"issue without --as":     {"token", "issue"},
		"negative ttl":           {"token", "issue", "--as", "coding", "--ttl", "-1h"},
		"revoke with nothing":    {"token", "revoke"},
		"revoke with a name arg": {"token", "revoke", "coding"},
		"revoke both":            {"token", "revoke", "--as", "coding", "deadbeef"},
		"unknown command":        {"token", "frob"},
	} {
		if _, _, err := g.vk("", args...); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, _, err := run0(t, "serve", "--state", t.TempDir(), "--public", t.TempDir(), "--listen", "0.0.0.0:7841"); err == nil {
		t.Error("serve accepted a non loopback address")
	}
	if _, _, err := run0(t, "serve", "--approve-name", "x"); err == nil {
		t.Error("serve without --state")
	}
}

func run0(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := run(context.Background(), args, &cli{out: &out, errOut: &errOut, in: strings.NewReader("")})
	return out.String(), errOut.String(), err
}

func TestPolicyShowPrintsThePolicyWithFilesAndWhatEachHostGets(t *testing.T) {
	g := startGateway(t, map[string]string{"all.yaml": testPolicy + "  ops:\n    kind: human\n    grants: {github/you: free, github/agent: free}\n  other:\n    kind: human\n"})
	out, _, err := g.vk("", "policy", "show")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"github (all.yaml)", "hosts: api.github.com", "agent: op://Gateway/github-agent/token", "coding (all.yaml)", "session_ttl: 12h0m0s"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	show := func(who string) (string, error) {
		out, _, err := g.vk("", "policy", "show", "--as", who)
		return out, err
	}
	if got, err := show("coding"); err != nil || got != "api.github.com: gateway token in Authorization → github/agent\nother hosts: blind tunnel\n" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := show("ops"); err != nil || !strings.Contains(got, "github/<pick>, pick #agent or #you") {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := show("other"); err != nil || !strings.Contains(got, "403, no grant") {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := show("nobody"); err == nil || !strings.Contains(err.Error(), "no caller") {
		t.Fatalf("err = %v", err)
	}
}

func TestPolicyStageAppliesARemovalOnlyWhenTheOwnerAsks(t *testing.T) {
	g := startGateway(t, map[string]string{"all.yaml": testPolicy})
	dir := t.TempDir()
	smaller := strings.Replace(testPolicy, "  coding:\n    kind: agent\n    session_ttl: 12h\n    grants: {github/agent: free}\n", "", 1)
	os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(smaller), 0o600)
	if out, _, err := g.vk("", "policy", "stage", dir); err != nil || !strings.Contains(out, "waiting:\n") {
		t.Fatalf("%q %v", out, err)
	}
	if shown, _, _ := g.vk("", "policy", "show"); !strings.Contains(shown, "coding") {
		t.Fatalf("a removal applied before the approval:\n%s", shown)
	}
	out, _, err := g.vk("", "policy", "stage", "--removals-now", dir)
	if err != nil || !strings.Contains(out, "applied on this gateway only:\n") || !strings.Contains(out, "these files run: nothing waits") {
		t.Fatalf("%q %v", out, err)
	}
	if shown, _, _ := g.vk("", "policy", "show"); strings.Contains(shown, "coding") {
		t.Fatalf("coding still runs:\n%s", shown)
	}
	if _, _, err := g.vk("", "token", "issue", "--as", "coding"); err == nil {
		t.Fatal("a token for a removed caller")
	}
}

func TestPolicyStageSaysWhatWaitsForApproval(t *testing.T) {
	g := startGateway(t, map[string]string{"all.yaml": testPolicy})
	dir := t.TempDir()
	more := strings.Replace(testPolicy, "hosts: [api.github.com]", "hosts: [api.github.com, uploads.github.com]", 1)
	os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(more), 0o600)
	out, _, err := g.vk("", "policy", "stage", dir)
	if err != nil || !strings.Contains(out, "waiting:\n--- a/all.yaml\n+++ b/all.yaml\n") || !strings.Contains(out, "\n+      - uploads.github.com\n") || !strings.Contains(out, "vakhter policy approve") {
		t.Fatalf("%q %v", out, err)
	}
	if shown, _, _ := g.vk("", "policy", "show"); !strings.Contains(shown, "waiting for approval:\n--- a/all.yaml\n") {
		t.Fatalf("%s", shown)
	}
}

func TestPolicyStageSaysThatAChangeOfTheTextOnlyChangesNoRight(t *testing.T) {
	g := startGateway(t, map[string]string{"all.yaml": testPolicy})
	const line = "this change gives and takes no right: only the text of the files changes\nwaiting:\n--- a/all.yaml\n"
	dir := t.TempDir()
	stage := func(text string) string {
		os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(text), 0o600)
		out, _, err := g.vk("", "policy", "stage", dir)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := stage(testPolicy + "# a comment\n"); !strings.HasPrefix(out, line) {
		t.Fatalf("a comment:\n%s", out)
	}
	if out := stage(strings.Replace(testPolicy, "github/agent: free", "github/agent: 15m", 1)); strings.Contains(out, "no right") {
		t.Fatalf("a mark:\n%s", out)
	}
}

func TestTheSudoFlagIsGone(t *testing.T) {
	g := startGateway(t, map[string]string{"all.yaml": testPolicy})
	if _, _, err := g.vk("", "token", "issue", "--as", "gleb", "--sudo"); err == nil || !strings.Contains(err.Error(), "flag provided but not defined: -sudo") {
		t.Fatalf("err = %v", err)
	}
}

func TestSourceSetIsForRootAndTheOwnerGetsRefused(t *testing.T) {
	g := startGateway(t, map[string]string{"all.yaml": testPolicy})
	if _, _, err := g.vk("zero\n", "source", "set", "main"); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("err = %v", err)
	}
}

func TestFlagsMayComeAfterTheNameOfASource(t *testing.T) {
	g := startGateway(t, map[string]string{"all.yaml": testPolicy})
	_, _, err := g.vk("zero\n", "source", "set", "main", "--socket", g.socket)
	if err == nil || strings.Contains(err.Error(), "give the name") || !strings.Contains(err.Error(), "root") {
		t.Fatalf("a flag after the name must reach the gateway, err = %v", err)
	}
}

func TestRenewedCAIsTrustedAndTheOldOneRemoved(t *testing.T) {
	k := &fakeKeychain{}
	useKeychain(t, k)
	var out bytes.Buffer
	c := &cli{out: &out}
	res := control.CARenewResult{CertPath: "/p/ca.pem", NewSHA1: "NEW", OldSHA1: "OLD", OldKept: "/k/old-ca"}
	if err := c.trustRenewed(res); err != nil || !strings.Contains(out.String(), "old CA removed from the login keychain") {
		t.Fatalf("%q %v", out.String(), err)
	}
	if !slices.Equal(k.trusted, []string{"/p/ca.pem"}) || !slices.Equal(k.removed, []string{"OLD"}) {
		t.Fatalf("%+v", k)
	}
}

func TestCATrustTrustsTheWaitingCABeforeTheGatewayUsesIt(t *testing.T) {
	k := &fakeKeychain{}
	useKeychain(t, k)
	next := &control.NextCA{CertPath: "/p/next-ca/ca.pem", SHA1: "NEW", Hosts: []string{"uploads.github.com"}}
	g := startFakeGateway(t, func(req control.Request) []control.Reply {
		if req.Op == "status" {
			return []control.Reply{result(control.Status{NextCA: next})}
		}
		if !slices.Equal(k.trusted, []string{next.CertPath}) || string(req.Args) != `{"sha1":"NEW"}` {
			t.Errorf("%s %s with the trust %v", req.Op, req.Args, k.trusted)
		}
		next = nil
		return []control.Reply{result(control.CARenewResult{CertPath: "/p/ca.pem", NewSHA1: "NEW", OldSHA1: "OLD", OldKept: "/k/old-ca"})}
	})
	trust := func() string {
		var out bytes.Buffer
		if err := run(context.Background(), []string{"ca", "trust", "--socket", g.socket}, &cli{out: &out, errOut: &out}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if out := trust(); !slices.Equal(k.removed, []string{"OLD"}) || !strings.Contains(out, "old CA removed") {
		t.Errorf("%s", out)
	}
	if out := trust(); !strings.Contains(out, "no gateway CA waits") || len(k.trusted) != 1 {
		t.Errorf("%s", out)
	}
}

func TestCATrustTrustsARootOnlyWhenTheDeviceShowsItsCode(t *testing.T) {
	k := &fakeKeychain{}
	useKeychain(t, k)
	st := control.Status{CASHA1: "OWN", Roots: []control.RootStatus{
		{Name: "iPhone", SHA1: "A", Code: "0123456789abcdef", Cert: []byte("a"), State: control.RootWaits},
		{Name: "old iPad", SHA1: "B", Code: "ffff", Cert: []byte("b"), State: control.RootGone},
	}}
	var asked []string
	g := startFakeGateway(t, func(req control.Request) []control.Reply {
		if req.Op == "status" {
			return []control.Reply{result(st)}
		}
		asked = append(asked, req.Op+" "+string(req.Args))
		if strings.Contains(string(req.Args), "trusted") {
			if len(k.trusted) != 1 {
				t.Error("the gateway uses the root before the keychain trusts it")
			}
			st.Roots, st.CABy, st.CASHA1 = []control.RootStatus{{Name: "iPhone", SHA1: "A", Code: "0123456789abcdef", Cert: []byte("a"), State: control.RootTrusted}}, "iPhone", "NEW"
		}
		return []control.Reply{result(struct{}{})}
	})
	trust := func(answer string) (string, error) {
		var out bytes.Buffer
		err := run(context.Background(), []string{"ca", "trust", "--socket", g.socket}, &cli{in: strings.NewReader(answer), out: &out, errOut: &out})
		return out.String(), err
	}
	if out, err := trust("n\n"); err == nil || !strings.Contains(out, "0123 4567 89ab cdef") || len(k.trusted) != 0 || !slices.Equal(asked, []string{`ca.roots {"removed":"B"}`}) {
		t.Fatalf("%q %v %v %v", out, err, k.trusted, asked)
	}
	asked, k.removed = nil, nil
	out, err := trust("y\n")
	if err != nil || !slices.Equal(asked, []string{`ca.roots {"trusted":"A"}`, `ca.roots {"removed":"B"}`}) || !slices.Equal(k.removed, []string{"B"}) || !strings.Contains(out, "restart each program") {
		t.Fatalf("%q %v %v %v", out, err, asked, k.removed)
	}
	if out, err := trust(""); err != nil || !strings.Contains(out, "no gateway CA waits") || len(k.trusted) != 1 {
		t.Fatalf("%q %v", out, err)
	}
}

func TestANoToOneDeviceStillAsksAboutTheNext(t *testing.T) {
	k := &fakeKeychain{}
	useKeychain(t, k)
	st := control.Status{CASHA1: "OWN", Roots: []control.RootStatus{
		{Name: "iPad", SHA1: "A", Code: "aaaa", Cert: []byte("a"), State: control.RootWaits},
		{Name: "iPhone", SHA1: "B", Code: "bbbb", Cert: []byte("b"), State: control.RootWaits},
	}}
	var asked []string
	g := startFakeGateway(t, func(req control.Request) []control.Reply {
		if req.Op == "status" {
			return []control.Reply{result(st)}
		}
		asked = append(asked, req.Op+" "+string(req.Args))
		st.CABy, st.CASHA1 = "iPhone", "NEW"
		return []control.Reply{result(struct{}{})}
	})
	var out bytes.Buffer
	err := run(context.Background(), []string{"ca", "trust", "--socket", g.socket}, &cli{in: strings.NewReader("n\ny\n"), out: &out, errOut: &out})
	if err == nil || !strings.Contains(err.Error(), "iPad") || strings.Contains(err.Error(), "iPhone") {
		t.Errorf("the error must name only the device that got a no: %v", err)
	}
	if !slices.Equal(asked, []string{`ca.roots {"trusted":"B"}`}) || len(k.trusted) != 1 {
		t.Errorf("%v %v", asked, k.trusted)
	}
	if !strings.Contains(out.String(), "the gateway CA that iPhone signed runs now") {
		t.Errorf("%s", out.String())
	}
}

func TestRunGivesProgramsTheRootsOnceThereIsOne(t *testing.T) {
	dir := t.TempDir()
	if got := trustFile(dir); got != filepath.Join(dir, "ca.pem") {
		t.Errorf("%s", got)
	}
	os.WriteFile(filepath.Join(dir, "trust.pem"), []byte("CA"), 0o600)
	if got := trustFile(dir); got != filepath.Join(dir, "trust.pem") {
		t.Errorf("%s", got)
	}
}

func TestACAThatWaitsIsLeftToCATrust(t *testing.T) {
	k := &fakeKeychain{}
	useKeychain(t, k)
	var out bytes.Buffer
	if err := (&cli{out: &out}).trustRenewed(control.CARenewResult{CertPath: "/p/next-ca/ca.pem", NewSHA1: "NEW", Waits: true}); err != nil || len(k.trusted) != 0 || !strings.Contains(out.String(), "vakhter ca trust") {
		t.Fatalf("%q %v %+v", out.String(), err, k)
	}
}

func TestRenewSaysHowToRemoveTheOldCAWhenTheKeychainFails(t *testing.T) {
	useKeychain(t, &fakeKeychain{removeErr: errors.New("not found")})
	var out bytes.Buffer
	c := &cli{out: &out}
	if err := c.trustRenewed(control.CARenewResult{CertPath: "/p/ca.pem", NewSHA1: "NEW", OldSHA1: "OLD"}); err != nil || !strings.Contains(out.String(), "security delete-certificate -Z OLD") {
		t.Fatalf("%q %v", out.String(), err)
	}
	out.Reset()
	if err := c.trustRenewed(control.CARenewResult{CertPath: "/p/ca.pem", NewSHA1: "NEW"}); err != nil || strings.Contains(out.String(), "old CA") {
		t.Fatalf("first renew: %q %v", out.String(), err)
	}
}

// A program that vakhter run started read the old CA when it started, and Node
// keeps it in memory, so it fails TLS to the gateway until it restarts.
func TestRenewSaysToRestartTheProgramsThatHoldTheOldCA(t *testing.T) {
	for name, k := range map[string]*fakeKeychain{"removed": {}, "keychain fails": {removeErr: errors.New("not found")}} {
		useKeychain(t, k)
		var out bytes.Buffer
		c := &cli{out: &out}
		if err := c.trustRenewed(control.CARenewResult{CertPath: "/p/ca.pem", NewSHA1: "NEW", OldSHA1: "OLD"}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "restart each program that vakhter run started") || !strings.Contains(out.String(), "such as each agent session") {
			t.Errorf("%s: %q", name, out.String())
		}
	}
	useKeychain(t, &fakeKeychain{})
	var out bytes.Buffer
	c := &cli{out: &out}
	if err := c.trustRenewed(control.CARenewResult{CertPath: "/p/ca.pem", NewSHA1: "NEW"}); err != nil || strings.Contains(out.String(), "restart") {
		t.Fatalf("first CA: %q %v", out.String(), err)
	}
}

func TestRunFillsTheEnvAndExecsTheCommand(t *testing.T) {
	t.Setenv("CLAUDECODE", "")
	home, public := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(public, "ca.pem"), []byte("CA\n"), 0o600)
	roots := filepath.Join(t.TempDir(), "roots.pem")
	os.WriteFile(roots, []byte("ROOTS\n"), 0o600)
	t.Setenv("SSL_CERT_FILE", roots)
	t.Setenv("VAKHTER_TOKEN", "vkt_abc")
	t.Setenv("NR_KEY", "vakhter://newrelic#prod")

	var gotPath string
	var gotArgv, gotEnv []string
	execCommand = func(path string, argv, env []string) error {
		gotPath, gotArgv, gotEnv = path, argv, env
		return nil
	}
	t.Cleanup(func() { execCommand = syscall.Exec })
	t.Setenv("SSH_AUTH_SOCK", "/own/agent.sock")
	fakeSSHAgent(t, "/tmp/vakhter-ssh-1/agent.sock")

	if _, _, err := run0(t, "run", "--home", home, "--public", public, "--", "env", "-0"); err != nil {
		t.Fatal(err)
	}
	if filepath.Base(gotPath) != "env" || !slices.Equal(gotArgv, []string{"env", "-0"}) {
		t.Fatalf("exec %q %q", gotPath, gotArgv)
	}
	for _, want := range []string{"NR_KEY=vkt_abc#prod", "HTTPS_PROXY=http://127.0.0.1:7841", "NODE_EXTRA_CA_CERTS=" + filepath.Join(public, "ca.pem"), "SSL_CERT_FILE=" + filepath.Join(home, "ca-bundle.pem"), "SSH_AUTH_SOCK=/tmp/vakhter-ssh-1/agent.sock"} {
		if !slices.Contains(gotEnv, want) {
			t.Errorf("env lacks %q", want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(home, "ca-bundle.pem")); string(b) != "ROOTS\nCA\n" {
		t.Fatalf("bundle %q", b)
	}
}

// TestRunKeepsTheOwnSSHAgentOfACallerWithNoSSHKey: with no key at the
// gateway, run starts no agent and leaves SSH_AUTH_SOCK as it is.
func TestRunKeepsTheOwnSSHAgentOfACallerWithNoSSHKey(t *testing.T) {
	t.Setenv("CLAUDECODE", "")
	home, public := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(public, "ca.pem"), []byte("CA\n"), 0o600)
	t.Setenv("VAKHTER_TOKEN", "vkt_abc")
	t.Setenv("SSH_AUTH_SOCK", "/own/agent.sock")
	var gotEnv []string
	execCommand = func(_ string, _, env []string) error { gotEnv = env; return nil }
	t.Cleanup(func() { execCommand = syscall.Exec })
	fakeSSHAgent(t, "")
	if _, _, err := run0(t, "run", "--home", home, "--public", public, "--", "env"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(gotEnv, "SSH_AUTH_SOCK=/own/agent.sock") {
		t.Fatalf("env lacks the own SSH_AUTH_SOCK")
	}
}

// fakeSSHAgent makes run start no SSH agent and ask no gateway: it gives sock.
func fakeSSHAgent(t *testing.T, sock string) {
	t.Helper()
	old := startSSHAgent
	startSSHAgent = func(context.Context, string, []string) (string, error) { return sock, nil }
	t.Cleanup(func() { startSSHAgent = old })
}

func TestRunRefusals(t *testing.T) {
	t.Setenv("CLAUDECODE", "")
	home, public := t.TempDir(), t.TempDir()
	t.Setenv("VAKHTER_TOKEN", "")
	t.Setenv("NR_KEY", "vakhter://newrelic")
	execCommand = func(string, []string, []string) error { t.Fatal("exec called"); return nil }
	t.Cleanup(func() { execCommand = syscall.Exec })
	fakeSSHAgent(t, "")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no token":   {[]string{"run", "--home", home, "--public", public, "--", "env"}, "VAKHTER_TOKEN is not set"},
		"no command": {[]string{"run", "--home", home, "--public", public}, "usage"},
	} {
		if _, _, err := run0(t, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	t.Setenv("VAKHTER_TOKEN", "vkt_abc")
	t.Setenv("SSL_CERT_FILE", os.DevNull)
	if _, _, err := run0(t, "run", "--home", home, "--public", public, "--", "env"); err == nil || !strings.Contains(err.Error(), "vakhter") {
		t.Errorf("no ca.pem: err = %v", err)
	}
}

func TestTheGatewayNameIsTheFirstLabelOfTheApprovalPageName(t *testing.T) {
	a, err := parseApprove(t.TempDir(), "macbook-tds-1.tail7b22fc.ts.net", "100.64.0.1:7843", "")
	if err != nil || a.gateway != "macbook-tds-1" {
		t.Fatalf("%q %v", a.gateway, err)
	}
	if a, _ := parseApprove(t.TempDir(), "", "", ""); a.gateway != "" {
		t.Fatalf("a gateway with no approval page has the name %q", a.gateway)
	}
}

func TestThePasskeyAddressIsTheNameOrASuffixOfItAndTheOriginStaysThePage(t *testing.T) {
	const name, addr = "macbook-tds-1.tail7b22fc.ts.net", "100.64.0.1:7843"
	for rpID, want := range map[string]string{"": name, name: name, "tail7b22fc.ts.net": "tail7b22fc.ts.net"} {
		a, err := parseApprove(t.TempDir(), name, addr, rpID)
		if err != nil || a.party.ID != want || a.party.Origin != "https://"+name+":7843" {
			t.Errorf("--approve-rp-id %q: %+v %v", rpID, a.party, err)
		}
	}
	for _, rpID := range []string{"ail7b22fc.ts.net", "other.tail7b22fc.ts.net", "example.com", "TAIL7B22FC.TS.NET", ".ts.net", "ts.net."} {
		if _, err := parseApprove(t.TempDir(), name, addr, rpID); err == nil {
			t.Errorf("--approve-rp-id %q was accepted", rpID)
		}
	}
	if _, err := parseApprove(t.TempDir(), "", "", "tail7b22fc.ts.net"); err == nil {
		t.Error("--approve-rp-id with no approval page was accepted")
	}
}

// fakeIntents answers intent.register with id, or with err, and keeps what it got.
func fakeIntents(t *testing.T, id string, err error) *[]control.IntentArgs {
	t.Helper()
	var got []control.IntentArgs
	old := newIntentGateway
	newIntentGateway = func(string) func(context.Context, control.IntentArgs) (control.IntentResult, error) {
		return func(_ context.Context, a control.IntentArgs) (control.IntentResult, error) {
			got = append(got, a)
			return control.IntentResult{ID: id}, err
		}
	}
	t.Cleanup(func() { newIntentGateway = old })
	return &got
}

func runWithIntent(t *testing.T) (env []string, errOut string) {
	t.Helper()
	home, public := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(public, "ca.pem"), []byte("CA\n"), 0o600)
	t.Setenv("SSL_CERT_FILE", os.DevNull)
	t.Setenv("VAKHTER_TOKEN", "vkt_abc")
	t.Setenv("NR_KEY", "vakhter://newrelic#prod")
	execCommand = func(_ string, _, e []string) error { env = e; return nil }
	t.Cleanup(func() { execCommand = syscall.Exec })
	fakeSSHAgent(t, "")
	_, errOut, err := run0(t, "run", "--home", home, "--public", public, "--", "env", "-0")
	if err != nil {
		t.Fatal(err)
	}
	return env, errOut
}

func TestTheLabelComesFromTheVariableThenTheCommandThenNothing(t *testing.T) {
	for _, c := range []struct {
		name, want string
		environ    []string
	}{
		{"the variable wins", "mine", []string{"VAKHTER_LABEL=mine", "VAKHTER_LABEL_COMMAND=echo other"}},
		{"the first line of the command", "Fix: the login", []string{"VAKHTER_LABEL_COMMAND=printf '\\n Fix: the login \\nmore\\n'"}},
		{"a command that fails", "", []string{"VAKHTER_LABEL_COMMAND=echo half; exit 1"}},
		{"no token and no reason for the command", "[]", []string{"VAKHTER_LABEL_COMMAND=echo \"[$VAKHTER_TOKEN$VAKHTER_REASON]\"", "VAKHTER_TOKEN=vkt_abc", "VAKHTER_REASON=why"}},
		{"none", "", nil},
	} {
		if got := sessionLabel(context.Background(), c.environ); got != c.want {
			t.Errorf("%s: label = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestASlowLabelCommandDoesNotHoldTheCommand(t *testing.T) {
	start := time.Now()
	if got := sessionLabel(context.Background(), []string{"VAKHTER_LABEL_COMMAND=sleep 20 | cat; echo late"}); got != "" {
		t.Errorf("label = %q", got)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("it took %v", took)
	}
}

func TestRunSendsTheNewestLabelAndTheHarnessWithEachCommand(t *testing.T) {
	name := filepath.Join(t.TempDir(), "name")
	t.Setenv("VAKHTER_REASON", "count the errors")
	t.Setenv("VAKHTER_LABEL_COMMAND", "cat "+name)
	got := fakeIntents(t, "i12ab", nil)
	for _, label := range []string{"First title", "New title"} {
		os.WriteFile(name, []byte(label+"\n"), 0o600)
		runWithIntent(t)
		if last := (*got)[len(*got)-1]; last.Label != label {
			t.Errorf("label = %q, want %q", last.Label, label)
		}
	}
	for environ, want := range map[string]string{"CLAUDECODE=1": "claude", "CLAUDECODE=1 VAKHTER_SESSION=codex-1f": "", "": ""} {
		if h := sessionHarness(strings.Fields(environ)); h != want {
			t.Errorf("%q: harness = %q, want %q", environ, h, want)
		}
	}
}

func TestRunSendsTheReasonAndPutsTheIntentInEachToken(t *testing.T) {
	t.Setenv("VAKHTER_REASON", "count the errors")
	got := fakeIntents(t, "i12ab", nil)
	env, _ := runWithIntent(t)
	if len(*got) != 1 || !slices.Equal((*got)[0].Command, []string{"env", "-0"}) || (*got)[0].Reason != "count the errors" || (*got)[0].Parent || (*got)[0].Token != "vkt_abc" {
		t.Fatalf("gateway got %+v", *got)
	}
	for _, want := range []string{"NR_KEY=vkt_abc~i12ab#prod", "VAKHTER_INTENT=i12ab"} {
		if !slices.Contains(env, want) {
			t.Errorf("env lacks %q", want)
		}
	}
}

func TestRunGivesTheSSHAgentTheIntentOfItsOwnCommand(t *testing.T) {
	home, public := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(public, "ca.pem"), []byte("CA\n"), 0o600)
	t.Setenv("SSL_CERT_FILE", os.DevNull)
	t.Setenv("VAKHTER_TOKEN", "vkt_abc")
	t.Setenv("VAKHTER_INTENT", "outer")
	execCommand = func(string, []string, []string) error { return nil }
	t.Cleanup(func() { execCommand = syscall.Exec })
	fakeIntents(t, "i12ab", nil)
	fakeSSHAgent(t, "") // puts the real one back at the end
	var env []string
	startSSHAgent = func(_ context.Context, _ string, e []string) (string, error) { env = e; return "", nil }
	for reason, want := range map[string]string{"read the logs": "i12ab", "": ""} {
		t.Setenv("VAKHTER_REASON", reason)
		if _, _, err := run0(t, "run", "--home", home, "--public", public, "--", "ssh", "host"); err != nil {
			t.Fatal(err)
		}
		if got := envValue(env, "VAKHTER_INTENT"); got != want || envToken(env) != "vkt_abc" {
			t.Errorf("reason %q: the SSH agent got the intent %q, want %q", reason, got, want)
		}
	}
}

func TestRunGoesOnWhenTheIntentCannotBeRegistered(t *testing.T) {
	t.Setenv("VAKHTER_REASON", "count the errors")
	fakeIntents(t, "", errors.New("no socket"))
	env, _ := runWithIntent(t)
	if !slices.Contains(env, "NR_KEY=vkt_abc#prod") || slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "VAKHTER_INTENT=") }) {
		t.Fatal("the env has an intent that the gateway did not give")
	}
}

func TestRunWithNoReasonRegistersNothing(t *testing.T) {
	got := fakeIntents(t, "i12ab", nil)
	env, _ := runWithIntent(t)
	if len(*got) != 0 || !slices.Contains(env, "NR_KEY=vkt_abc#prod") {
		t.Fatalf("gateway got %+v, env %q", *got, env)
	}
}

func TestNoArgumentsPointsAtDoctorAndHelpListsTheCommands(t *testing.T) {
	out, _, err := run0(t)
	if err != nil || !strings.Contains(out, "vakhter doctor") {
		t.Fatalf("%q %v", out, err)
	}
	if out, _, err := run0(t, "help"); err != nil || !strings.Contains(out, "usage:") {
		t.Fatalf("%q %v", out, err)
	}
}
