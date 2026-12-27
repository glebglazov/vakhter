package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/proxy"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// fakeProc is one process of a fakeTree.
type fakeProc struct {
	parent, uid int
	env         []string
	envErr      error
}

// fakeTree is the kernel's view of the processes, by pid.
type fakeTree map[int]fakeProc

func (t fakeTree) get(pid int) (fakeProc, error) {
	p, ok := t[pid]
	if !ok {
		return fakeProc{}, errors.New("no such process")
	}
	return p, nil
}

func (t fakeTree) Parent(pid int) (int, error) { p, err := t.get(pid); return p.parent, err }
func (t fakeTree) UID(pid int) (int, error)    { p, err := t.get(pid); return p.uid, err }
func (t fakeTree) Env(pid int) ([]string, error) {
	p, err := t.get(pid)
	if err != nil {
		return nil, err
	}
	return p.env, p.envErr
}

// syncLog is a log that the agent's goroutines write at the same time.
type syncLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// sshGateway is a tool gateway that holds one SSH key and signs with it for
// any token. It records the token of each request.
type sshGateway struct {
	addr   string
	key    ssh.Signer
	mu     sync.Mutex
	tokens []string
}

func startSSHGateway(t *testing.T) *sshGateway {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	g := &sshGateway{key: signer}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.tokens = append(g.tokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		g.mu.Unlock()
		switch r.URL.Path {
		case proxy.SSHKeysPath:
			json.NewEncoder(w).Encode(proxy.SSHKeyList{Keys: []proxy.SSHListedKey{{Blob: signer.PublicKey().Marshal(), Comment: "ssh/login"}}})
		case proxy.SSHSignPath:
			var req proxy.SSHSignRequest
			json.NewDecoder(r.Body).Decode(&req)
			sig, err := signer.Sign(nil, req.Data)
			if err != nil {
				http.Error(w, "vakhter: "+err.Error(), http.StatusInternalServerError)
				return
			}
			json.NewEncoder(w).Encode(proxy.SSHSignAnswer{Signature: ssh.Marshal(sig)})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	g.addr = strings.TrimPrefix(srv.URL, "http://")
	return g
}

func (g *sshGateway) seen() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.tokens...)
}

// ownerRig is an owner SSH agent on a socket, with the fake tree as the
// kernel and peer as the process that each connection comes from.
type ownerRig struct {
	sock, tokenFile string
	gw              *sshGateway
	log             *syncLog
}

const (
	ownerUID   = 501
	ownerToken = "vkt_owner-token"
)

func startOwnerAgent(t *testing.T, tree fakeTree, peer control.Peer) *ownerRig {
	t.Helper()
	// A short folder: a socket path has a limit of about 100 bytes.
	dir, err := os.MkdirTemp("", "vkoa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	r := &ownerRig{sock: filepath.Join(dir, "a", "agent.sock"), tokenFile: filepath.Join(dir, "gleb.token"), gw: startSSHGateway(t), log: &syncLog{}}
	if err := os.WriteFile(r.tokenFile, []byte(ownerToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := listenOwnerSocket(r.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	a := &ownerAgent{gateway: r.gw.addr, tokenFile: r.tokenFile, uid: ownerUID, procs: tree,
		peer: func(*net.UnixConn) (control.Peer, error) { return peer, nil }, log: r.log}
	go a.serve(ln)
	return r
}

// list connects as the peer and asks for the keys, as ssh-add -l does.
func (r *ownerRig) list(t *testing.T) ([]*agent.Key, error) {
	t.Helper()
	conn, err := net.Dial("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	return agent.NewClient(conn).List()
}

func (r *ownerRig) noToken(t *testing.T) {
	t.Helper()
	if strings.Contains(r.log.String(), ownerToken) {
		t.Fatalf("the log holds the token: %s", r.log)
	}
}

// app is Muxify.app, which launchd started, and its child /usr/bin/ssh. macOS
// gives no environment for ssh, a program of the system.
var app = fakeTree{
	100: {parent: 50, uid: ownerUID},
	50:  {parent: 1, uid: ownerUID, env: []string{"HOME=/Users/gleb", "__CFBundleIdentifier=dev.muxify"}},
}

func TestOwnerAgentServesAnAppThatNoAgentStartedWithTheOwnersToken(t *testing.T) {
	r := startOwnerAgent(t, app, control.Peer{UID: ownerUID, PID: 100})
	keys, err := r.list(t)
	if err != nil || len(keys) != 1 {
		t.Fatalf("list = %v, %v; want the one key (log: %s)", keys, err, r.log)
	}
	conn, err := net.Dial("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	data := []byte("data to sign")
	sig, err := agent.NewClient(conn).Sign(r.gw.key.PublicKey(), data)
	if err != nil {
		t.Fatalf("sign: %v (log: %s)", err, r.log)
	}
	if err := r.gw.key.PublicKey().Verify(data, sig); err != nil {
		t.Fatalf("the signature is not the gateway's: %v", err)
	}
	seen := r.gw.seen()
	if len(seen) != 2 || seen[0] != ownerToken || seen[1] != ownerToken {
		t.Fatalf("the gateway got the tokens %q, want the owner's token twice", seen)
	}
	if r.log.String() != "" {
		t.Fatalf("an app that is served is logged: %s", r.log)
	}
}

func TestOwnerAgentRefusesAProcessThatAnAgentSessionStarted(t *testing.T) {
	for name, env := range map[string][]string{
		"agent shim":  {"VAKHTER_SESSION=claude-1"},
		"Claude Code": {"CLAUDECODE=1"},
	} {
		t.Run(name, func(t *testing.T) {
			// ssh <- zsh <- the harness <- tmux <- Muxify.app; ssh and zsh
			// are programs of the system, whose environment macOS hides.
			tree := fakeTree{
				100: {parent: 90, uid: ownerUID},
				90:  {parent: 60, uid: ownerUID},
				60:  {parent: 55, uid: ownerUID, env: append([]string{"HOME=/Users/gleb"}, env...)},
				55:  {parent: 50, uid: ownerUID, env: []string{"HOME=/Users/gleb"}},
				50:  {parent: 1, uid: ownerUID, env: []string{"HOME=/Users/gleb"}},
			}
			r := startOwnerAgent(t, tree, control.Peer{UID: ownerUID, PID: 100})
			if keys, err := r.list(t); err == nil {
				t.Fatalf("an agent's process got the owner's keys: %v", keys)
			}
			if got := r.log.String(); !strings.Contains(got, "refused pid 100: pid 60 is an agent process") {
				t.Fatalf("log %q", got)
			}
			if seen := r.gw.seen(); len(seen) != 0 {
				t.Fatalf("the gateway got a request: %q", seen)
			}
			r.noToken(t)
		})
	}
}

func TestOwnerAgentRefusesAProcessOfAnotherUser(t *testing.T) {
	tree := fakeTree{100: {parent: 1, uid: 502, env: []string{"HOME=/Users/other"}}}
	r := startOwnerAgent(t, tree, control.Peer{UID: 502, PID: 100})
	if _, err := r.list(t); err == nil {
		t.Fatal("another user got the owner's keys")
	}
	if got := r.log.String(); !strings.Contains(got, "refused pid 100: it runs as uid 502, not as the owner") {
		t.Fatalf("log %q", got)
	}
	if len(r.gw.seen()) != 0 {
		t.Fatal("the gateway got a request")
	}
}

func TestOwnerAgentRefusesWhenItCannotReadTheEnvironmentOfAParent(t *testing.T) {
	tree := fakeTree{
		100: {parent: 60, uid: ownerUID},
		60:  {parent: 1, uid: ownerUID, envErr: errors.New("the kernel does not give it")},
	}
	r := startOwnerAgent(t, tree, control.Peer{UID: ownerUID, PID: 100})
	if _, err := r.list(t); err == nil {
		t.Fatal("a peer with a parent that cannot be read got the keys")
	}
	if got := r.log.String(); !strings.Contains(got, "refused pid 100: cannot read the environment of pid 60") {
		t.Fatalf("log %q", got)
	}
	if len(r.gw.seen()) != 0 {
		t.Fatal("the gateway got a request")
	}
}

// Terminal starts each shell through login, which runs as root: the owner
// cannot read it, and the check goes on above it.
func TestOwnerAgentLooksAboveAParentOfAnotherUser(t *testing.T) {
	login := func(above []string) fakeTree {
		return fakeTree{
			100: {parent: 80, uid: ownerUID},
			80:  {parent: 70, uid: 0, envErr: errors.New("not allowed")},
			70:  {parent: 1, uid: ownerUID, env: above},
		}
	}
	r := startOwnerAgent(t, login([]string{"HOME=/Users/gleb"}), control.Peer{UID: ownerUID, PID: 100})
	if _, err := r.list(t); err != nil {
		t.Fatalf("a shell of Terminal is refused: %v (log: %s)", err, r.log)
	}
	r = startOwnerAgent(t, login([]string{"VAKHTER_SESSION=claude-1"}), control.Peer{UID: ownerUID, PID: 100})
	if _, err := r.list(t); err == nil || !strings.Contains(r.log.String(), "pid 70 is an agent process") {
		t.Fatalf("an agent above a root process got the keys: %v (log: %s)", err, r.log)
	}
}

func TestOwnerAgentUsesTheTokenFileAsItIsAtEachConnection(t *testing.T) {
	r := startOwnerAgent(t, app, control.Peer{UID: ownerUID, PID: 100})
	if _, err := r.list(t); err != nil {
		t.Fatal(err)
	}
	// vakhter token issue --as gleb writes a new token in place of the old.
	if err := os.WriteFile(r.tokenFile, []byte("vkt_new-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.list(t); err != nil {
		t.Fatal(err)
	}
	if seen := r.gw.seen(); len(seen) != 2 || seen[0] != ownerToken || seen[1] != "vkt_new-token" {
		t.Fatalf("the gateway got the tokens %q, want the old one, then the new one", seen)
	}
	os.Remove(r.tokenFile)
	if _, err := r.list(t); err == nil {
		t.Fatal("a connection with no token file is served")
	}
	if got := r.log.String(); !strings.Contains(got, "refused pid 100: cannot read the token file") {
		t.Fatalf("log %q", got)
	}
}

// The command replaces the socket of a run that crashed, keeps the socket and
// its folder for the owner alone, and tells launchd the socket.
func TestOwnerAgentReplacesAStaleSocketAndTellsLaunchd(t *testing.T) {
	dir, err := os.MkdirTemp("", "vkoa")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "ssh-agent", "agent.sock")
	os.MkdirAll(filepath.Dir(sock), 0o755)
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close() // a crash leaves the file and nothing listens

	var mu sync.Mutex
	set := map[string]string{}
	old := setLaunchdEnv
	setLaunchdEnv = func(name, value string) error {
		mu.Lock()
		defer mu.Unlock()
		set[name] = value
		return nil
	}
	t.Cleanup(func() { setLaunchdEnv = old })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out, errOut := &syncLog{}, &syncLog{}
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"ssh-agent", "--listen", sock, "--token-file", filepath.Join(dir, "gleb.token"), "--launchd-setenv"}, &cli{out: out, errOut: errOut})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "SSH_AUTH_SOCK=") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := out.String(); got != "SSH_AUTH_SOCK="+sock+"\n" {
		t.Fatalf("stdout %q (stderr %q)", got, errOut)
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket: %v %v; want mode 0600", fi, err)
	}
	if fi, _ := os.Stat(filepath.Dir(sock)); fi.Mode().Perm() != 0o700 {
		t.Fatalf("socket folder mode %v, want 0700", fi.Mode())
	}
	mu.Lock()
	if set["SSH_AUTH_SOCK"] != sock {
		t.Errorf("launchd got %v, want SSH_AUTH_SOCK=%s", set, sock)
	}
	mu.Unlock()

	// A second agent does not take the socket of one that runs.
	if err := run(context.Background(), []string{"ssh-agent", "--listen", sock, "--token-file", "x"}, &cli{out: &syncLog{}, errOut: &syncLog{}}); err == nil || !strings.Contains(err.Error(), "another SSH agent serves") {
		t.Fatalf("second agent: %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("the socket stays after a clean stop: %v", err)
	}
}

func TestOwnerAgentOfAnotherUserExitsAtOnce(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "agent.sock")
	err := run(context.Background(), []string{"ssh-agent", "--listen", sock, "--token-file", "x", "--only-uid", "99999"}, &cli{out: &syncLog{}, errOut: &syncLog{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("another user's agent made the socket: %v", err)
	}
}

func TestSetupLoadsTheOwnerSSHAgentAndUninstallRemovesIt(t *testing.T) {
	f, _, l := useMac(t)
	owner := useOwner(t)
	state := &gatewayState{approvePg: true, humans: []string{"gleb"}}
	g := startFakeGateway(t, state.answer)
	out, errOut, err := runSetup(t, g, "2\ny\n")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	label := fmt.Sprintf("gui/%d/%s", owner.uid, install.SSHAgentLabel)
	if !f.loaded[label] || !strings.Contains(out, "+ owner SSH agent running in your session") {
		t.Fatalf("the owner SSH agent is not loaded: %v\n%s", f.loaded, out)
	}
	plist, err := os.ReadFile(filepath.Join(l.Root, l.SSHAgentPlist))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<string>" + l.Binary + "</string>",
		"<string>" + install.OwnerAgentSocket(owner.home) + "</string>",
		"<string>" + filepath.Join(owner.dataDir(), "gleb.token") + "</string>",
		fmt.Sprintf("<string>%d</string>", owner.uid),
	} {
		if !strings.Contains(string(plist), want) {
			t.Errorf("plist lacks %s:\n%s", want, plist)
		}
	}

	if err := run(context.Background(), []string{"uninstall"}, &cli{out: &syncLog{}, errOut: &syncLog{}}); err != nil {
		t.Fatal(err)
	}
	if f.loaded[label] {
		t.Error("the owner SSH agent still runs after uninstall")
	}
	if _, err := os.Stat(filepath.Join(l.Root, l.SSHAgentPlist)); err == nil {
		t.Error("the plist stays after uninstall")
	}
}
