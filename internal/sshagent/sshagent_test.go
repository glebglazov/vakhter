package sshagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/secrets"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// testKey is an ed25519 key from one seed byte: its signer, its public key as
// the policy writes it, and its private key as 1Password gives it.
func testKey(t *testing.T, seed byte) (ssh.Signer, string, string) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(append(make([]byte, 31), seed))
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// lines is a log that the agent's goroutines can write at the same time.
type lines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// rig is a gateway that holds two keys for gleb, and his agent on a socket:
// ssh/login logs in to the host "box" only, and ssh/signing signs in the git
// namespace only.
type rig struct {
	sock      string
	dir       string // for the files of the test
	login     ssh.Signer
	signing   ssh.Signer
	box       ssh.Signer // the host key of box
	other     ssh.Signer // the host key of a server that is not box
	privates  []string
	log       *lines
	auditPath string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{log: &lines{}}
	var loginPub, signingPub, boxPub, loginPriv, signingPriv string
	r.login, loginPub, loginPriv = testKey(t, 1)
	r.signing, signingPub, signingPriv = testKey(t, 2)
	r.box, boxPub, _ = testKey(t, 10)
	r.other, _, _ = testKey(t, 11)
	r.privates = []string{loginPriv, signingPriv}
	doc := `
tools:
  ssh:
    kind: ssh
    secrets:
      login:
        reference: op://Private/login/private_key
        public_key: ` + loginPub + `
        hosts: {box: ["` + boxPub + `"]}
      signing:
        reference: op://Private/signing/private_key
        public_key: ` + signingPub + `
        namespaces: [git]
callers:
  gleb: {kind: human, grants: {ssh/login: free, ssh/signing: free}}
`
	pol, err := policy.LoadFiles(map[string][]byte{"p.yaml": []byte(doc)})
	if err != nil {
		t.Fatal(err)
	}
	values := map[secrets.Reference]string{"op://Private/login/private_key": loginPriv, "op://Private/signing/private_key": signingPriv}
	vault, err := secrets.Load(t.Context(), pol.GrantedLocations(), func(_ context.Context, at secrets.Location) (string, error) {
		return values[at.Reference], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r.dir = t.TempDir()
	tokens := callers.Open(filepath.Join(r.dir, "tokens.json"))
	token, err := tokens.Issue("gleb", "", "", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.auditPath = filepath.Join(r.dir, "audit.log")
	log, err := audit.Open(r.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	gw := &proxy.Gateway{Callers: tokens, Audit: log}
	gw.Use(proxy.State{Policy: pol, Vault: vault})
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)

	// A short folder: a Unix socket path has a limit of about 100 bytes.
	sockDir, err := os.MkdirTemp("", "vk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	r.sock = filepath.Join(sockDir, "a.sock")
	ln, err := net.Listen("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	client := &Client{Gateway: srv.Listener.Addr().String(), Token: token, Log: r.log}
	go client.Serve(ln)
	return r
}

func (r *rig) agent(t *testing.T) agent.ExtendedAgent {
	t.Helper()
	conn, err := net.Dial("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return agent.NewClient(conn)
}

// pubFile writes the public key of s to a file, as ssh -i and ssh-keygen -f take it.
func (r *rig) pubFile(t *testing.T, name string, s ssh.Signer) string {
	t.Helper()
	path := filepath.Join(r.dir, name+".pub")
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(s.PublicKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// noKeyMaterial fails when a private key is in the agent's log or the audit log.
func (r *rig) noKeyMaterial(t *testing.T) {
	t.Helper()
	audit, _ := os.ReadFile(r.auditPath)
	for _, text := range []string{r.log.String(), string(audit)} {
		for _, priv := range r.privates {
			body := strings.Split(priv, "\n")[1]
			if strings.Contains(text, body) {
				t.Fatalf("a private key is in a log")
			}
		}
	}
}

func TestTheAgentListsTheGrantedKeysAndRefusesToAddRemoveOrLock(t *testing.T) {
	r := newRig(t)
	a := r.agent(t)
	keys, err := a.List()
	if err != nil {
		t.Fatal(err)
	}
	var comments []string
	for _, k := range keys {
		comments = append(comments, k.Comment)
	}
	if strings.Join(comments, ",") != "vakhter ssh/login,vakhter ssh/signing" {
		t.Fatalf("keys %q", comments)
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	for name, err := range map[string]error{
		"add":        a.Add(agent.AddedKey{PrivateKey: priv}),
		"remove":     a.Remove(r.login.PublicKey()),
		"remove all": a.RemoveAll(),
		"lock":       a.Lock([]byte("pass")),
	} {
		if err == nil {
			t.Errorf("%s: no refusal", name)
		}
	}
	if keys, err := a.List(); err != nil || len(keys) != 2 {
		t.Fatalf("after the refusals: %d keys, %v", len(keys), err)
	}
}

// TestSSHKeygenSignsInTheGitNamespaceThroughTheAgent signs as git commit -S
// does with gpg.format ssh, with the real ssh-keygen.
func TestTheAgentLeavesNoConnectionToTheGatewayOpen(t *testing.T) {
	var mu sync.Mutex
	open := map[net.Conn]bool{}
	gw := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{}`)
	}))
	gw.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		if state == http.StateClosed {
			delete(open, conn)
		} else {
			open[conn] = true
		}
	}
	gw.Start()
	t.Cleanup(gw.Close)

	client := &Client{Gateway: gw.Listener.Addr().String(), Token: "token"}
	for range 20 {
		if _, err := client.List(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	left := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(open)
	}
	for deadline := time.Now().Add(5 * time.Second); left() > 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := left(); n > 0 {
		t.Fatalf("%d of 20 calls left a connection open", n)
	}
}

func TestSSHKeygenSignsInTheGitNamespaceThroughTheAgent(t *testing.T) {
	// Not the one on PATH: on a computer with vakhter that is a shim, which
	// signs through the installed gateway.
	keygen, err := exec.LookPath("/usr/bin/ssh-keygen")
	if err != nil {
		t.Skip("no /usr/bin/ssh-keygen")
	}
	r := newRig(t)
	pub := r.pubFile(t, "signing", r.signing)
	data := filepath.Join(r.dir, "commit")
	os.WriteFile(data, []byte("tree 0000\nauthor gleb\n\nA commit\n"), 0o600)
	sign := func(namespace string) ([]byte, error) {
		cmd := exec.Command(keygen, "-Y", "sign", "-n", namespace, "-f", pub, data)
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+r.sock)
		return cmd.CombinedOutput()
	}

	if out, err := sign("git"); err != nil {
		t.Fatalf("sign in git: %v\n%s", err, out)
	}
	check := exec.Command(keygen, "-Y", "check-novalidate", "-n", "git", "-s", data+".sig")
	check.Stdin, _ = os.Open(data)
	if out, err := check.CombinedOutput(); err != nil {
		t.Fatalf("the signature does not check: %v\n%s", err, out)
	}

	os.Remove(data + ".sig")
	if out, err := sign("file"); err == nil {
		t.Fatalf("a sign in the file namespace was not refused:\n%s", out)
	}
	if !strings.Contains(r.log.String(), `namespace "file"`) {
		t.Fatalf("the agent's log has no reason: %q", r.log.String())
	}
	r.noKeyMaterial(t)
}

// server is an SSH server on 127.0.0.1 with the host key host. It lets in the
// user key want, and runs any command as one that exits with status 0.
func server(t *testing.T, host ssh.Signer, want ssh.PublicKey) string {
	t.Helper()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(key.Marshal(), want.Marshal()) {
			return nil, fmt.Errorf("not the user key")
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go serveSSH(conn, cfg)
		}
	}()
	return ln.Addr().String()
}

func serveSSH(conn net.Conn, cfg *ssh.ServerConfig) {
	defer conn.Close()
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range chReqs {
				req.Reply(req.Type == "exec", nil)
				if req.Type == "exec" {
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					ch.Close()
					return
				}
			}
		}()
	}
}

// TestOpenSSHLogsInOnlyToTheHostOfTheKeysLimit logs in with the real ssh
// client, which binds each sign request to the host key with session-bind.
func TestOpenSSHLogsInOnlyToTheHostOfTheKeysLimit(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh on PATH")
	}
	r := newRig(t)
	pub := r.pubFile(t, "login", r.login)
	login := func(host ssh.Signer) ([]byte, error) {
		addr := server(t, host, r.login.PublicKey())
		h, port, _ := net.SplitHostPort(addr)
		knownHosts := filepath.Join(r.dir, "known_hosts")
		line := fmt.Sprintf("[%s]:%s %s", h, port, ssh.MarshalAuthorizedKey(host.PublicKey()))
		os.WriteFile(knownHosts, []byte(line), 0o600)
		cmd := exec.Command(sshPath, "-F", "/dev/null",
			"-o", "UserKnownHostsFile="+knownHosts, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes",
			"-o", "IdentityAgent="+r.sock, "-o", "IdentitiesOnly=yes", "-i", pub,
			"-o", "BatchMode=yes", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
			"-p", port, "git@"+h, "true")
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+r.sock)
		return cmd.CombinedOutput()
	}

	if out, err := login(r.box); err != nil {
		t.Fatalf("login to box: %v\n%s", err, out)
	}
	if out, err := login(r.other); err == nil {
		t.Fatalf("a login to another host was not let through:\n%s", out)
	}
	if !strings.Contains(r.log.String(), "is not a key of a host that the key may log in to") {
		t.Fatalf("the agent's log has no reason: %q", r.log.String())
	}
	r.noKeyMaterial(t)
}
