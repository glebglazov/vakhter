package main

// The journey harness: a new user's Mac in one test process. Each command
// line runs through the real CLI entry, as the shell would start it: vakhter
// itself, a shim, `sudo vakhter ...`, or a program that vakhter run execs.
// The gateway runs in-process too, started by the fake launchd when setup
// loads its LaunchDaemon. What cannot run in a test is faked at the seams of
// the package: launchd and the user table (journeySystem), Tailscale, the
// login keychain, 1Password's op (a script on PATH), the upstream APIs (a TLS
// server for any host name) and the phone (a passkey that signs the
// challenges of the approval page).
//
// The step API is small, so that a Markdown runner is a thin layer on it:
//
//	j := newJourney(t)
//	r := j.Run("vakhter init")                   // Result{Output, Stdout, Stderr, Exit}
//	p := j.Start("sudo vakhter setup", "y\n")   // a command that waits for the phone
//	j.Tap()                                      // the phone approves what waits
//	r = p.Wait()
//	if err := Match(r.Output, want); err != nil { ... }
//
// Output is normalized as a reader of the guide sees it: the temp root of the
// layout is cut, so paths read as on a real Mac, the home is ~, and a QR code
// is one line "[QR code]".

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
)

// Journey is the owner, their phone and their machines, from nothing. Most
// journeys have one machine, the Mac; AddMachine adds another gateway on the
// same tailnet, and On says on which machine the next command runs.
type Journey struct {
	t        *testing.T
	ctx      context.Context
	User     string // the owner's login name, which init names the human caller for
	base     string // the temp folder of every machine
	fakeBin  string // the folder of the fake programs, before the real ones on PATH
	programs map[string]program
	// Words are stand-ins of the guide for the values of this run, such as
	// the gateway key of a machine: a file or an edit of the guide gets the
	// value in place of the word.
	Words map[string]string

	*machine            // the machine where the next command runs
	machines []*machine // the first one is the Mac of the guide

	Phone    *fakePhone
	Internet *fakeInternet
	OP       *fakeOP

	mu      sync.Mutex
	running *Proc
	frames  []*frame // the processes that run now, the innermost last
}

// machine is one computer of the owner on the tailnet: its own layout root,
// home, tailnet name, proxy and approval page, and the gateway that its
// launchd runs.
type machine struct {
	Name     string // the tailnet machine name, which is the gateway name
	Home     string // the owner's home folder
	root     string // layout.Root: where /Library and /usr/local are
	bin      string // the folder of the vakhter CLI on PATH
	vakhter  string // the CLI's program file
	env      []string
	layout   install.Layout
	sys      *journeySystem
	ts       *fakeTailscale
	Keychain *journeyKeychain

	proxyAddr, pageAddr string
	gw                  *journeyGateway
	plist               string // the LaunchDaemon that launchd loaded
}

// Result is what one command line did.
type Result struct {
	Output         string // stdout and stderr as the terminal shows them, normalized
	Stdout, Stderr string // each stream alone, normalized
	Exit           int
}

// Proc is a command line that runs.
type Proc struct {
	j       *Journey
	cmdline string
	out     *syncBuf // both streams, in order
	stdout  *syncBuf
	stderr  *syncBuf
	done    chan struct{}
	exit    int
}

// program is a fake program on PATH: it runs in the process of the test.
type program func(p *frame) int

// frame is one process of the journey: what os.Args, the env and the
// streams are while it runs. A vakhter process that execs another program
// gets that program's exit status.
type frame struct {
	j      *Journey
	args   []string
	env    []string
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	root   bool // the process runs as root: isRoot says yes
	execed *int // the exit status of the program that this process exec'd
}

func (f *frame) getenv(name string) string { return envValue(f.env, name) }

const (
	journeyTailnet     = "tail1234.ts.net"
	journeyTailnetName = "mac." + journeyTailnet
	journeyUser        = "alex"
	journeyHome        = "/Users/" + journeyUser // the home as the output shows it
)

var journeyPhoneIP = netip.MustParseAddr("100.64.0.31")

// newJourney makes a bare Mac: a home with nothing in it, no gateway, and the
// CLI on PATH. It swaps the seams of the package for the test's lifetime, so
// a journey test must not run in parallel with others.
func newJourney(t *testing.T) *Journey {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "vkj") // short: the socket path must fit 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	base, _ = filepath.EvalSymlinks(base)
	t.Cleanup(func() { os.RemoveAll(base) })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	j := &Journey{
		t: t, ctx: ctx, User: journeyUser, base: base, fakeBin: filepath.Join(base, "fakes", "bin"),
		programs: map[string]program{}, Words: map[string]string{},
	}
	if err := os.MkdirAll(j.fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	j.Internet = newFakeInternet(t)
	j.OP = newFakeOP(t, filepath.Join(j.fakeBin, "op"))
	j.Phone = newFakePhone(t, j)
	j.addFakePrograms()
	j.useSeams()
	j.AddMachine("mac", netip.MustParseAddr("100.64.0.1"))
	j.On("mac")
	return j
}

// AddMachine makes another bare machine of the owner on the tailnet, as
// newJourney makes the Mac, with the tailnet machine name name.
func (j *Journey) AddMachine(name string, ip netip.Addr) *machine {
	t := j.t
	t.Helper()
	root := filepath.Join(j.base, name)
	m := &machine{
		Name: name, Home: filepath.Join(t.TempDir(), "home", j.User), root: root,
		bin: filepath.Join(root, "usr", "local", "bin"),
	}
	m.vakhter = filepath.Join(m.bin, "vakhter")
	for _, dir := range []string{m.Home, m.bin} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The CLI's program file: setup copies it, the shims link to it, and the
	// daemon and doctor hash it. Running it means running main in this process.
	if err := os.WriteFile(m.vakhter, []byte("#!/bin/sh\n# vakhter of the journey test: it runs in the test process\nexit 127\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	m.env = []string{
		"HOME=" + m.Home, "USER=" + j.User, "LOGNAME=" + j.User, "SHELL=/bin/zsh",
		"PATH=" + strings.Join([]string{m.bin, j.fakeBin, "/usr/bin", "/bin", "/usr/sbin", "/sbin"}, ":"),
		"TERM=dumb", "LANG=en_US.UTF-8",
	}
	m.layout = install.DefaultLayoutFor("darwin")
	m.layout.Root = root
	// The Touch ID prompt program needs swiftc and a GUI session: the journey
	// has no Touch ID, as a Mac without the program.
	m.layout.PromptBinary, m.layout.PromptPlist = "", ""
	// The owner SSH agent is a LaunchAgent of a GUI session too.
	m.layout.SSHAgentPlist = ""
	m.proxyAddr, m.pageAddr = freeAddr(t), freeAddr(t)
	m.Keychain = &journeyKeychain{trusted: map[string]bool{}}
	m.ts = &fakeTailscale{tn: install.Tailnet{Name: name + "." + journeyTailnet, IP: ip}}
	m.ts.peers = []install.Peer{{Name: "phone", IPs: []netip.Addr{journeyPhoneIP}, Online: true}}
	m.sys = &journeySystem{fakeSystem: &fakeSystem{users: map[string]int{}, loaded: map[string]bool{}, owners: map[string]string{}}, j: j, m: m}
	j.mu.Lock()
	j.machines = append(j.machines, m)
	j.mu.Unlock()
	return m
}

// On makes the next commands run on the machine name, as a terminal on it
// does: its layout, Tailscale, launchd, keychain and proxy are the seams.
func (j *Journey) On(name string) {
	j.t.Helper()
	m := j.machineWhere(func(m *machine) bool { return m.Name == name })
	if m == nil {
		j.t.Fatalf("the journey has no machine %s", name)
	}
	j.mu.Lock()
	if j.running != nil {
		j.mu.Unlock()
		j.t.Fatalf("On(%s) while %q runs", name, j.running.cmdline)
	}
	j.machine = m
	j.mu.Unlock()
	system, tailscale, layout, proxyAddr, userKeychain = m.sys, m.ts, m.layout, m.proxyAddr, m.Keychain
}

// machineWhere is the first machine that match says yes to, or nil.
func (j *Journey) machineWhere(match func(*machine) bool) *machine {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, m := range j.machines {
		if match(m) {
			return m
		}
	}
	return nil
}

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// useSeams puts the journey in place of the machine, and puts the machine
// back when the test ends.
func (j *Journey) useSeams() {
	oldEnv, oldArgs, oldOut, oldErr := os.Environ(), os.Args, os.Stdout, os.Stderr
	oldSys, oldTS, oldLayout, oldRoot, oldProxy := system, tailscale, layout, isRoot, proxyAddr
	oldOwner, oldSelf, oldBin, oldRunAs, oldKC := sudoOwner, selfPath, vakhterBinary, runAsOwner, userKeychain
	oldWait, oldPoll, oldPathOwner, oldDial, oldExec := setupWait, setupPoll, pathOwner, tlsDial, execCommand
	oldUpstream, oldApprove, oldPeer, oldRelay := upstream, serveApprove, socketPeer, relayClient
	j.t.Cleanup(func() {
		for _, m := range j.machines {
			if m.gw != nil {
				m.gw.stop()
			}
		}
		system, tailscale, layout, isRoot, proxyAddr = oldSys, oldTS, oldLayout, oldRoot, oldProxy
		sudoOwner, selfPath, vakhterBinary, runAsOwner, userKeychain = oldOwner, oldSelf, oldBin, oldRunAs, oldKC
		setupWait, setupPoll, pathOwner, tlsDial, execCommand = oldWait, oldPoll, oldPathOwner, oldDial, oldExec
		upstream, serveApprove, socketPeer, relayClient = oldUpstream, oldApprove, oldPeer, oldRelay
		setEnviron(oldEnv)
		os.Args, os.Stdout, os.Stderr = oldArgs, oldOut, oldErr
	})

	isRoot = func() bool { return j.top().root }
	sudoOwner = func() (account, error) { return account{uid: os.Getuid(), gid: os.Getgid(), home: j.Home}, nil }
	selfPath = func() (string, error) { return j.vakhter, nil }
	vakhterBinary = selfPath
	setupWait, setupPoll = 10*time.Second, 5*time.Millisecond
	// Setup runs a command as the owner: a new process with the owner's env.
	runAsOwner = func(owner account, self string, args, extra []string, c *cli) error {
		env := append(append(withoutSudoEnv(os.Environ()), "HOME="+owner.home, "USER="+j.User, "LOGNAME="+j.User), extra...)
		f := &frame{j: j, args: append([]string{self}, args...), env: env, stdin: c.in, stdout: c.out, stderr: c.errOut}
		if code := j.exec(self, f); code != 0 {
			return fmt.Errorf("exit status %d", code)
		}
		return nil
	}
	// The files under the layout root belong to _vakhter, as install chowns them.
	pathOwner = func(path string) (int, error) {
		if m := j.machineWhere(func(m *machine) bool { return strings.HasPrefix(path, m.root+"/") }); m != nil {
			if _, err := os.Stat(path); err != nil {
				return 0, err
			}
			return m.sys.users[install.User], nil
		}
		return oldPathOwner(path)
	}
	tlsDial = func(addr, name string) (*x509.Certificate, error) {
		if m := j.machineWhere(func(m *machine) bool { return addr == m.ts.tn.ApproveAddr() }); m != nil {
			addr = m.pageAddr
		}
		return oldDial(addr, name)
	}
	execCommand = func(path string, argv, env []string) error {
		caller := j.top()
		code := j.exec(path, &frame{j: j, args: argv, env: env, stdin: caller.stdin, stdout: caller.stdout, stderr: caller.stderr, root: caller.root})
		caller.execed = &code
		return nil
	}
	upstream = j.Internet.transport()
	// Every client of the socket is this process. The gateway sees root when
	// the command that runs now runs under sudo.
	socketPeer = func(*net.UnixConn) (control.Peer, error) {
		uid := os.Getuid()
		if j.top().root {
			uid = 0
		}
		return control.Peer{UID: uid, PID: os.Getpid()}, nil
	}
	// The approval page listens on the tailnet address of its machine. In the
	// test it listens on loopback, and every request comes from the phone's
	// tailnet address: the relay and the signed policy of another gateway
	// too, which the page takes for their signatures, not for the address.
	serveApprove = func(ctx context.Context, addr, certFile, keyFile string, h http.Handler) error {
		m := j.machineWhere(func(m *machine) bool { return addr == m.ts.tn.ApproveAddr() })
		if m == nil {
			return fmt.Errorf("no machine of the journey has the tailnet address of %s", addr)
		}
		fromPhone := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.RemoteAddr = netip.AddrPortFrom(journeyPhoneIP, 50000).String()
			h.ServeHTTP(w, r)
		})
		return approve.Serve(ctx, m.pageAddr, certFile, keyFile, fromPhone)
	}
	// A gateway reaches the page of another by its tailnet name.
	relayClient = &http.Client{Timeout: 10 * time.Second, Transport: j.tailnetTransport()}
}

// tailnetTransport reaches the approval page of each machine by its tailnet
// name, as MagicDNS does, and trusts the certificate that Tailscale made for
// it. It makes no new connection to a page that ran before: a gateway
// restarts in a journey.
func (j *Journey) tailnetTransport() *http.Transport {
	return &http.Transport{DisableKeepAlives: true, DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		m := j.machineWhere(func(m *machine) bool { return m.ts.tn.Name == host })
		if m == nil {
			return nil, fmt.Errorf("dial %s: no such machine on the journey's tailnet", host)
		}
		cert, _ := m.layout.CertFiles()
		data, err := os.ReadFile(m.layout.At(cert))
		if err != nil {
			return nil, err
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(data)
		conn, err := (&net.Dialer{}).DialContext(ctx, network, m.pageAddr)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: host})
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		return tc, nil
	}}
}

// top is the process that runs now; with none, a process of the owner.
func (j *Journey) top() *frame {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.frames) == 0 {
		return &frame{j: j, env: j.env, stdout: io.Discard, stderr: io.Discard, stdin: strings.NewReader("")}
	}
	return j.frames[len(j.frames)-1]
}

// Run runs one command line with no input and waits for it to end.
func (j *Journey) Run(cmdline string) Result {
	j.t.Helper()
	return j.Start(cmdline, "").Wait()
}

// Start runs one command line with stdin, and returns while it runs, so that
// the test can Tap while the command waits for the phone. One command runs
// at a time, as in one terminal.
func (j *Journey) Start(cmdline, stdin string) *Proc {
	j.t.Helper()
	p := &Proc{j: j, cmdline: cmdline, out: &syncBuf{}, stdout: &syncBuf{}, stderr: &syncBuf{}, done: make(chan struct{})}
	j.mu.Lock()
	if j.running != nil {
		j.mu.Unlock()
		j.t.Fatalf("%q starts while %q still runs", cmdline, j.running.cmdline)
	}
	j.running = p
	j.mu.Unlock()
	go func() {
		defer close(p.done)
		p.exit = j.shell(cmdline, strings.NewReader(stdin), io.MultiWriter(p.stdout, p.out), io.MultiWriter(p.stderr, p.out))
	}()
	return p
}

// Wait waits for the command to end, at most 20 seconds, and gives what it
// did, normalized.
func (p *Proc) Wait() Result {
	j := p.j
	j.t.Helper()
	select {
	case <-p.done:
	case <-time.After(20 * time.Second):
		j.t.Fatalf("%q did not end in 20 s; output so far:\n%s", p.cmdline, j.Normalize(p.out.String()))
	}
	j.mu.Lock()
	j.running = nil
	j.mu.Unlock()
	return Result{Exit: p.exit, Output: j.Normalize(p.out.String()), Stdout: j.Normalize(p.stdout.String()), Stderr: j.Normalize(p.stderr.String())}
}

var ansiEscape = regexp.MustCompile("\x1b\\[[0-9;]*m")

// Normalize makes output read as on the guide's Mac: the layout root cut from
// paths, the home as /Users/alex, no terminal colors, and each QR code as one
// line.
func (j *Journey) Normalize(s string) string {
	s = ansiEscape.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, j.root, "")
	s = strings.ReplaceAll(s, j.Home, journeyHome)
	s = strings.ReplaceAll(s, "vakhter.test (pid", "vakhter (pid") // the test binary is the CLI
	lines := strings.Split(s, "\n")
	var out []string
	for _, l := range lines {
		if l != "" && strings.Trim(l, "▀▄█ ") == "" {
			if len(out) == 0 || out[len(out)-1] != "[QR code]" {
				out = append(out, "[QR code]")
			}
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// Path is a path of the guide on the journey's machine: ~ and /Users/alex
// are the home, and a path of the gateway is under the layout root.
func (j *Journey) Path(p string) string {
	if rest, ok := strings.CutPrefix(p, "~"); ok {
		return j.Home + rest
	}
	if rest, ok := strings.CutPrefix(p, journeyHome); ok {
		return j.Home + rest
	}
	if strings.HasPrefix(p, "/Library/") || strings.HasPrefix(p, "/usr/local/") {
		return j.root + p
	}
	return p
}

// WriteFile writes a file of the guide's machine, as an editor would.
func (j *Journey) WriteFile(path, body string) {
	j.t.Helper()
	path = j.Path(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		j.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		j.t.Fatal(err)
	}
}

// ReadFile reads a file of the guide's machine.
func (j *Journey) ReadFile(path string) string {
	j.t.Helper()
	b, err := os.ReadFile(j.Path(path))
	if err != nil {
		j.t.Fatal(err)
	}
	return string(b)
}

// Edit replaces old with new in a file, once; old must be there.
func (j *Journey) Edit(path, old, new string) {
	j.t.Helper()
	body := j.ReadFile(path)
	if !strings.Contains(body, old) {
		j.t.Fatalf("%s lacks %q:\n%s", path, old, body)
	}
	j.WriteFile(path, strings.Replace(body, old, new, 1))
}

// Getenv is a variable of the owner's shell.
func (j *Journey) Getenv(name string) string { return envValue(j.env, name) }

// AuditLog is the gateway's audit log, and GatewayLog what serve printed.
func (j *Journey) AuditLog() string {
	b, _ := os.ReadFile(filepath.Join(layout.At(layout.State), "audit.log"))
	return string(b)
}

func (j *Journey) GatewayLog() string {
	if j.gw == nil {
		return ""
	}
	return j.gw.log.String()
}

// ---- the shell ----

// shell runs one command line of the guide. It knows what the guide uses:
// words in single and double quotes, $NAME and ${NAME}, NAME=value before a
// command, export NAME=value, sudo, eval "$(COMMAND)", and > or >> FILE at
// the end. It has no pipes, no &&, and no other $(...).
func (j *Journey) shell(cmdline string, stdin io.Reader, stdout, stderr io.Writer) int {
	env := j.env
	if f := j.innermost(); f != nil {
		env = f.env // sh -c in a program: the program's env
	}
	words, err := splitWords(cmdline, env)
	if err != nil {
		fmt.Fprintln(stderr, "journey shell:", err)
		return 2
	}
	if len(words) == 0 {
		return 0
	}
	if words[0] == "eval" && len(words) == 2 {
		return j.eval(words[1], stdin, stdout, stderr)
	}
	if words[0] == "export" {
		for _, w := range words[1:] {
			name, value, ok := strings.Cut(w, "=")
			if !ok {
				fmt.Fprintf(stderr, "journey shell: export %s: give NAME=value\n", w)
				return 2
			}
			j.env = setEnv(j.env, name, value)
		}
		return 0
	}
	if n := len(words); n >= 3 && (words[n-2] == ">" || words[n-2] == ">>") {
		flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		if words[n-2] == ">>" {
			flags = os.O_WRONLY | os.O_CREATE | os.O_APPEND
		}
		file, err := os.OpenFile(j.Path(words[n-1]), flags, 0o644)
		if err != nil {
			fmt.Fprintln(stderr, "journey shell:", err)
			return 1
		}
		defer file.Close()
		stdout, words = file, words[:n-2]
	}
	env = slices.Clone(env)
	for len(words) > 0 {
		name, value, ok := strings.Cut(words[0], "=")
		if !ok || !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(name) {
			break
		}
		env, words = setEnv(env, name, value), words[1:]
	}
	root := false
	if len(words) > 0 && words[0] == "sudo" {
		root, words, env = true, words[1:], j.sudoEnv(env)
	}
	if len(words) == 0 {
		return 0
	}
	path, err := lookPath(words[0], envValue(env, "PATH"))
	if err != nil {
		fmt.Fprintf(stderr, "zsh: command not found: %s\n", words[0])
		return 127
	}
	return j.exec(path, &frame{j: j, args: words, env: env, stdin: stdin, stdout: stdout, stderr: stderr, root: root})
}

// sudoEnv is what macOS sudo gives the command: the owner's PATH and HOME,
// the SUDO_ names, and nothing else of the owner's env.
func (j *Journey) sudoEnv(env []string) []string {
	out := []string{"USER=root", "LOGNAME=root", "SHELL=/bin/zsh", "SUDO_USER=" + j.User,
		"SUDO_UID=" + strconv.Itoa(os.Getuid()), "SUDO_GID=" + strconv.Itoa(os.Getgid())}
	for _, name := range []string{"PATH", "HOME", "TERM", "LANG"} {
		if v := envValue(env, name); v != "" {
			out = append(out, name+"="+v)
		}
	}
	return out
}

// eval runs the command in "$(COMMAND)", then evals its output in a real
// zsh, and keeps the variables that the code set, changed or removed.
func (j *Journey) eval(word string, stdin io.Reader, stdout, stderr io.Writer) int {
	inner, ok := strings.CutPrefix(word, "\x00subst:")
	if !ok {
		fmt.Fprintln(stderr, `journey shell: eval takes only "$(COMMAND)"`)
		return 2
	}
	var code bytes.Buffer
	if exit := j.shell(inner, stdin, &code, stderr); exit != 0 {
		return exit
	}
	cmd := exec.Command("/bin/zsh", "-f", "-c", `eval "$1" && /usr/bin/env -0`, "zsh", code.String())
	cmd.Env, cmd.Stderr = j.env, stderr
	out, err := cmd.Output()
	if err != nil {
		fmt.Fprintf(stderr, "zsh: %v\n", err)
		return 1
	}
	after := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	shellOwn := []string{"PWD", "OLDPWD", "SHLVL", "_"}
	for _, kv := range j.env {
		name, _, _ := strings.Cut(kv, "=")
		if !slices.ContainsFunc(after, func(a string) bool { return strings.HasPrefix(a, name+"=") }) {
			j.env = slices.DeleteFunc(j.env, func(e string) bool { return strings.HasPrefix(e, name+"=") })
		}
	}
	for _, kv := range after {
		name, value, _ := strings.Cut(kv, "=")
		if !slices.Contains(shellOwn, name) {
			j.env = setEnv(j.env, name, value)
		}
	}
	return 0
}

// innermost is the process that runs a nested shell, or nil.
func (j *Journey) innermost() *frame {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.frames) == 0 {
		return nil
	}
	return j.frames[len(j.frames)-1]
}

// splitWords splits a command line into words, with the shell's quotes and
// $NAME expansion. "$(COMMAND)" as a whole word becomes a marked word that
// only eval takes.
func splitWords(line string, env []string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inWord := false
	expand := func(s string, i int) (string, int) { // s[i] == '$'
		if strings.HasPrefix(s[i:], "${") {
			end := strings.IndexByte(s[i:], '}')
			if end > 0 {
				return envValue(env, s[i+2:i+end]), i + end + 1
			}
		}
		m := regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*`).FindString(s[i:])
		if m == "" {
			return "$", i + 1
		}
		return envValue(env, m[1:]), i + len(m)
	}
	for i := 0; i < len(line); {
		c := line[i]
		switch {
		case c == ' ' || c == '\t':
			if inWord {
				words, inWord = append(words, cur.String()), false
				cur.Reset()
			}
			i++
		case c == '\'':
			end := strings.IndexByte(line[i+1:], '\'')
			if end < 0 {
				return nil, errors.New("no closing '")
			}
			cur.WriteString(line[i+1 : i+1+end])
			inWord, i = true, i+end+2
		case c == '"':
			if strings.HasPrefix(line[i:], `"$(`) {
				end := strings.Index(line[i:], `)"`)
				if end < 0 {
					return nil, errors.New(`no closing )"`)
				}
				cur.WriteString("\x00subst:" + line[i+3:i+end])
				inWord, i = true, i+end+2
				continue
			}
			i++
			for ; i < len(line) && line[i] != '"'; i++ {
				switch {
				case line[i] == '\\' && i+1 < len(line):
					i++
					cur.WriteByte(line[i])
				case line[i] == '$':
					v, next := expand(line, i)
					cur.WriteString(v)
					i = next - 1
				default:
					cur.WriteByte(line[i])
				}
			}
			if i >= len(line) {
				return nil, errors.New(`no closing "`)
			}
			inWord, i = true, i+1
		case c == '$':
			v, next := expand(line, i)
			cur.WriteString(v)
			inWord, i = true, next
		default:
			cur.WriteByte(c)
			inWord, i = true, i+1
		}
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, nil
}

// lookPath finds name on pathEnv, as the shell does.
func lookPath(name, pathEnv string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s: not found", name)
}

// ---- processes ----

// exec runs the program at path as the process f and returns its exit
// status. The vakhter program and its links run main in this process, a fake
// program runs its Go function, and any other program runs as a real child.
// While it runs, the env, os.Args and the standard streams of this process
// are the ones of f.
func (j *Journey) exec(path string, f *frame) int {
	resolved, _ := filepath.EvalSymlinks(path)
	isVakhter := j.machineWhere(func(m *machine) bool { return resolved == m.vakhter }) != nil
	if !isVakhter && filepath.Dir(resolved) != j.fakeBin {
		cmd := exec.Command(path, f.args[1:]...)
		cmd.Args[0] = f.args[0]
		cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = f.env, f.stdin, f.stdout, f.stderr
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return exit.ExitCode()
			}
			fmt.Fprintf(f.stderr, "%s: %v\n", f.args[0], err)
			return 126
		}
		return 0
	}
	restore := j.enter(f)
	defer restore()
	if !isVakhter {
		prog, ok := j.programs[filepath.Base(resolved)]
		if !ok {
			fmt.Fprintf(f.stderr, "%s: no fake program\n", resolved)
			return 127
		}
		return prog(f)
	}
	// What main does.
	code := 0
	if name := filepath.Base(f.args[0]); !strings.HasPrefix(name, "vakhter") {
		code = shimMain(j.ctx, name, f.args[1:])
	} else if err := run(j.ctx, f.args[1:], &cli{out: os.Stdout, errOut: os.Stderr, in: f.stdin}); err != nil {
		fmt.Fprintln(os.Stderr, "vakhter:", err)
		code = 1
	}
	if f.execed != nil {
		return *f.execed
	}
	return code
}

// enter makes f the process that runs: its env, its os.Args, and pipes in
// place of os.Stdout and os.Stderr. The returned func puts the outer process
// back.
func (j *Journey) enter(f *frame) func() {
	oldEnv, oldArgs, oldOut, oldErr := os.Environ(), os.Args, os.Stdout, os.Stderr
	oldDir, _ := os.Getwd()
	setEnviron(f.env)
	os.Args = f.args
	os.Chdir(j.Home) // a terminal opens in the home
	var copies sync.WaitGroup
	pipe := func(to io.Writer) *os.File {
		r, w, err := os.Pipe()
		if err != nil {
			panic(err)
		}
		copies.Add(1)
		go func() { defer copies.Done(); io.Copy(to, r); r.Close() }()
		return w
	}
	os.Stdout, os.Stderr = pipe(f.stdout), pipe(f.stderr)
	// The program writes to the streams of f through os.Stdout and os.Stderr,
	// so the cli of main writes to the pipes too, in order with what the
	// program prints itself.
	f.stdout, f.stderr = os.Stdout, os.Stderr
	j.mu.Lock()
	j.frames = append(j.frames, f)
	j.mu.Unlock()
	return func() {
		j.mu.Lock()
		j.frames = j.frames[:len(j.frames)-1]
		j.mu.Unlock()
		os.Stdout.Close()
		os.Stderr.Close()
		copies.Wait()
		setEnviron(oldEnv)
		os.Chdir(oldDir)
		os.Args, os.Stdout, os.Stderr = oldArgs, oldOut, oldErr
	}
}

func setEnviron(env []string) {
	os.Clearenv()
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		os.Setenv(name, value)
	}
}

func setEnv(env []string, name, value string) []string {
	env = slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return strings.HasPrefix(kv, name+"=") })
	return append(env, name+"="+value)
}

// addProgram puts a fake program on PATH, before the real ones.
func (j *Journey) addProgram(name string, p program) {
	j.programs[name] = p
	stub := "#!/bin/sh\n# a fake program of the journey test: it runs in the test process\nexit 127\n"
	if err := os.WriteFile(filepath.Join(j.fakeBin, name), []byte(stub), 0o755); err != nil {
		j.t.Fatal(err)
	}
}

// ---- the gateway that launchd runs ----

// journeyGateway is the daemon that the fake launchd started: serve in this
// process, with the arguments of its LaunchDaemon file.
type journeyGateway struct {
	log  *syncBuf
	stop func()
}

// startGateway runs serve on m with the ProgramArguments of the plist, with
// the paths of the layout under the root.
func (j *Journey) startGateway(m *machine, plist string) error {
	layout := m.layout
	data, err := os.ReadFile(plist)
	if err != nil {
		return err
	}
	args := plistStrings(string(data))
	if len(args) < 2 || args[0] != layout.Binary || args[1] != "serve" {
		return fmt.Errorf("the LaunchDaemon runs %q", args)
	}
	args = args[1:]
	for i := 0; i+1 < len(args); i++ {
		if slices.Contains([]string{"--state", "--public", "--socket"}, args[i]) {
			args[i+1] = layout.At(args[i+1])
		}
	}
	// The daemon runs the installed copy of the CLI, and hashes it.
	if b, _ := os.ReadFile(layout.At(layout.Binary)); !bytes.Equal(b, must(os.ReadFile(m.vakhter))) {
		return errors.New("the installed binary is not the CLI")
	}
	ctx, cancel := context.WithCancel(j.ctx)
	log := &syncBuf{}
	done := make(chan error, 1)
	go func() { done <- run(ctx, args, &cli{out: log, errOut: log, in: strings.NewReader("")}) }()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(log.String(), "listening on"); time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-done:
			cancel()
			return fmt.Errorf("serve stopped: %v\n%s", err, log)
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			return fmt.Errorf("serve did not start:\n%s", log)
		}
	}
	var once sync.Once
	m.plist = plist
	m.gw = &journeyGateway{log: log, stop: func() { once.Do(func() { cancel(); <-done }) }}
	return nil
}

var plistString = regexp.MustCompile(`<string>([^<]*)</string>`)

// plistStrings is the ProgramArguments of a plist that install wrote.
func plistStrings(plist string) []string {
	_, array, _ := strings.Cut(plist, "<array>")
	array, _, _ = strings.Cut(array, "</array>")
	var out []string
	for _, m := range plistString.FindAllStringSubmatch(array, -1) {
		out = append(out, strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&#34;", `"`, "&#39;", "'").Replace(m[1]))
	}
	return out
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// ---- matching output ----

// placeholders are the values that change on each run. In a want text,
// {{name}} matches one of them, and a line "..." matches any lines.
var placeholders = map[string]string{
	"token":    `vkt_[A-Za-z0-9_-]+`,
	"sha256":   `[0-9a-f]{64}`,
	"hex":      `[0-9a-f]+`,
	"n":        `[0-9]+`,
	"id":       `[A-Za-z0-9_-]+`,
	"duration": `[0-9][0-9hmsµn.]*`,
	"time":     `[0-9T:.+-]+Z?`,
	"link":     `https://\S+`,
	"any":      `.*`,
}

var placeholder = regexp.MustCompile(`\{\{([a-z0-9]+)\}\}`)

// Match says whether got is the want text: line by line, with trailing
// spaces ignored, {{name}} for a value that changes, and "..." for any lines.
func Match(got, want string) error {
	gl := strings.Split(strings.TrimRight(got, "\n"), "\n")
	wl := strings.Split(strings.TrimRight(want, "\n"), "\n")
	res := make([]*regexp.Regexp, len(wl))
	for i, w := range wl {
		w = strings.TrimRight(w, " ")
		if w == "..." {
			continue
		}
		var expr strings.Builder
		last := 0
		for _, m := range placeholder.FindAllStringSubmatchIndex(w, -1) {
			p, ok := placeholders[w[m[2]:m[3]]]
			if !ok {
				return fmt.Errorf("want line %d: no placeholder {{%s}}", i+1, w[m[2]:m[3]])
			}
			expr.WriteString(regexp.QuoteMeta(w[last:m[0]]) + "(?:" + p + ")")
			last = m[1]
		}
		expr.WriteString(regexp.QuoteMeta(w[last:]))
		res[i] = regexp.MustCompile("^" + expr.String() + "$")
	}
	var match func(g, w int) bool
	match = func(g, w int) bool {
		if w == len(wl) {
			return g == len(gl)
		}
		if res[w] == nil {
			for k := g; k <= len(gl); k++ {
				if match(k, w+1) {
					return true
				}
			}
			return false
		}
		return g < len(gl) && res[w].MatchString(strings.TrimRight(gl[g], " ")) && match(g+1, w+1)
	}
	if match(0, 0) {
		return nil
	}
	return fmt.Errorf("output does not match\n--- got:\n%s\n--- want:\n%s", got, want)
}
