//go:build sandbox

package main

// The sandbox: two gateways, or three with lead gateways, that touch nothing of an installed vakhter. They
// run in this process, with their own folders, ports, CA, policy and fake
// secrets. What needs root, the tailnet or the internet is faked at the seams
// of the package, as in the journey tests. Only a build with the tag sandbox
// has this file, so an installed vakhter cannot be told to use these fakes.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/proc"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/runenv"
	"github.com/glebglazov/vakhter/internal/secrets"
)

func init() { sandbox = runSandbox }

const (
	sandboxAPI    = "api.sandbox.test"
	sandboxSecret = "fake-secret-of-the-sandbox"
	sandboxPolicy = `# The policy of the sandbox. Each call of demo asks for an approval,
# and two sends the notices of both gateways.
gateway: {notices_to: two}
tools:
  demo:
    hosts: [` + sandboxAPI + `]
    header: Authorization
    secrets:
      token: op://Sandbox/demo/token
callers:
  you:
    kind: human
    grants: {demo/token: command}
  coding:
    kind: agent
    session_ttl: 1h
    grants: {demo/token: command}
`
)

// sandboxLeadPolicy is the policy with lead gateways. one and two send three its
// secret, which comes only from a load of the owner. keys are by gateway name.
func sandboxLeadPolicy(keys map[string]gatewaykey.PublicKey) string {
	s := strings.Replace(sandboxPolicy, "and two sends the notices of both gateways.\ngateway: {notices_to: two}", fmt.Sprintf(`and three sends the notices of all gateways.
gateway: {notices_to: three}
gateways:
  one: {key: %q, role: lead}
  two: {key: %q, role: lead}
  three: {key: %q}
sources:
  mine: {kind: 1password, account: sandbox.1password.com, read_by: owner}`, keys["one"], keys["two"], keys["three"]), 1)
	return strings.Replace(s, "token: op://Sandbox/demo/token", "token: {source: mine, reference: op://Sandbox/demo/token, gateways: [one, two, three]}", 1)
}

// sandboxCommands are the commands that stay inside the sandbox. The others
// look at this computer: its services, keychain, Tailscale or 1Password.
var sandboxCommands = []string{"status", "token", "policy", "ca", "reset", "audit", "run", "secrets", "up", "help", "off", "on"}

// sandboxGateway is one of them. Its layout is the installed one under a
// root folder of its own, so each default path of a command is in there too.
type sandboxGateway struct {
	Name  string
	Root  string
	Proxy string // address of the proxy
	Page  string // address of the approval pages: one for both, as on a tailnet
}

func (g sandboxGateway) home() string { return filepath.Join(g.Root, "home") }
func (g sandboxGateway) at(path string) string {
	return filepath.Join(g.Root, path)
}
func (g sandboxGateway) socket() string {
	return filepath.Join(g.at(layout.SocketDir), install.SocketName)
}
func (g sandboxGateway) offFile() string { return filepath.Join(g.Root, "off") }
func (g sandboxGateway) host() string    { return g.Name + ".localhost" }

func runSandbox(ctx context.Context, args []string, c *cli) error {
	if len(args) >= 4 && args[0] == "do" {
		return sandboxDo(ctx, args[1], args[2], args[3:], c)
	}
	fs := flag.NewFlagSet("sandbox", flag.ContinueOnError)
	app := fs.String("app", "none", "where to open the app, with commas: iphone and ipad are simulators, mac is this Mac. Or none")
	leads := fs.Bool("leads", false, "three gateways: one and two are lead gateways, and three gets its secret from them")
	source := fs.String("source", ".", "the vakhter repository, for the app")
	if err := fs.Parse(args); err != nil {
		return err
	}
	devices, mac, err := sandboxDevices(*app)
	if err != nil {
		return err
	}

	dir, err := os.MkdirTemp("/tmp", "vks") // short: a socket path holds 104 bytes
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	ca, err := newSandboxCA(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return err
	}
	page, err := freeLoopback()
	if err != nil {
		return err
	}
	var gateways []sandboxGateway
	names, hub := []string{"one", "two"}, "two"
	if *leads {
		names, hub = []string{"one", "two", "three"}, "three"
	}
	keys := map[string]gatewaykey.PublicKey{}
	for _, name := range names {
		g, err := makeSandboxGateway(dir, name, page, ca, name == hub)
		if err != nil {
			return err
		}
		key, err := gatewaykey.LoadOrCreate(filepath.Join(g.at(layout.State), "gateway-key.pem"))
		if err != nil {
			return err
		}
		keys[name] = key.Public()
		gateways = append(gateways, g)
	}
	policy := sandboxPolicy
	if *leads {
		policy = sandboxLeadPolicy(keys)
	}
	for _, g := range gateways {
		if err := os.WriteFile(filepath.Join(g.at(layout.State), "policy.d", "policy.yaml"), []byte(policy), 0o600); err != nil {
			return err
		}
	}
	pages, err := newSandboxPages(dir, gateways, ca)
	if err != nil {
		return err
	}
	useSandboxSeams(page, pages, ca)
	appleClient = &http.Client{Transport: sandboxApple(c.errOut)}

	stopped := make(chan error, len(gateways)+1)
	go func() {
		stopped <- approve.Serve(ctx, page, filepath.Join(dir, "pages.crt"), filepath.Join(dir, "pages.key"), pages)
	}()
	for _, g := range gateways {
		go func() { stopped <- serveSandboxGateway(ctx, g, c.errOut) }()
	}
	// The gateways stop before their folder goes away.
	left := len(gateways) + 1
	defer func() {
		cancel()
		for ; left > 0; left-- {
			<-stopped
		}
	}()

	if mac {
		stop, err := startMacApp(ctx, *source, dir, c.errOut)
		if err != nil {
			return err
		}
		defer stop()
	}
	if len(devices) > 0 {
		sims, err := startSimulators(ctx, *source, dir, devices, c.errOut)
		defer sims.remove()
		if err != nil {
			return err
		}
	}
	fmt.Fprintf(c.out, `
The sandbox runs in %[1]s. Ctrl-C stops it and deletes everything.
Use another terminal. %[1]s/%[3]s are the vakhter of each gateway.

Pair a gateway with the app. A simulator has no camera, so type the code:
  %[1]s/one sudo reset --with app

Make a call that waits for your approval in the app:
  VAKHTER_REASON='Try the sandbox' DEMO=vakhter://demo %[1]s/one run -- sh -c 'curl -s -H "Authorization: Bearer $DEMO" https://%[2]s/hello'
`, dir, sandboxAPI, strings.Join(names, ", "+dir+"/"))
	if *leads {
		fmt.Fprintf(c.out, `
one and two are lead gateways. Pair all three, and give one and two the secret:
  %[1]s/one secrets load
  %[1]s/two secrets load

Turn one off, and start three again. Then two sends three its secret:
  %[1]s/one off
  %[1]s/three off
  %[1]s/three on
`, dir)
	}
	if len(devices) > 0 {
		fmt.Fprintf(c.out, "\nShow a face or a finger to the simulators:\n  %s/face\n", dir)
	}
	fmt.Fprintln(c.out, "\nThe sandbox is ready.")

	select {
	case <-ctx.Done():
		return nil
	case err := <-stopped:
		left--
		return fmt.Errorf("a gateway stopped: %w", errors.Join(err, errors.New("the sandbox stops too")))
	}
}

// serveSandboxGateway runs one gateway until ctx ends. The command off stops it,
// so it loses its secrets as at a shutdown, and on starts it again.
func serveSandboxGateway(ctx context.Context, g sandboxGateway, log io.Writer) error {
	log = prefixed(log, g.Name)
	isOff := func() bool { _, err := os.Stat(g.offFile()); return err == nil }
	for ctx.Err() == nil {
		if isOff() {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		up, stop := context.WithCancel(ctx)
		go func() {
			for up.Err() == nil && !isOff() {
				time.Sleep(50 * time.Millisecond)
			}
			stop()
		}()
		err := run(up, []string{
			"serve", "--state", g.at(layout.State), "--public", g.at(layout.Public),
			"--socket", g.socket(), "--listen", g.Proxy,
			"--approve-name", g.host(), "--approve-addr", g.Page,
		}, &cli{
			out: log, errOut: log, in: strings.NewReader(""),
			resolve: func(context.Context, secrets.Location) (string, error) { return sandboxSecret, nil },
		})
		turnedOff := up.Err() != nil
		stop()
		if !turnedOff {
			return errors.Join(err, fmt.Errorf("%s stopped by itself", g.Name))
		}
	}
	return nil
}

// sandboxPower is off and on. It returns when the gateway is down, or answers.
func sandboxPower(ctx context.Context, g sandboxGateway, on bool) error {
	if on {
		if err := os.Remove(g.offFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if err := os.WriteFile(g.offFile(), nil, 0o600); err != nil {
		return err
	}
	for range 200 {
		conn, err := net.Dial("unix", g.socket())
		if err == nil {
			conn.Close()
		}
		if (err == nil) == on {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return fmt.Errorf("%s did not change in 10 seconds", g.Name)
}

// makeSandboxGateway writes what setup and the first policy approval leave
// behind, without the policy: the owner, a certificate and the token of the human.
func makeSandboxGateway(dir, name, page string, ca *sandboxCA, isHub bool) (sandboxGateway, error) {
	g := sandboxGateway{Name: name, Root: filepath.Join(dir, "gateways", name), Page: page}
	var err error
	if g.Proxy, err = freeLoopback(); err != nil {
		return g, err
	}
	state := g.at(layout.State)
	for _, d := range []string{filepath.Join(state, "policy.d"), g.at(layout.Public), g.at(layout.SocketDir), g.home()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return g, err
		}
	}
	cert, key, err := ca.issue(g.host())
	if err != nil {
		return g, err
	}
	token, err := callers.Open(filepath.Join(state, "tokens.json")).Issue("you", "", "sandbox", 24*time.Hour, time.Now())
	if err != nil {
		return g, err
	}
	self, err := os.Executable()
	if err != nil {
		return g, err
	}
	about, err := json.Marshal(g)
	if err != nil {
		return g, err
	}
	files := map[string]string{
		filepath.Join(state, "owner"):         strconv.Itoa(os.Getuid()) + "\n",
		filepath.Join(state, "approve.crt"):   string(cert),
		filepath.Join(state, "approve.key"):   string(key),
		filepath.Join(g.Root, "token"):        token,
		filepath.Join(g.Root, "gateway.json"): string(about),
	}
	if isHub {
		push, err := sandboxPushKey()
		if err != nil {
			return g, err
		}
		files[filepath.Join(state, "apple-push-key.json")] = string(push)
	}
	for path, body := range files {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			return g, err
		}
	}
	return g, os.WriteFile(filepath.Join(dir, name),
		fmt.Appendf(nil, "#!/bin/sh\nexec %s sandbox do %s %s \"$@\"\n", shellQuote(self), dir, name), 0o700)
}

// sandboxPages is one server for the approval pages of all gateways. On a
// tailnet each gateway has its own address and all have the same port, and an
// app counts on that port. A loopback address is the same for all of them, so
// here the name of the host picks the page.
type sandboxPages struct {
	gateways []sandboxGateway
	byHost   sync.Map // host name to http.Handler
}

func newSandboxPages(dir string, gateways []sandboxGateway, ca *sandboxCA) (*sandboxPages, error) {
	var hosts []string
	for _, g := range gateways {
		hosts = append(hosts, g.host())
	}
	cert, key, err := ca.issue(hosts...)
	if err != nil {
		return nil, err
	}
	return &sandboxPages{gateways: gateways}, errors.Join(
		os.WriteFile(filepath.Join(dir, "pages.crt"), cert, 0o600), os.WriteFile(filepath.Join(dir, "pages.key"), key, 0o600))
}

func (p *sandboxPages) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, _, _ := net.SplitHostPort(r.Host)
	h, ok := p.byHost.Load(name)
	if !ok {
		http.Error(w, "this gateway is not up", http.StatusBadGateway)
		return
	}
	// The page takes calls from the tailnet only. Here they come from
	// loopback, so each one gets the address of a phone that does not exist.
	r.RemoteAddr = "100.64.0.31:50000"
	h.(http.Handler).ServeHTTP(w, r)
}

// serve gives the page of one gateway to the server until ctx ends. The path
// of its certificate says which gateway it is.
func (p *sandboxPages) serve(ctx context.Context, _, certFile, _ string, h http.Handler) error {
	for _, g := range p.gateways {
		if strings.HasPrefix(certFile, g.Root+"/") {
			p.byHost.Store(g.host(), h)
			<-ctx.Done()
			p.byHost.Delete(g.host())
			return nil
		}
	}
	return fmt.Errorf("%s is not of a gateway of the sandbox", certFile)
}

// useSandboxSeams puts the sandbox in place of the tailnet, the internet and
// sudo, for both gateways.
func useSandboxSeams(page string, pages *sandboxPages, ca *sandboxCA) {
	upstream = roundTripper(sandboxAnswer)
	serveApprove = pages.serve
	// `one sudo reset` is root for the gateway, with no real sudo. The kernel
	// still says who the process is, so another user gets nothing.
	socketPeer = func(conn *net.UnixConn) (control.Peer, error) {
		peer, err := control.ReadPeer(conn)
		if err != nil || peer.UID != os.Getuid() {
			return peer, err
		}
		if args, err := proc.Args(peer.PID); err == nil && len(args) > 5 && args[1] == "sandbox" && args[2] == "do" && args[5] == "sudo" {
			peer.UID = 0
		}
		return peer, nil
	}
	// One gateway finds the other by its name, on the page that both share.
	relayClient = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: ca.trust(),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			if !slices.ContainsFunc(pages.gateways, func(g sandboxGateway) bool { return g.host() == host }) {
				return nil, fmt.Errorf("%s is not in the sandbox", host)
			}
			return (&net.Dialer{}).DialContext(ctx, network, page)
		},
	}}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// sandboxAnswer is the fake API of the demo tool. It says whether the secret
// arrived, and does not repeat it: the gateway hides a secret in an answer.
// No call leaves the computer.
func sandboxAnswer(r *http.Request) (*http.Response, error) {
	if r.URL.Hostname() != sandboxAPI {
		return nil, fmt.Errorf("the sandbox has no %s", r.URL.Hostname())
	}
	body, err := json.Marshal(map[string]any{
		"method": r.Method, "path": r.URL.Path, "secret_arrived": r.Header.Get("Authorization") == "Bearer "+sandboxSecret,
	})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": {"application/json"}}, ContentLength: int64(len(body) + 1),
		Body: io.NopCloser(bytes.NewReader(append(body, '\n'))), Request: r,
	}, nil
}

// sandboxDo runs one command as the vakhter of a gateway of the sandbox. The
// environment of the installed vakhter does not come with it: its token and
// its proxy would send the command there.
func sandboxDo(ctx context.Context, dir, name string, args []string, c *cli) error {
	var g sandboxGateway
	data, err := os.ReadFile(filepath.Join(dir, "gateways", name, "gateway.json"))
	if err != nil {
		return fmt.Errorf("this sandbox does not run: %w", err)
	}
	if err := json.Unmarshal(data, &g); err != nil {
		return err
	}
	token, err := os.ReadFile(filepath.Join(g.Root, "token"))
	if err != nil {
		return err
	}
	if args[0] == "sudo" {
		args = args[1:]
		isRoot = func() bool { return true }
	}
	if len(args) > 0 && args[0] == "vakhter" {
		args = args[1:]
	}
	if len(args) == 0 || !slices.Contains(sandboxCommands, args[0]) {
		return fmt.Errorf("the sandbox has only these commands: %s", strings.Join(sandboxCommands, ", "))
	}
	if args[0] == "off" || args[0] == "on" {
		return sandboxPower(ctx, g, args[0] == "on")
	}
	if args[0] == "up" {
		args = append(args, "--no-release") // a release is for the computers and not for a sandbox
	}
	if args[0] == "secrets" || args[0] == "up" {
		// The fake value in place of 1Password, and no look for an agent: nothing
		// here is a secret, and an agent may try the sandbox.
		if args[0] == "secrets" && (len(args) < 2 || args[1] != "load" && args[1] != "sync") {
			return errors.New("the sandbox has only secrets load and secrets sync")
		}
		readAsOwner = func(context.Context, secrets.Source, secrets.Reference) (string, error) { return sandboxSecret, nil }
		endOwnerSessions = func(context.Context) {}
		refuseAgent = func() error { return nil }
	}
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(key)
		if (strings.HasPrefix(upper, "VAKHTER_") && !slices.Contains(sandboxKeeps, upper)) || strings.HasPrefix(upper, "XDG_") ||
			strings.HasSuffix(upper, "_PROXY") || upper == "SSL_CERT_FILE" || upper == "SSH_AUTH_SOCK" {
			os.Unsetenv(key)
		}
	}
	os.Setenv("HOME", g.home())
	os.Setenv(runenv.TokenVar, string(token))
	layout.Root, proxyAddr = g.Root, g.Proxy
	userKeychain = runBundle{} // never the login keychain of this computer
	return run(ctx, args, c)
}

// sandboxKeeps are the variables with which a command tells about itself.
var sandboxKeeps = []string{proxy.ReasonVar, labelVar, labelCommandVar}

func freeLoopback() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer ln.Close()
	return ln.Addr().String(), nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// prefixed names the gateway at the start of each line of its log.
func prefixed(w io.Writer, name string) io.Writer {
	r, pw := io.Pipe()
	go func() {
		var line []byte
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			line = append(line, buf[:n]...)
			for {
				i := bytes.IndexByte(line, '\n')
				if i < 0 {
					break
				}
				fmt.Fprintf(w, "[%s] %s\n", name, line[:i])
				line = line[i+1:]
			}
			if err != nil {
				return
			}
		}
	}()
	return pw
}
