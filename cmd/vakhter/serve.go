package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// Where serve meets the world. A test puts its fakes here: the upstream APIs
// behind the tools (nil: the internet), the TLS listener of the approval page
// on the tailnet address, who is at the other end of the socket (nil: the
// kernel says), how a gateway reaches the approval page of another (nil:
// the tailnet), and Apple's push service (nil: the internet).
var (
	upstream     http.RoundTripper
	serveApprove = approve.Serve
	socketPeer   func(*net.UnixConn) (control.Peer, error)
	relayClient  *http.Client
	appleClient  *http.Client
)

// approveSettings is what the approval page needs from the flags of serve.
type approveSettings struct {
	// gateway is the gateway name: the first label of the page's tailnet
	// name, which is the tailnet machine name.
	gateway  string
	party    proof.Party
	addr     string
	certFile string
	keyFile  string
}

// serve runs the forward proxy on loopback and the control socket. It runs as
// the system user, from the root-owned binary; the state folder is its own.
func (c *cli) serve(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	state := fs.String("state", "", "the private folder: policy, tokens, CA key, secret zeros, audit log")
	public := fs.String("public", "", "the public folder: ca.pem")
	socket := fs.String("socket", filepath.Join(layout.At(layout.SocketDir), install.SocketName), "the control socket")
	listen := fs.String("listen", proxyAddr, "address of the proxy; must be a loopback address")
	approveName := fs.String("approve-name", "", "tailnet name of the approval page")
	approveRPID := fs.String("approve-rp-id", "", "the passkey address: the approval page's name or a suffix of it after a dot, which several gateways can share; default: the name")
	approveAddr := fs.String("approve-addr", "", "tailnet ip:port of the approval page")
	upgrades := fs.String("upgrade", "", "the folder of the upgrader; empty: this gateway has none")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *state == "" || *public == "" {
		return errors.New("serve needs --state and --public")
	}
	if err := checkLoopback(*listen); err != nil {
		return err
	}
	approveCfg, err := parseApprove(*state, *approveName, *approveAddr, *approveRPID)
	if err != nil {
		return err
	}

	var pageCert string
	if approveCfg.addr != "" {
		pageCert = approveCfg.certFile
	}

	resolve := c.resolve
	if resolve == nil {
		resolve = secrets.ServiceAccounts(filepath.Join(*state, "secret-zeros"), filepath.Join(*state, "op-home"))
	}
	for _, dir := range []string{"secret-zeros", "op-home"} {
		if err := os.MkdirAll(filepath.Join(*state, dir), 0o700); err != nil {
			return err
		}
	}
	log, err := audit.Open(filepath.Join(*state, "audit.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	gw := &proxy.Gateway{Callers: callers.Open(filepath.Join(*state, "tokens.json")), Audit: log, Upstream: upstream}
	// The file may be replaced while the daemon runs, so it is hashed now.
	var binarySHA string
	if self, err := selfPath(); err == nil {
		binarySHA, _ = install.FileSHA256(self)
	}
	srv, err := control.New(control.Config{
		BinarySHA256: binarySHA, Program: control.ThisProgram(), Upgrade: *upgrades,
		State: *state, Public: *public, Socket: *socket, Gateway: gw, Audit: log,
		// On Linux, vakhter run gives the programs the CA file, so the new CA
		// needs no trust of the owner.
		CAWaits: layout.Manager == install.ManagerLaunchd,
		Resolve: resolve, Peer: socketPeer, Party: approveCfg.party, PageCert: pageCert, Name: approveCfg.gateway, Log: c.out,
		RelayClient: relayClient, AppleClient: appleClient,
	})
	if err != nil {
		return err
	}
	if err := srv.Load(ctx); err != nil {
		return err
	}
	controlLn, err := srv.Listen()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		controlLn.Close()
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	controlDone := make(chan error, 1)
	go func() {
		err := srv.Serve(ctx, controlLn)
		cancel() // a socket that stops makes the gateway stop: it could not be told what to do
		controlDone <- err
	}()
	if approveCfg.addr != "" {
		go c.keepApprove(ctx, srv, approveCfg)
	}

	httpSrv := &http.Server{Handler: gw}
	go func() {
		<-ctx.Done()
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		httpSrv.Shutdown(shutdown)
	}()
	fmt.Fprintf(c.out, "control socket: %s\nlistening on %s\n", *socket, ln.Addr())
	err = httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	cancel()
	return errors.Join(err, <-controlDone)
}

// keepApprove runs the approval page until ctx is done. At boot the tailnet
// address can be missing, and before the first `tailscale cert` the pair is
// missing, so a failed start is tried again, first after a second and then
// with longer waits up to 30 seconds: setup waits for the page, and the
// first retry comes soon after it makes the certificate. Each new error is
// logged once.
func (c *cli) keepApprove(ctx context.Context, srv *control.Server, a approveSettings) {
	h := approve.Handler(srv)
	last := ""
	wait := time.Second
	for {
		err := serveApprove(ctx, a.addr, a.certFile, a.keyFile, h)
		if ctx.Err() != nil {
			return
		}
		if err != nil && err.Error() != last {
			last = err.Error()
			fmt.Fprintf(c.out, "approval page: %v; trying again\n", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, 30*time.Second)
	}
}

// parseApprove checks the flags of the approval page: a name and an address
// go together, and the passkey address must fit the name.
func parseApprove(state, name, addr, rpID string) (approveSettings, error) {
	a := approveSettings{certFile: filepath.Join(state, "approve.crt"), keyFile: filepath.Join(state, "approve.key")}
	if name == "" && addr == "" {
		if rpID != "" {
			return a, errors.New("--approve-rp-id needs --approve-name and --approve-addr")
		}
		return a, nil
	}
	if name == "" || addr == "" {
		return a, errors.New("--approve-name and --approve-addr go together")
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return a, fmt.Errorf("--approve-addr %q: %w", addr, err)
	}
	a.party, err = proof.NewParty(name, rpID, port)
	if err != nil {
		return a, fmt.Errorf("--approve-rp-id: %w", err)
	}
	a.addr = addr
	a.gateway, _, _ = strings.Cut(name, ".")
	return a, nil
}

// checkLoopback keeps the proxy off the network: it tunnels to any host.
func checkLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("--listen %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("--listen %q: the host must be a loopback IP address", addr)
	}
	return nil
}
