package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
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

// approveSettings is what the approval page needs from the flags of serve.
type approveSettings struct {
	party    proof.Party
	addr     string
	certFile string
	keyFile  string
	from     []netip.Addr
}

// serve runs the forward proxy on loopback and the control socket. It runs as
// the system user, from the root-owned binary; the state folder is its own.
func (c *cli) serve(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	state := fs.String("state", "", "the private folder: policy, tokens, CA key, secret zeros, audit log")
	public := fs.String("public", "", "the public folder: ca.pem")
	socket := fs.String("socket", filepath.Join(install.DefaultLayout().SocketDir, install.SocketName), "the control socket")
	listen := fs.String("listen", install.ProxyAddr, "address of the proxy; must be a loopback address")
	approveName := fs.String("approve-name", "", "tailnet name of the approval page")
	approveAddr := fs.String("approve-addr", "", "tailnet ip:port of the approval page")
	approveFrom := fs.String("approve-from", "", "comma list of the tailnet IPs that may post to the approval page")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *state == "" || *public == "" {
		return errors.New("serve needs --state and --public")
	}
	if err := checkLoopback(*listen); err != nil {
		return err
	}
	approveCfg, err := parseApprove(*state, *approveName, *approveAddr, *approveFrom)
	if err != nil {
		return err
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
	gw := &proxy.Gateway{Callers: callers.Open(filepath.Join(*state, "tokens.json")), Audit: log}
	srv, err := control.New(control.Config{
		State: *state, Public: *public, Socket: *socket, Gateway: gw, Audit: log,
		Resolve: resolve, Party: approveCfg.party, Log: c.out,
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
// missing, so a failed start is tried again; each new error is logged once.
func (c *cli) keepApprove(ctx context.Context, srv *control.Server, a approveSettings) {
	h := approve.Handler(srv, a.from)
	last := ""
	for {
		err := approve.Serve(ctx, a.addr, a.certFile, a.keyFile, h)
		if ctx.Err() != nil {
			return
		}
		if err != nil && err.Error() != last {
			last = err.Error()
			fmt.Fprintf(c.out, "approval page: %v; trying again every 30s\n", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// parseApprove checks the flags of the approval page: a name and an address
// go together, and the posting IPs must be IPs.
func parseApprove(state, name, addr, from string) (approveSettings, error) {
	a := approveSettings{certFile: filepath.Join(state, "approve.crt"), keyFile: filepath.Join(state, "approve.key")}
	for _, f := range strings.Split(from, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		ip, err := netip.ParseAddr(f)
		if err != nil {
			return a, fmt.Errorf("--approve-from %q: not an IP address", f)
		}
		a.from = append(a.from, ip)
	}
	if name == "" && addr == "" {
		return a, nil
	}
	if name == "" || addr == "" {
		return a, errors.New("--approve-name and --approve-addr go together")
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return a, fmt.Errorf("--approve-addr %q: %w", addr, err)
	}
	a.addr = addr
	a.party = proof.Party{ID: name, Origin: "https://" + name}
	if port != "443" {
		a.party.Origin += ":" + port
	}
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
