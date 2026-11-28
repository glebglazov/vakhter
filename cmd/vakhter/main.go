// Command vakhter is the tool gateway: serve runs the forward proxy, and token
// issue makes the gateway token of a caller.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/gatewayca"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, secrets.OpCLI); err != nil {
		fmt.Fprintln(os.Stderr, "vakhter:", err)
		os.Exit(1)
	}
}

const usage = "usage: vakhter serve [--home DIR] [--listen ADDR] | vakhter token issue --name NAME --kind human|agent [--ttl 12h] [--home DIR]"

func run(ctx context.Context, args []string, stdout io.Writer, resolve secrets.Resolver) error {
	switch {
	case len(args) >= 1 && args[0] == "serve":
		return serve(ctx, args[1:], stdout, resolve)
	case len(args) >= 2 && args[0] == "token" && args[1] == "issue":
		return issueToken(args[2:], stdout)
	}
	return errors.New(usage)
}

func defaultHome() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "vakhter")
}

func homeFlag(fs *flag.FlagSet) *string {
	return fs.String("home", defaultHome(), "the vakhter home: policy, tokens, CA and audit log")
}

func serve(ctx context.Context, args []string, stdout io.Writer, resolve secrets.Resolver) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	home := homeFlag(fs)
	listen := fs.String("listen", "127.0.0.1:7841", "address to listen on; must be a loopback address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *home == "" {
		return errors.New("no home: pass --home")
	}
	if err := checkLoopback(*listen); err != nil {
		return err
	}

	pol, err := policy.Load(filepath.Join(*home, "policy.yaml"))
	if err != nil {
		return err
	}
	vault, err := secrets.Load(ctx, pol.References(), resolve)
	if err != nil {
		return err
	}
	ca, err := gatewayca.LoadOrCreate(*home, pol.Hosts())
	if err != nil {
		return err
	}
	log, err := audit.Open(filepath.Join(*home, "audit.log"))
	if err != nil {
		return err
	}
	defer log.Close()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	gw := &proxy.Gateway{Policy: pol, Vault: vault, Callers: callers.Open(filepath.Join(*home, "tokens.json")), CA: ca, Audit: log}
	srv := &http.Server{Handler: gw}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	fmt.Fprintf(stdout, "gateway CA: %s\nlistening on %s\n", ca.CertPath(), ln.Addr())
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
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

func issueToken(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("token issue", flag.ContinueOnError)
	home := homeFlag(fs)
	name := fs.String("name", "", "name of the caller")
	kindFlag := fs.String("kind", "", "kind of the caller: human or agent")
	ttl := fs.Duration("ttl", 0, "lifetime of the token; 0 means no expiry")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *home == "" {
		return errors.New("no home: pass --home")
	}
	if *name == "" {
		return errors.New("--name is required")
	}
	kind, err := callers.ParseKind(*kindFlag)
	if err != nil {
		return fmt.Errorf("--kind: %w", err)
	}
	if *ttl < 0 {
		return errors.New("--ttl must not be negative")
	}
	token, err := callers.Open(filepath.Join(*home, "tokens.json")).Issue(callers.Caller{Name: *name, Kind: kind}, *ttl, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, token)
	return nil
}
