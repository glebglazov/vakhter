// Command vakhter is the tool gateway: serve runs the forward proxy, token
// issue makes the gateway token of a caller, and run starts a command with its
// token references filled and its HTTPS sent through the gateway.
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
	"sort"
	"strings"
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

const usage = "usage: vakhter serve [--home DIR] [--listen ADDR] | vakhter token issue --as NAME [--ttl 12h] [--home DIR] | vakhter policy show [--as CALLER] [--home DIR] | vakhter run [--home DIR] [--proxy ADDR] -- CMD [ARGS...]"

func run(ctx context.Context, args []string, stdout io.Writer, resolve secrets.Resolver) error {
	switch {
	case len(args) >= 1 && args[0] == "serve":
		return serve(ctx, args[1:], stdout, resolve)
	case len(args) >= 2 && args[0] == "token" && args[1] == "issue":
		return issueToken(args[2:], stdout)
	case len(args) >= 1 && args[0] == "run":
		return runCommand(args[1:])
	case len(args) >= 2 && args[0] == "policy" && args[1] == "show":
		return showPolicy(args[2:], stdout)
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

	pol, err := loadPolicy(*home)
	if err != nil {
		return err
	}
	vault, err := secrets.Load(ctx, pol.GrantedReferences(), resolve)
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

// loadPolicy reads policy.d under the home. The single policy.yaml of the first
// version is not read, so a home that still has one gets a message and not a
// gateway that starts with a different policy than the one its owner wrote.
func loadPolicy(home string) (policy.Policy, error) {
	dir := filepath.Join(home, "policy.d")
	_, noDir := os.Stat(dir)
	if _, err := os.Stat(filepath.Join(home, "policy.yaml")); err == nil && noDir != nil {
		return policy.Policy{}, fmt.Errorf("%s is not read any more: move it into %s/ and write its tools with secrets: and the callers with grants:", filepath.Join(home, "policy.yaml"), dir)
	}
	return policy.Load(dir)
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
	as := fs.String("as", "", "name of the caller, as the policy lists it")
	ttl := fs.Duration("ttl", 0, "lifetime of the token; default: no expiry for a human, the session_ttl for an agent")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *home == "" {
		return errors.New("no home: pass --home")
	}
	if *as == "" {
		return errors.New("--as is required")
	}
	if *ttl < 0 {
		return errors.New("--ttl must not be negative")
	}
	pol, err := loadPolicy(*home)
	if err != nil {
		return err
	}
	caller, ok := pol.Caller(*as)
	if !ok {
		return fmt.Errorf("--as: the policy has no caller %q", *as)
	}
	lifetime, err := caller.TokenTTL(*ttl)
	if err != nil {
		return err
	}
	token, err := callers.Open(filepath.Join(*home, "tokens.json")).Issue(caller.Name, lifetime, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, token)
	return nil
}

// showPolicy prints the joined policy with the file of each entry. References
// are pointers, not secrets, so they may be printed.
func showPolicy(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("policy show", flag.ContinueOnError)
	home := homeFlag(fs)
	as := fs.String("as", "", "show what the calls of this caller get, host by host")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *home == "" {
		return errors.New("no home: pass --home")
	}
	pol, err := loadPolicy(*home)
	if err != nil {
		return err
	}
	if *as != "" {
		return showPolicyAs(pol, *as, stdout)
	}
	fmt.Fprintln(stdout, "tools:")
	for _, t := range pol.Tools {
		fmt.Fprintf(stdout, "  %s (%s)\n    hosts: %s\n    header: %s\n    secrets:\n", t.Name, t.File, strings.Join(t.Hosts, ", "), t.Header)
		for _, name := range sortedKeys(t.Secrets) {
			fmt.Fprintf(stdout, "      %s: %s\n", name, t.Secrets[name])
		}
	}
	fmt.Fprintln(stdout, "callers:")
	for _, c := range pol.Callers {
		fmt.Fprintf(stdout, "  %s (%s)\n    kind: %s\n", c.Name, c.File, c.Kind)
		if c.Kind == policy.Agent {
			fmt.Fprintf(stdout, "    session_ttl: %s\n", c.SessionTTL)
		}
		fmt.Fprintf(stdout, "    proof: %s\n    grants:\n", c.Proof)
		for _, tool := range sortedKeys(c.Grants) {
			fmt.Fprintf(stdout, "      %s: %s\n", tool, strings.Join(c.Grants[tool], ", "))
		}
	}
	return nil
}

// showPolicyAs prints what a call of one caller gets at each host.
func showPolicyAs(pol policy.Policy, name string, stdout io.Writer) error {
	caller, ok := pol.Caller(name)
	if !ok {
		return fmt.Errorf("--as: the policy has no caller %q", name)
	}
	for _, t := range pol.Tools {
		hosts := strings.Join(t.Hosts, ", ")
		names, ok := caller.Grants[t.Name]
		switch {
		case ok && len(names) == 1:
			fmt.Fprintf(stdout, "%s: last word of %s \u2192 %s/%s\n", hosts, t.Header, t.Name, names[0])
		case ok:
			fmt.Fprintf(stdout, "%s: last word of %s \u2192 %s/<pick>, pick #%s\n", hosts, t.Header, t.Name, strings.Join(names, " or #"))
		default:
			fmt.Fprintf(stdout, "%s: 403, no grant\n", hosts)
		}
	}
	fmt.Fprintln(stdout, "other hosts: blind tunnel")
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
