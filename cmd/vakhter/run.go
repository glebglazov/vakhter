package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/glebglazov/vakhter/internal/gatewayca"
	"github.com/glebglazov/vakhter/internal/runenv"
)

// execCommand replaces the process; tests swap it to see what would run.
var execCommand = syscall.Exec

// rootsFallbacks are where the public CA roots are on macOS and on Linux.
var rootsFallbacks = []string{"/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"}

// runCommand starts a command with its token references filled and its HTTPS
// sent through the tool gateway. It replaces the process, so signals and the
// exit code are the command's own. When the caller has SSH keys, it starts
// an SSH agent for them and points SSH_AUTH_SOCK at it. Under a Claude Code agent it uses the
// token of that agent session and not VAKHTER_TOKEN.
func runCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	o := defaultGatewayOpts()
	fs.StringVar(&o.home, "home", o.home, "the folder for the CA bundle that run makes")
	fs.StringVar(&o.public, "public", o.public, "the folder of the gateway's ca.pem")
	fs.StringVar(&o.socket, "socket", o.socket, "the gateway's control socket, for the token of an agent session")
	fs.StringVar(&o.sessions, "sessions", o.sessions, "the folder where the tokens of agent sessions are kept")
	fs.StringVar(&o.proxy, "proxy", o.proxy, "address of the tool gateway")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmd := fs.Args()
	if len(cmd) == 0 {
		return errors.New(usage)
	}
	return execThroughGateway(ctx, o, "", cmd)
}

// gatewayOpts are the places that a command run through the gateway needs.
type gatewayOpts struct {
	home     string // the CA bundle that run makes
	public   string // the folder of the gateway's ca.pem
	socket   string // the control socket, for the token of an agent session
	sessions string // where the tokens of agent sessions are kept
	proxy    string // address of the tool gateway
}

func defaultGatewayOpts() gatewayOpts {
	return gatewayOpts{
		home:     defaultHome(),
		public:   layout.At(layout.Public),
		socket:   defaultSocket(),
		sessions: sessionDir(),
		proxy:    proxyAddr,
	}
}

// trustFile is what programs trust besides the public roots: the gateway CA, and
// with it the roots of the iPhones and iPads once there is one.
func trustFile(public string) string {
	path := filepath.Join(public, gatewayca.TrustFile)
	if _, err := os.Stat(path); err != nil {
		return filepath.Join(public, runenv.CAFile)
	}
	return path
}

// execThroughGateway replaces the process with cmd, run with its token
// references filled and its HTTPS sent through the gateway. path is the
// executable to run; empty means look cmd[0] up on PATH. It returns only when
// it fails, and every error before the exec leaves the command not started.
func execThroughGateway(ctx context.Context, o gatewayOpts, path string, cmd []string) error {
	if o.home == "" {
		return errors.New("no home: pass --home")
	}
	opts := runenv.Options{
		Proxy:      o.proxy,
		CAPath:     trustFile(o.public),
		BundlePath: filepath.Join(o.home, runenv.BundleFile),
	}
	// A Claude Code agent runs as the caller coding, with a token of its own for
	// this session, and not as the owner whose shell started it.
	environ, err := useSessionToken(ctx, os.Environ(), o.socket, o.sessions)
	if err != nil {
		return err
	}
	// The calls of the command carry the ID of its intent, so an approval on
	// use shows the owner what runs and why.
	opts.Intent = registerIntent(ctx, o.socket, environ, cmd, os.Stderr)
	env, err := runenv.Fill(environ, opts)
	if err != nil {
		return err
	}
	roots, err := runenv.BaseRoots(environ, opts.BundlePath, rootsFallbacks)
	if err != nil {
		return err
	}
	if err := runenv.WriteBundle(opts.BundlePath, roots, opts.CAPath); err != nil {
		return err
	}
	// ssh, git and ssh-keygen sign through the gateway with the caller's SSH
	// keys. The agent gets env and not environ, because env has the intent.
	sock, err := startSSHAgent(ctx, o.proxy, env)
	if err != nil {
		return err
	}
	if sock != "" {
		env = withAuthSock(env, sock)
	}
	if path == "" {
		if path, err = exec.LookPath(cmd[0]); err != nil {
			return err
		}
	}
	// Exec returns only when it fails.
	if err := execCommand(path, cmd, env); err != nil {
		return fmt.Errorf("exec %s: %w", cmd[0], err)
	}
	return nil
}
