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

	"github.com/glebglazov/vakhter/internal/install"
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
	home := fs.String("home", defaultHome(), "the folder for the CA bundle that run makes")
	public := fs.String("public", install.DefaultLayout().Public, "the folder of the gateway's ca.pem")
	socket := fs.String("socket", defaultSocket(), "the gateway's control socket, for the token of an agent session")
	sessions := fs.String("sessions", sessionDir(), "the folder where the tokens of agent sessions are kept")
	proxyAddr := fs.String("proxy", install.ProxyAddr, "address of the tool gateway")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *home == "" {
		return errors.New("no home: pass --home")
	}
	cmd := fs.Args()
	if len(cmd) == 0 {
		return errors.New(usage)
	}

	opts := runenv.Options{
		Proxy:      *proxyAddr,
		CAPath:     filepath.Join(*public, runenv.CAFile),
		BundlePath: filepath.Join(*home, runenv.BundleFile),
	}
	// A Claude Code agent runs as the caller coding, with a token of its own for
	// this session, and not as the owner whose shell started it.
	environ, err := useSessionToken(ctx, os.Environ(), *socket, *sessions)
	if err != nil {
		return err
	}
	// The calls of the command carry the ID of its intent, so an approval on
	// use shows the owner what runs and why.
	opts.Intent = registerIntent(ctx, *socket, environ, cmd, os.Stderr)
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
	// ssh, git and ssh-keygen sign through the gateway with the caller's SSH keys.
	sock, err := startSSHAgent(ctx, *proxyAddr, environ)
	if err != nil {
		return err
	}
	if sock != "" {
		env = withAuthSock(env, sock)
	}
	path, err := exec.LookPath(cmd[0])
	if err != nil {
		return err
	}
	// Exec returns only when it fails.
	if err := execCommand(path, cmd, env); err != nil {
		return fmt.Errorf("exec %s: %w", cmd[0], err)
	}
	return nil
}
