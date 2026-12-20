package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/proc"
	"github.com/glebglazov/vakhter/internal/sshagent"
)

// ownerAgentOptions is the command line of the owner SSH agent.
type ownerAgentOptions struct {
	gateway, listen, tokenFile string
	onlyUID                    int  // -1: any user
	setenv                     bool // set launchd's SSH_AUTH_SOCK to listen
}

// serveOwnerAgent is the owner SSH agent: it serves the keys of the owner's
// token on a fixed socket, for as long as it runs, to each process of the
// owner that no agent session started. Its LaunchAgent loads in the session
// of each user who logs in, so a user who is not onlyUID exits at once.
func (c *cli) serveOwnerAgent(ctx context.Context, o ownerAgentOptions) error {
	if o.onlyUID >= 0 && os.Getuid() != o.onlyUID {
		return nil
	}
	ln, err := listenOwnerSocket(o.listen)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	if o.setenv {
		// Only the apps that start after this get the socket. A failure
		// leaves the agent for the apps that are told the socket by hand.
		if err := setLaunchdEnv(authSockVar, o.listen); err != nil {
			fmt.Fprintf(c.errOut, "vakhter ssh-agent: apps do not get %s: %v\n", authSockVar, err)
		}
	}
	if _, err := fmt.Fprintf(c.out, "%s=%s\n", authSockVar, o.listen); err != nil {
		ln.Close()
		return err
	}
	// The client's own line is enough; see sshAgent.
	log.SetOutput(io.Discard)
	a := &ownerAgent{gateway: o.gateway, tokenFile: o.tokenFile, uid: os.Getuid(), procs: kernelProcs{}, peer: control.ReadPeer, log: c.errOut}
	return a.serve(ln)
}

// installSSHAgent is a step of setup: the LaunchAgent of the owner SSH agent,
// with the token file of the human caller. restart starts a running agent
// again, for a new binary. Shells have their own agents, so a failure here
// gets a note and does not stop the setup.
func (c *cli) installSSHAgent(owner account, tokenFile string, restart bool) {
	rep, err := install.InstallSSHAgent(system, agents, layout, install.SSHAgentOptions{
		Owner: owner.uid, OwnerHome: owner.home, TokenFile: tokenFile, Restart: restart,
	})
	fresh := false
	for _, s := range rep.Steps {
		c.done(s.Already, s.Name)
		fresh = fresh || !s.Already
	}
	switch {
	case err != nil:
		fmt.Fprintf(c.errOut, "the owner SSH agent is not set up: %v\nApps cannot use your SSH keys. Run sudo vakhter setup again when this is fixed.\n", err)
	case rep.NotRunning != "":
		fmt.Fprintf(c.out, "! the owner SSH agent does not run yet: %s\n", rep.NotRunning)
	case fresh:
		fmt.Fprintln(c.out, "  Apps that start from now on use your SSH keys through it: quit and start again each app that runs now and uses ssh.")
	}
}

// setLaunchdEnv sets a variable in launchd's environment for the user's
// session: each app that launchd starts after this gets it. Tests replace it,
// so that they do not change the session of the person who runs them.
var setLaunchdEnv = func(name, value string) error {
	out, err := exec.Command("launchctl", "setenv", name, value).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl setenv: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// listenOwnerSocket listens on path with mode 0600, in a folder of mode 0700.
// A socket file that nothing answers on is from a run that crashed, and it is
// replaced. A socket that answers belongs to an agent that still runs.
func listenOwnerSocket(path string) (*net.UnixListener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("%s is there and is not a socket", path)
		}
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			conn.Close()
			return nil, fmt.Errorf("another SSH agent serves %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// procTree is what the peer check reads from the kernel about a process.
// Tests give a fake tree.
type procTree interface {
	Parent(pid int) (int, error)
	UID(pid int) (int, error)
	Env(pid int) ([]string, error)
}

type kernelProcs struct{}

func (kernelProcs) Parent(pid int) (int, error)   { return proc.Parent(pid) }
func (kernelProcs) UID(pid int) (int, error)      { return proc.UID(pid) }
func (kernelProcs) Env(pid int) ([]string, error) { return proc.Env(pid) }

// ownerAgent serves the connections of the owner SSH agent. Each connection
// gets the token that is in the token file when it connects, so a new token
// from vakhter token issue needs no restart.
type ownerAgent struct {
	gateway   string
	tokenFile string
	uid       int // the owner: a peer must run as this uid
	procs     procTree
	peer      func(*net.UnixConn) (control.Peer, error)
	log       io.Writer // one line for each refused connection
}

func (a *ownerAgent) serve(ln *net.UnixListener) error {
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go a.handle(conn)
	}
}

func (a *ownerAgent) handle(conn *net.UnixConn) {
	p, err := a.peer(conn)
	if err != nil {
		fmt.Fprintf(a.log, "vakhter ssh-agent: refused a connection: cannot read its peer: %v\n", err)
		conn.Close()
		return
	}
	if err := a.admit(p); err != nil {
		fmt.Fprintf(a.log, "vakhter ssh-agent: refused pid %d: %v\n", p.PID, err)
		conn.Close()
		return
	}
	token, err := readTokenFile(a.tokenFile)
	if err != nil {
		fmt.Fprintf(a.log, "vakhter ssh-agent: refused pid %d: %v\n", p.PID, err)
		conn.Close()
		return
	}
	(&sshagent.Client{Gateway: a.gateway, Token: token, Log: a.log}).ServeConn(conn)
}

// maxAncestors bounds the walk up the parents of a peer.
const maxAncestors = 256

// admit is the peer check of the owner SSH agent. It gives nil for a process
// that may use the owner's keys, else the reason for the refusal. The peer
// must run as the owner, and neither it nor a parent of it, up to launchd,
// may be an agent process by the rule of vakhter run. The environment of a
// process of the owner that cannot be read refuses the peer. A parent of
// another user, such as login, is passed by: an agent cannot mark it without
// root, and the walk goes on above it. An empty environment tells nothing,
// because macOS gives none for a program of the system (see proc.Env).
func (a *ownerAgent) admit(p control.Peer) error {
	if p.UID != a.uid {
		return fmt.Errorf("it runs as uid %d, not as the owner", p.UID)
	}
	if p.PID <= 1 {
		return errors.New("the kernel names no process for it")
	}
	pid := p.PID
	for range maxAncestors {
		if pid <= 1 {
			return nil
		}
		uid, err := a.procs.UID(pid)
		if err != nil {
			return fmt.Errorf("cannot read the user of pid %d: %v", pid, err)
		}
		if uid == a.uid {
			env, err := a.procs.Env(pid)
			if err != nil {
				return fmt.Errorf("cannot read the environment of pid %d: %v", pid, err)
			}
			if agentProcess(env) {
				return fmt.Errorf("pid %d is an agent process", pid)
			}
		}
		if pid, err = a.procs.Parent(pid); err != nil {
			return fmt.Errorf("cannot read a parent: %v", err)
		}
	}
	return fmt.Errorf("it has more than %d parents", maxAncestors)
}

// readTokenFile gives the token in a token file. Its errors name the file and
// never the content.
func readTokenFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("cannot read the token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("the token file %s is empty", path)
	}
	return token, nil
}
