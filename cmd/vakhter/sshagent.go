package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/glebglazov/vakhter/internal/runenv"
	"github.com/glebglazov/vakhter/internal/sshagent"
)

// authSockVar is the variable that ssh, git and ssh-keygen read for the agent socket.
const authSockVar = "SSH_AUTH_SOCK"

// sshAgent serves the ssh-agent protocol for the caller of the token. It
// prints SSH_AUTH_SOCK=PATH as its first line of stdout, then serves until a
// signal. With --with-parent it also stops when the process that started it
// ends: vakhter run starts it so, and then becomes the command it runs. With
// --listen it is the owner SSH agent (see serveOwnerAgent).
func (c *cli) sshAgent(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ssh-agent", flag.ContinueOnError)
	socket := fs.String("socket", defaultSocket(), "the gateway's control socket, for the token of an agent session")
	sessions := fs.String("sessions", sessionDir(), "the folder where the tokens of agent sessions are kept")
	gateway := fs.String("gateway", proxyAddr, "address of the tool gateway")
	withParent := fs.Bool("with-parent", false, "stop when the process that started this one ends, and use VAKHTER_TOKEN as it is")
	listen := fs.String("listen", "", "serve on this fixed socket, for the owner's apps, with the token in --token-file")
	tokenFile := fs.String("token-file", "", "with --listen: the human token file, read again for each connection")
	onlyUID := fs.Int("only-uid", -1, "with --listen: exit at once, with success, unless this process runs as this uid")
	setenv := fs.Bool("launchd-setenv", false, "with --listen: set SSH_AUTH_SOCK in launchd for the apps that start after this")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New(usage)
	}
	if *listen != "" {
		if *tokenFile == "" || *withParent {
			return errors.New("ssh-agent --listen takes --token-file, and not --with-parent")
		}
		return c.serveOwnerAgent(ctx, ownerAgentOptions{gateway: *gateway, listen: *listen, tokenFile: *tokenFile, onlyUID: *onlyUID, setenv: *setenv})
	}
	if *tokenFile != "" || *onlyUID >= 0 || *setenv {
		return errors.New("ssh-agent: --token-file, --only-uid and --launchd-setenv go with --listen")
	}
	environ := os.Environ()
	if !*withParent {
		var err error
		if environ, err = useSessionToken(ctx, environ, *socket, *sessions); err != nil {
			return err
		}
	}
	token := envToken(environ)
	if token == "" {
		return fmt.Errorf("%s is not set", runenv.TokenVar)
	}

	// A new folder of mode 0700 for each agent: only its user can reach the
	// socket, and no other agent can take its name.
	dir, err := os.MkdirTemp("", "vakhter-ssh-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return err
	}
	if _, err := fmt.Fprintf(c.out, "%s=%s\n", authSockVar, path); err != nil {
		ln.Close()
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if *withParent {
		go stopWithParent(ctx, cancel)
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	// The agent package logs each refusal a second time, as "agent N: ...";
	// the client's own line is enough.
	log.SetOutput(io.Discard)
	client := &sshagent.Client{Gateway: *gateway, Token: token, Log: c.errOut}
	// The agent that vakhter run starts serves one command, so its requests
	// carry that command's intent.
	if *withParent {
		client.Intent = envValue(environ, runenv.IntentVar)
	}
	return client.Serve(ln)
}

// stopWithParent cancels when this process gets a new parent, which is when
// the one that started it has ended.
func stopWithParent(ctx context.Context, cancel func()) {
	parent := os.Getppid()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if os.Getppid() != parent {
				cancel()
				return
			}
		}
	}
}

// startSSHAgent starts an SSH agent for the command that run starts, and gives
// its socket. It gives "" when the caller has no SSH key: then there is no
// agent, and the command keeps the SSH_AUTH_SOCK that it has. Tests swap it,
// so that they do not ask the gateway.
var startSSHAgent = func(ctx context.Context, gateway string, env []string) (string, error) {
	token := envToken(env)
	if token == "" {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// A gateway that cannot list keys (it is down, or older than SSH tools)
	// gives no agent, and the command runs as before.
	if keys, err := (&sshagent.Client{Gateway: gateway, Token: token}).List(ctx); err != nil || len(keys) == 0 {
		return "", nil
	}
	exe, err := executablePath()
	if err != nil {
		return "", err
	}
	cmd := exec.Command(exe, "ssh-agent", "--with-parent", "--gateway", gateway)
	cmd.Env = env
	cmd.Stderr = os.Stderr
	// Its own process group: a Ctrl-C to the command does not stop the agent
	// while the command still signs. The agent stops when run's process ends.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	line := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(out).ReadString('\n')
		line <- s
	}()
	select {
	case s := <-line:
		if sock, ok := strings.CutPrefix(strings.TrimSpace(s), authSockVar+"="); ok {
			return sock, cmd.Process.Release()
		}
	case <-ctx.Done():
	}
	cmd.Process.Kill()
	cmd.Wait()
	return "", errors.New("the SSH agent did not start")
}

// envToken is the gateway token in environ, or "".
func envToken(environ []string) string {
	token := ""
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, runenv.TokenVar+"="); ok {
			token = v
		}
	}
	return token
}

// withAuthSock gives env with SSH_AUTH_SOCK set to sock.
func withAuthSock(env []string, sock string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, authSockVar+"=") {
			out = append(out, kv)
		}
	}
	return append(out, authSockVar+"="+sock)
}
