package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/runenv"
)

// agentCaller is the policy caller that every Claude Code session runs as.
const agentCaller = "coding"

// sessionNamePattern is what the gateway takes as an agent session's name.
var sessionNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// sessionVar names the agent session that an agent shim started. The agent
// shim of a harness (Claude Code, Codex, OpenCode, pi) sets it before the
// harness runs, so the harness and every command it starts share one session.
const sessionVar = "VAKHTER_SESSION"

// agentSession says which agent session this process belongs to:
// VAKHTER_SESSION, or else the Claude Code session, which Claude Code names
// with CLAUDECODE=1 and CLAUDE_CODE_SESSION_ID in every command that its agent
// starts. None set: it is not an agent, and the caller's own token applies.
func agentSession(environ []string) (session string, isAgent bool, err error) {
	var named, code, id string
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, sessionVar+"="); ok {
			named = v
		}
		if v, ok := strings.CutPrefix(kv, "CLAUDECODE="); ok {
			code = v
		}
		if v, ok := strings.CutPrefix(kv, "CLAUDE_CODE_SESSION_ID="); ok {
			id = v
		}
	}
	from := sessionVar
	switch {
	case named != "":
		id = named
	case code == "1" && id != "":
		from = "CLAUDE_CODE_SESSION_ID"
	default:
		return "", false, nil
	}
	if !sessionNamePattern.MatchString(id) {
		return "", false, fmt.Errorf("%s is not a valid session name", from)
	}
	return id, true, nil
}

// agentProcess says whether an agent runs this process, so that it must not
// get the owner's token: an agent session, a session name that is not valid,
// or Claude Code with no session ID.
func agentProcess(environ []string) bool {
	_, isAgent, err := agentSession(environ)
	return isAgent || err != nil || envValue(environ, "CLAUDECODE") == "1"
}

// tokenGateway is the part of the control socket that a session token needs.
type tokenGateway interface {
	List(ctx context.Context) ([]control.TokenInfo, error)
	Issue(ctx context.Context, as, session string) (control.IssueResult, error)
}

// socketGateway asks the gateway over its control socket. The gateway issues
// an agent's token with no proof, so nothing here waits for the owner.
type socketGateway struct{ socket string }

func (g socketGateway) List(ctx context.Context) ([]control.TokenInfo, error) {
	return control.Call[[]control.TokenInfo](ctx, g.socket, "token.list", nil, nil)
}

func (g socketGateway) Issue(ctx context.Context, as, session string) (control.IssueResult, error) {
	args := control.IssueArgs{As: as, Session: session, Label: sessionLabel(ctx, os.Environ())}
	return control.Call[control.IssueResult](ctx, g.socket, "token.issue", args, nil)
}

const (
	// labelVar names an agent session for the owner.
	labelVar = "VAKHTER_LABEL"
	// labelCommandVar is a shell command whose first line of output names it. A
	// name that changes while the session runs, such as a title in another
	// tool, is then always the newest one.
	labelCommandVar = "VAKHTER_LABEL_COMMAND"
	// labelWait bounds the label command, for each command with a reason waits
	// for it.
	labelWait = time.Second
)

// sessionLabel is the name that an approval on use shows for the agent
// session: VAKHTER_LABEL, or else what VAKHTER_LABEL_COMMAND prints, or else
// the name of the tmux session of the pane where the harness runs. "" when
// none is there.
func sessionLabel(ctx context.Context, environ []string) string {
	if v := envValue(environ, labelVar); v != "" {
		return v
	}
	if v := commandLabel(ctx, environ); v != "" {
		return v
	}
	pane := envValue(environ, "TMUX_PANE")
	if pane == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "tmux", "display-message", "-p", "-t", pane, "#S").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// commandLabel runs the label command with sh. The command gets no gateway
// token and no reason, so it cannot ask for an approval of its own. It gives ""
// when the command fails or is too slow.
func commandLabel(ctx context.Context, environ []string) string {
	line := envValue(environ, labelCommandVar)
	if line == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, labelWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", line)
	cmd.Env = slices.DeleteFunc(slices.Clone(environ), func(kv string) bool {
		return strings.HasPrefix(kv, runenv.TokenVar+"=") || strings.HasPrefix(kv, proxy.ReasonVar+"=")
	})
	cmd.WaitDelay = 100 * time.Millisecond // a child of the shell can hold the output open
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	first, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return strings.TrimSpace(first)
}

// claudeHarness names Claude Code in an intent, as an agent shim does in a
// session name.
const claudeHarness = "claude"

// sessionHarness is the harness of an agent session whose name does not tell
// it: a Claude Code that no agent shim started. "" for every other process.
func sessionHarness(environ []string) string {
	if envValue(environ, sessionVar) == "" && envValue(environ, "CLAUDECODE") == "1" {
		return claudeHarness
	}
	return ""
}

// newGateway is a variable so that a test puts its own gateway in place of the socket.
var newGateway = func(socket string) tokenGateway { return socketGateway{socket} }

// sessionToken is the gateway token of one agent session. The first call of a
// session gets a `coding` token from the gateway and keeps it in the owner's
// cache folder, mode 0600, under the session's name. Later calls read it. The
// gateway says when a token ends, because each use moves its end: a token
// that has ended, or that the gateway no longer knows (it was revoked), gives
// way to a new one. Calls of one session that start together take a lock, so
// they share one token.
func sessionToken(ctx context.Context, gw tokenGateway, dir, session string, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	lock, err := os.OpenFile(filepath.Join(dir, session+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return "", err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	known, err := gw.List(ctx)
	if err != nil {
		return "", err
	}
	live := map[string]bool{}
	for _, t := range known {
		live[t.ID] = t.Expires == nil || t.Expires.After(now.Add(time.Minute))
	}
	path := filepath.Join(dir, session+".token")
	if token, ok := readSaved(path); ok && live[callers.TokenID(token)] {
		return token, nil
	}
	res, err := gw.Issue(ctx, agentCaller, session)
	if err != nil {
		return "", err
	}
	if err := writeSaved(path, res.Token); err != nil {
		return "", err
	}
	live[callers.TokenID(res.Token)] = true
	forgetEnded(dir, live)
	return res.Token, nil
}

// saved is the content of a session's token file. A file of an older version
// also has the token's end at issue, which no longer tells when it ends.
type saved struct {
	Token string `json:"token"`
}

func readSaved(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	var s saved
	// A file that does not parse is treated as absent: its error text could
	// quote the token.
	if json.Unmarshal(data, &s) != nil || s.Token == "" {
		return "", false
	}
	return s.Token, true
}

// writeSaved replaces the file in one rename, so a reader sees a whole token.
func writeSaved(path, token string) error {
	data, err := json.Marshal(saved{Token: token})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".token-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// forgetEnded removes the files of sessions whose token the gateway no longer
// takes, so the folder does not grow with each session. live maps the ID of
// each token that the gateway knows to whether it still works.
func forgetEnded(dir string, live map[string]bool) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		name := e.Name()
		session, ok := strings.CutSuffix(name, ".token")
		if !ok || strings.HasPrefix(name, ".") {
			continue
		}
		if token, ok := readSaved(filepath.Join(dir, name)); !ok || !live[callers.TokenID(token)] {
			os.Remove(filepath.Join(dir, name))
			os.Remove(filepath.Join(dir, session+".lock"))
		}
	}
}

// useSessionToken puts the token of the agent session in environ in place of
// VAKHTER_TOKEN, when environ says that an agent runs this. Otherwise environ
// stays as it is.
func useSessionToken(ctx context.Context, environ []string, socket, dir string) ([]string, error) {
	session, isAgent, err := agentSession(environ)
	if err != nil || !isAgent {
		return environ, err
	}
	token, err := sessionToken(ctx, newGateway(socket), dir, session, time.Now())
	if err != nil {
		return nil, fmt.Errorf("cannot get a %s token for agent session %s: %w", agentCaller, session, err)
	}
	out := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		if !strings.HasPrefix(kv, runenv.TokenVar+"=") {
			out = append(out, kv)
		}
	}
	return append(out, runenv.TokenVar+"="+token), nil
}

// sessionDir is where the tokens of agent sessions are kept.
func sessionDir() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "vakhter", "sessions")
}
