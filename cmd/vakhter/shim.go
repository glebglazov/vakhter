package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/glebglazov/vakhter/internal/runenv"
)

// Seams that tests swap.
var (
	// miseWhich asks mise which executable it gives for name.
	miseWhich = func(name string) (string, error) {
		mise, err := exec.LookPath("mise")
		if err != nil {
			return "", err
		}
		out, err := exec.Command(mise, "which", name).Output()
		return strings.TrimSpace(string(out)), err
	}
	// vakhterBinary is the vakhter executable, as a link-free path.
	vakhterBinary = executablePath
	// throughGateway runs path as cmd through the gateway.
	throughGateway = execThroughGateway
)

// shimMain runs the real command that the shim called name stands for, and
// returns an exit code only when it could not start it. With the gateway up
// the command runs as under `vakhter run`; with no gateway it runs plain, so a
// shim never makes a command fail that would work without it. An agent shim
// first makes the process a new agent session.
func shimMain(ctx context.Context, name string, args []string) int {
	self, err := vakhterBinary()
	if err != nil {
		fmt.Fprintln(os.Stderr, "vakhter:", err)
		return 1
	}
	home := defaultHome()
	skip := []string{shimsDir(home), agentShimsDir(home)}
	if strings.Contains(os.Args[0], "/") {
		skip = append(skip, filepath.Dir(os.Args[0]))
	}
	agent := resolved(filepath.Join(agentShimsDir(home), name)) == self
	if agent {
		if err := startAgentSession(name); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	real, err := findReal(name, os.Getenv("PATH"), skip, self)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 127
	}
	argv := append([]string{name}, args...)
	if isSocket(defaultSocket()) && (!agent || harnessReadsReference(name, os.Environ())) {
		err := throughGateway(ctx, defaultGatewayOpts(), real, argv)
		if err == nil {
			return 0
		}
		fmt.Fprintf(os.Stderr, "vakhter: %v; %s runs without the gateway\n", err, name)
	}
	// Exec returns only when it fails. The env stays as it is, PATH too, so
	// the children of the command meet the shims.
	if err = execCommand(real, argv, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		return 126
	}
	return 0
}

// The shims folders in the owner's vakhter home. Each holds links to vakhter;
// shell-init puts the agent shims first on PATH, then the shims.
func shimsDir(home string) string      { return filepath.Join(home, "shims") }
func agentShimsDir(home string) string { return filepath.Join(home, "agent-shims") }

// The names that setup makes shims for when a folder has none of its own.
var (
	defaultShims      = []string{"gh", "npm"}
	defaultAgentShims = []string{"claude", "codex", "opencode", "pi"}
)

// agentShimDepth counts the agent shims that ran one inside the other. A
// harness that starts another harness is fine at a small depth; a wrapper
// further on PATH that starts the agent shim again, by fork or exec, makes the
// count climb until the shim refuses.
const (
	agentShimDepth    = "VAKHTER_AGENT_SHIM_DEPTH"
	maxAgentShimDepth = 4
)

// startAgentSession makes this process and every command that it starts one
// new agent session of the harness name: VAKHTER_SESSION names it, and the
// owner's VAKHTER_TOKEN goes, so the agent cannot read it from its env.
func startAgentSession(name string) error {
	depth, _ := strconv.Atoi(os.Getenv(agentShimDepth))
	if depth >= maxAgentShimDepth {
		return fmt.Errorf("%s: the agent shim ran %d times inside itself: a wrapper of %s on PATH starts the agent shim again; remove that wrapper from PATH", name, depth, name)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	session := fmt.Sprintf("%s-%x-%x-%x-%x-%x", name, id[0:4], id[4:6], id[6:8], id[8:10], id[10:])
	if !sessionNamePattern.MatchString(session) {
		return fmt.Errorf("%s: the name is too long for an agent session", name)
	}
	os.Setenv(sessionVar, session)
	os.Setenv(agentShimDepth, strconv.Itoa(depth+1))
	os.Unsetenv(runenv.TokenVar)
	return nil
}

// harnessTokenVars are the env vars where a harness reads the key of its own
// model calls. When one holds a token reference, the harness runs through the
// gateway, which fills it with the session's token.
var harnessTokenVars = map[string][]string{
	"claude":   {"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"},
	"codex":    {"OPENAI_API_KEY"},
	"opencode": {"OPENCODE_API_KEY"},
	"pi":       {"OPENCODE_API_KEY"},
}

func harnessReadsReference(name string, environ []string) bool {
	return slices.ContainsFunc(harnessTokenVars[name], func(v string) bool {
		return runenv.IsReference(envValue(environ, v))
	})
}

func isSocket(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

// findReal is the first executable called name on pathEnv that is neither in a
// shim folder nor a link to vakhter. A mise shim folder gives its answer by
// `mise which`: a mise shim for a tool that mise does not provide hands the
// call to the next one on PATH, which would be the shim again.
func findReal(name, pathEnv string, shimDirs []string, self string) (string, error) {
	skipped := map[string]bool{}
	for _, d := range shimDirs {
		skipped[resolved(d)] = true
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" || skipped[resolved(dir)] {
			continue
		}
		cand := filepath.Join(dir, name)
		if !isExecutable(cand) {
			continue
		}
		if strings.HasSuffix(filepath.ToSlash(filepath.Clean(dir)), "/mise/shims") {
			p, err := miseWhich(name)
			if err == nil && p != "" && isExecutable(p) && resolved(p) != self {
				return p, nil
			}
			continue
		}
		if resolved(cand) == self {
			continue
		}
		return cand, nil
	}
	return "", fmt.Errorf("%s: no %s executable found", name, name)
}

func resolved(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

func isExecutable(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

// syncShims makes the shims of one folder match names: one link to vakhter
// for each name. It removes a link that points at a file called vakhter and
// is not listed, and leaves every other entry alone. With --agent the folder
// is the agent shims folder.
func (c *cli) syncShims(args []string) error {
	dir, agent := "", false
	var names []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--agent":
			agent = true
		case args[i] == "--dir" && i+1 < len(args):
			dir = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--dir="):
			dir = strings.TrimPrefix(args[i], "--dir=")
		case strings.HasPrefix(args[i], "-"):
			return fmt.Errorf("shims sync: unknown flag %s\n%s", args[i], usage)
		default:
			names = append(names, args[i])
		}
	}
	for _, n := range names {
		if n == "" || strings.Contains(n, "/") || strings.HasPrefix(n, "vakhter") {
			return fmt.Errorf("shims sync: %q is not a command name for a shim", n)
		}
	}
	if home := defaultHome(); dir == "" && home == "" {
		return errors.New("shims sync: no home: pass --dir")
	} else if dir == "" && agent {
		dir = agentShimsDir(home)
	} else if dir == "" {
		dir = shimsDir(home)
	}
	self, err := vakhterBinary()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
		link := filepath.Join(dir, n)
		if cur, err := os.Readlink(link); err == nil && cur == self {
			continue
		} else if err == nil {
			if filepath.Base(cur) != "vakhter" {
				return fmt.Errorf("shims sync: %s is a link that vakhter did not make", link)
			}
			os.Remove(link)
		} else if _, serr := os.Lstat(link); serr == nil {
			return fmt.Errorf("shims sync: %s exists and is not a link that vakhter made", link)
		}
		if err := os.Symlink(self, link); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if want[e.Name()] {
			continue
		}
		link := filepath.Join(dir, e.Name())
		if target, err := os.Readlink(link); err == nil && filepath.Base(target) == "vakhter" {
			if err := os.Remove(link); err != nil {
				return err
			}
		}
	}
	fmt.Fprintln(c.out, dir)
	return nil
}

// executablePath is this program with no link in its path. Started through a
// shim, os.Executable names the shim, and a child started from that name
// would run as the shim and not as vakhter.
func executablePath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}
