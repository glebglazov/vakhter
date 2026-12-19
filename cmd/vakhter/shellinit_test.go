package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
)

// shellInitHome is a temp HOME with the human token file of ann, and no gateway.
func shellInitHome(t *testing.T) (home, tokenFile string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("VAKHTER_SOCKET", filepath.Join(home, "no-socket"))
	tokenFile = filepath.Join(install.OwnerDataDir(home), "ann.token")
	os.MkdirAll(filepath.Dir(tokenFile), 0o700)
	os.WriteFile(tokenFile, []byte("vkt_ann-token\n"), 0o600)
	return home, tokenFile
}

func runShellInit(t *testing.T, args ...string) (stdout, stderr string) {
	t.Helper()
	var out, errOut strings.Builder
	if err := run(context.Background(), append([]string{"shell-init"}, args...), &cli{out: &out, errOut: &errOut}); err != nil {
		t.Fatal(err)
	}
	return out.String(), errOut.String()
}

func TestShellInitInAnAgentSessionGivesNoToken(t *testing.T) {
	for _, env := range [][2]string{{"VAKHTER_SESSION", "claude-1"}, {"CLAUDECODE", "1"}, {"VAKHTER_SESSION", "not a name"}} {
		shellInitHome(t)
		t.Setenv(env[0], env[1])
		out, _ := runShellInit(t, "zsh")
		if !strings.Contains(out, "unset VAKHTER_TOKEN") || strings.Contains(out, "export VAKHTER_TOKEN") || strings.Contains(out, "ann.token") {
			t.Errorf("%s=%s:\n%s", env[0], env[1], out)
		}
		os.Unsetenv(env[0])
	}
}

func TestShellInitWarnsThreeDaysBeforeTheTokenEnds(t *testing.T) {
	for _, tc := range []struct {
		left time.Duration
		warn bool
	}{{71 * time.Hour, true}, {-time.Hour, true}, {73 * time.Hour, false}} {
		_, file := shellInitHome(t)
		exp := time.Now().Add(tc.left)
		tokens := []control.TokenInfo{{ID: callers.TokenID("vkt_ann-token"), Name: "ann", Expires: &exp}}
		g := startFakeGateway(t, func(control.Request) []control.Reply { return []control.Reply{result(tokens)} })
		t.Setenv("VAKHTER_SOCKET", g.socket)
		out, errOut := runShellInit(t, "bash")
		if strings.Contains(out+errOut, "vkt_ann-token") {
			t.Fatal("shell-init printed the token")
		}
		if !strings.Contains(out, `export VAKHTER_TOKEN="$(cat '`+file+`' 2>/dev/null)"`) {
			t.Errorf("stdout:\n%s", out)
		}
		warned := strings.Contains(errOut, "the token of ann") && strings.Contains(errOut, "get a new one with: vakhter token issue --as ann")
		if warned != tc.warn {
			t.Errorf("%s left: stderr %q", tc.left, errOut)
		}
	}
}

// TestShellInitAndAgentShimsInARealShell does what a new user does: sync the
// agent shims, eval shell-init in the profile twice, then start a harness, in
// zsh and bash with a temp HOME and no gateway.
func TestShellInitAndAgentShimsInARealShell(t *testing.T) {
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "vakhter"), ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	home, tokenFile := shellInitHome(t)
	data := install.OwnerDataDir(home)
	real := t.TempDir()
	// The real harness prints what an agent would see.
	os.WriteFile(filepath.Join(real, "claude"), []byte("#!/bin/sh\necho \"session=$VAKHTER_SESSION token=${VAKHTER_TOKEN-none} args=$*\"\n"), 0o755)
	env := []string{"HOME=" + home, "USER=ann", "VAKHTER_SOCKET=" + filepath.Join(home, "no-socket"),
		"PATH=" + strings.Join([]string{bin, real, "/usr/bin", "/bin"}, ":")}
	sync := exec.Command(filepath.Join(bin, "vakhter"), "shims", "sync", "--agent", "claude")
	sync.Env = env
	if out, err := sync.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != agentShimsDir(data) {
		t.Fatalf("shims sync --agent: %v %s", err, out)
	}
	script := `eval "$(vakhter shell-init SHELL)"; eval "$(vakhter shell-init SHELL)"
echo "path=$PATH"
echo "token=$VAKHTER_TOKEN"
claude --version`
	session := regexp.MustCompile(`session=claude-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12} token=none args=--version`)
	for _, sh := range [][]string{{"zsh", "-f", "-c"}, {"bash", "--noprofile", "--norc", "-c"}} {
		path, err := exec.LookPath(sh[0])
		if err != nil {
			t.Logf("no %s: %v", sh[0], err)
			continue
		}
		cmd := exec.Command(path, append(sh[1:], strings.ReplaceAll(script, "SHELL", sh[0]))...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", sh[0], err, out)
		}
		wantPath := strings.Join([]string{agentShimsDir(data), shimsDir(data), bin, real, "/usr/bin", "/bin"}, ":")
		has(t, string(out), "path="+wantPath+"\n", "token=vkt_ann-token\n")
		if !session.Match(out) {
			t.Errorf("%s: the harness did not start as an agent session with no token:\n%s", sh[0], out)
		}
	}
	_ = tokenFile
}
