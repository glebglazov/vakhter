package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

// newRepository is a git repository with a small vakhter, and a commit for each
// subject. It gives the commits, the oldest first.
func newRepository(t *testing.T, subjects ...string) (dir string, commits []string) {
	t.Helper()
	dir = t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=T", "-c", "user.email=t@fake.example", "-c", "commit.gpgsign=false"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(body), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "--quiet")
	write("go.mod", "module fake.example/vakhter\n\ngo 1.24\n")
	for _, s := range subjects {
		write("cmd/vakhter/main.go", "package main\n\nfunc main() { println(`"+s+"`) }\n")
		git("add", ".")
		git("commit", "--quiet", "-m", s)
		commits = append(commits, git("rev-parse", "HEAD"))
	}
	return dir, commits
}

// upgradeGateway is a gateway that keeps the files, and gives each computer the
// result in after when the release is signed.
type upgradeGateway struct {
	*fakeGateway
	mu     sync.Mutex
	states []control.GatewayState
	after  map[string]upgrade.Result
	files  map[release.Target][]byte
	offer  *release.Content
	more   func(control.Request) any // for the other operations
}

// sign is what the gateways do once the owner approved the release.
func (g *upgradeGateway) sign(c *release.Content) {
	g.offer = c
	for i, s := range g.states {
		if u, ok := g.after[s.Name]; ok {
			g.states[i].Upgrade = &u
			if u.Outcome == upgrade.Installed {
				g.states[i].Program = control.Program{Commit: c.Commit}
			}
		}
	}
}

func newUpgradeGateway(t *testing.T, states []control.GatewayState, after map[string]upgrade.Result) *upgradeGateway {
	t.Helper()
	fakeRefuseAgent(t, nil)
	oldLayout := layout
	layout.Root = t.TempDir() // the Mac of the developer can have the app
	t.Cleanup(func() { layout = oldLayout })
	wait, poll, root := upgradeWait, upgradePoll, isRoot
	upgradeWait, upgradePoll, isRoot = 300*time.Millisecond, 5*time.Millisecond, func() bool { return false }
	t.Cleanup(func() { upgradeWait, upgradePoll, isRoot = wait, poll, root })
	g := &upgradeGateway{states: states, after: after, files: map[release.Target][]byte{}}
	g.fakeGateway = startFakeGateway(t, func(r control.Request) []control.Reply {
		g.mu.Lock()
		defer g.mu.Unlock()
		switch r.Op {
		case "gateways":
			return []control.Reply{result(g.states)}
		case "release.put":
			var a control.ReleasePutArgs
			json.Unmarshal(r.Args, &a)
			if a.Offset == int64(len(g.files[a.Target])) {
				g.files[a.Target] = append(g.files[a.Target], a.Data...)
			}
			return []control.Reply{result(control.ReleasePutResult{Has: int64(len(g.files[a.Target]))})}
		case "release.offer":
			var c release.Content
			json.Unmarshal(r.Args, &c)
			g.sign(&c)
			return []control.Reply{result(control.ReleaseOfferResult{Number: 4})}
		}
		if g.more != nil {
			return []control.Reply{result(g.more(r))}
		}
		return []control.Reply{{Error: "unknown operation " + r.Op}}
	})
	return g
}

func computer(name, commit string) control.GatewayState {
	return control.GatewayState{Name: name, Program: control.Program{Commit: commit}, Target: "darwin/arm64", Upgrade: &upgrade.Result{Release: 3}}
}

func TestUpgradeBuildsSignsAndTellsAboutEachComputer(t *testing.T) {
	repo, commits := newRepository(t, "First", "Second", "Third", "Fourth")
	server := computer("server", commits[1])
	server.Target = "linux/arm64"
	g := newUpgradeGateway(t, []control.GatewayState{
		computer("mac", commits[2]), server, {Name: "laptop", Error: "no answer in 5s"}, {Name: "new", Program: control.Program{Commit: commits[2]}},
	}, map[string]upgrade.Result{"mac": {Release: 4, Outcome: upgrade.Installed}, "server": {Release: 4, Outcome: upgrade.Installed}})

	out, errOut, err := runCLI(g.fakeGateway, "upgrade", "--from", repo)
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	for _, want := range []string{"Release 4 is signed", "✓ mac: runs commit " + commits[3][:7], "✓ server: runs"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	code := g.offer.Code()
	for _, want := range []string{"laptop does not answer now", "new has no upgrader", "no vakhter app for the Mac", "same code: " + code[:4] + " " + code[4:8] + " " + code[8:12] + " " + code[12:]} {
		if !strings.Contains(errOut, want) {
			t.Errorf("no %q in:\n%s", want, errOut)
		}
	}
	if g.offer.Commit != commits[3] || !slices.Equal(g.offer.Changes, []string{"Fourth", "Third"}) {
		t.Errorf("the release is %s with %q: want the newest commit, and what the oldest computer lacks", g.offer.Commit, g.offer.Changes)
	}
	if got := slices.Sorted(maps.Keys(g.offer.Files)); !slices.Equal(got, []release.Target{"darwin/arm64", "linux/amd64", "linux/arm64"}) {
		t.Errorf("the release is for %v", got)
	}
	for target, f := range g.offer.Files {
		if data := g.files[target]; f.Size != int64(len(data)) || f.Hash != approval.Hash(sha256.Sum256(data)) {
			t.Errorf("the gateway has another file for %s than the release names", target)
		}
	}
	if !bytes.HasPrefix(g.files["linux/amd64"], []byte("\x7fELF")) {
		t.Error("the file for linux is no Linux program")
	}
}

func TestUpgradeFailsWhenAComputerWentBackOrSaysNothing(t *testing.T) {
	repo, commits := newRepository(t, "First", "Second")
	for _, c := range []struct {
		name      string
		after     map[string]upgrade.Result
		out, fail string
	}{
		{"back", map[string]upgrade.Result{"mac": {Release: 4, Commit: commits[1], Outcome: upgrade.WentBack, Reason: "it does not answer"}},
			"✗ mac: release 4 (" + commits[1][:7] + ") did not start, so the old program runs again: it does not answer", "failed on 1"},
		{"silent", nil, "", "no result yet from mac"},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := newUpgradeGateway(t, []control.GatewayState{computer("mac", commits[0])}, c.after)
			out, _, err := runCLI(g.fakeGateway, "upgrade", "--from", repo)
			if err == nil || !strings.Contains(err.Error(), c.fail) || !strings.Contains(out, c.out) {
				t.Errorf("%v\n%s", err, out)
			}
		})
	}
}

func TestUpgradeOffersNothingWhen(t *testing.T) {
	repo, commits := newRepository(t, "First")
	for _, c := range []struct {
		name, commit, says string
		change             func(*control.GatewayState)
	}{
		{name: "each computer has the commit", commit: commits[0], says: "Nothing to do"},
		{name: "no computer has an upgrader", commit: "", says: "no computer that answers has an upgrader", change: func(g *control.GatewayState) { g.Upgrade = nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			state := computer("mac", c.commit)
			if c.change != nil {
				c.change(&state)
			}
			g := newUpgradeGateway(t, []control.GatewayState{state}, nil)
			out, _, err := runCLI(g.fakeGateway, "upgrade", "--from", repo)
			if err != nil {
				out += err.Error()
			}
			if !strings.Contains(out, c.says) || g.offer != nil {
				t.Errorf("offered %v, and said: %s", g.offer, out)
			}
		})
	}
}

func TestAnAgentCannotRunUpgrade(t *testing.T) {
	g := newUpgradeGateway(t, []control.GatewayState{computer("mac", "")}, nil)
	fakeRefuseAgent(t, errors.New("pid 7 is an agent process"))
	if _, _, err := runCLI(g.fakeGateway, "upgrade"); err == nil || !strings.Contains(err.Error(), "not an agent") {
		t.Errorf("%v", err)
	}
	if len(g.asked("gateways")) != 0 {
		t.Error("the gateway got the request of an agent")
	}
}
