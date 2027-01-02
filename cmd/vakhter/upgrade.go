package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/release"
)

const vakhterRepository = "https://github.com/glebglazov/vakhter"

// How long the command waits for the computers after the approval, and how often
// it asks. A computer that goes back needs a trial of 90 s and a second install.
// Variables, so that a test does not wait.
var (
	upgradeWait = 10 * time.Minute
	upgradePoll = 3 * time.Second
)

// upgradeTargets are the computers that a release can be for. The first two are
// in each release, so a computer that does not answer now finds its program too.
var upgradeTargets = []release.Target{"darwin/arm64", "linux/amd64", "darwin/amd64", "linux/arm64"}

const alwaysBuilt = 2

// upgrade is `vakhter upgrade`: it builds the newest commit, asks an iPhone or
// iPad to sign it, and waits until each computer says what came of it. The
// upgrader of each computer does the install.
func (c *cli) upgrade(ctx context.Context, args []string) error {
	fs, f := newFlags("upgrade")
	from := fs.String("from", vakhterRepository, "the repository to build: an address, or a folder with a clone")
	noApp := fs.Bool("no-app", false, "leave the Mac app out of the release")
	noTestFlight := fs.Bool("no-testflight", false, "do not upload the iPhone app to TestFlight")
	rest, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return errors.New("usage: vakhter upgrade [--from REPOSITORY] [--no-app] [--no-testflight]")
	}
	// As in secretsSync, this stops a mistake. The approval is what protects.
	if err := refuseAgent(); err != nil {
		return fmt.Errorf("only you can run upgrade, not an agent: %w", err)
	}
	if isRoot() {
		return errors.New("run vakhter upgrade as yourself, without sudo: it needs no root")
	}
	states, err := askSoon[[]control.GatewayState](ctx, c, f, "gateways", nil)
	if err != nil {
		return err
	}
	waitFor, err := c.whoUpgrades(states)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "vakhter-upgrade-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	b := &builder{c: c, dir: dir}
	content, err := b.offer(ctx, f, *from, states, !*noApp)
	if err != nil || content == nil {
		return err
	}
	fmt.Fprintf(c.errOut, "\nSign it on your iPhone or iPad when the app shows the same code: %s\n\n", release.CodeGroups(content.Code()))
	signed, err := ask[control.ReleaseOfferResult](ctx, c, f, "release.offer", content)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Release %d is signed. Each computer installs it now:\n", signed.Number)
	err = c.awaitRelease(ctx, f, signed.Number, waitFor)
	if *noTestFlight || ctx.Err() != nil {
		return err
	}
	return errors.Join(err, b.testFlight(ctx))
}

// offer builds the newest commit of from and gives its programs to the gateway,
// which then can offer the content. nil: each computer that answers has it.
func (b *builder) offer(ctx context.Context, f socketFlags, from string, states []control.GatewayState, app bool) (*release.Content, error) {
	content, err := b.clone(ctx, from, states)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(states, func(g control.GatewayState) bool {
		return g.Error == "" && (g.Program.Commit != content.Commit || g.Program.Modified)
	}) {
		fmt.Fprintf(b.c.out, "Nothing to do for vakhter itself: each computer that answers runs the commit %.7s.\n", content.Commit)
		return nil, nil
	}
	programs, err := b.build(ctx, &content, states, app)
	if err != nil {
		return nil, err
	}
	return &content, putRelease(ctx, b.c, f, content, programs)
}

// whoUpgrades names the gateways to wait for, and tells about each other one.
func (c *cli) whoUpgrades(states []control.GatewayState) ([]string, error) {
	var names []string
	for _, g := range states {
		switch {
		case g.Unpaired:
			fmt.Fprintf(c.errOut, "! %s gets no release: %s\n", g.Name, g.Error)
		case g.Old || g.Error == "" && g.Upgrade == nil:
			fmt.Fprintf(c.errOut, "! %s has no upgrader, so this does not upgrade it: run sudo vakhter setup there once, with a new program\n", g.Name)
		case g.Error != "":
			fmt.Fprintf(c.errOut, "! %s does not answer now: it installs the release when it is back\n", g.Name)
		default:
			names = append(names, g.Name)
		}
	}
	if len(names) == 0 {
		return nil, errors.New("no computer that answers has an upgrader: run sudo vakhter setup on each one first")
	}
	return names, nil
}

// builder makes the programs of a release in dir, from a clone of its own. So a
// release is always a commit, and never the open changes of somebody's folder.
type builder struct {
	c   *cli
	dir string
	// base is the newest commit that each computer has. Empty: not known.
	base string
}

func (b *builder) source() string { return filepath.Join(b.dir, "source") }

// git runs git in the clone.
func (b *builder) git(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "git", append([]string{"-C", b.source()}, args...)...).Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}

// runTool runs a program and gives what it said when it fails.
func runTool(cmd *exec.Cmd) error {
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w\n%s", filepath.Base(cmd.Path), cmd.Args[1], err, bytes.TrimSpace(out))
	}
	return nil
}

// clone gets the newest commit of from, and gives a content with no files yet.
func (b *builder) clone(ctx context.Context, from string, states []control.GatewayState) (release.Content, error) {
	fmt.Fprintf(b.c.errOut, "Get the newest commit of %s\n", from)
	if err := runTool(exec.CommandContext(ctx, "git", "clone", "--quiet", "--", from, b.source())); err != nil {
		return release.Content{}, err
	}
	head, err := b.git(ctx, "log", "-1", "--format=%H %ct")
	if err != nil {
		return release.Content{}, err
	}
	commit, at, _ := strings.Cut(head, " ")
	seconds, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return release.Content{}, fmt.Errorf("the time of the commit %s: %w", commit, err)
	}
	changes, err := b.changes(ctx, states)
	return release.Content{Commit: commit, Time: seconds, Changes: changes}, err
}

// changes are the subjects of the commits after base, which it finds first. A
// commit that is not in the clone says nothing, for example that of an own
// build; with no other one there is no list.
func (b *builder) changes(ctx context.Context, states []control.GatewayState) ([]string, error) {
	find := []string{"merge-base", "--octopus", "HEAD"}
	for _, g := range states {
		if p := g.Program.Commit; isCommit(p) {
			if _, err := b.git(ctx, "cat-file", "-e", p+"^{commit}"); err == nil {
				find = append(find, p)
			}
		}
	}
	if len(find) == 3 {
		return nil, nil
	}
	base, err := b.git(ctx, find...)
	if err != nil {
		return nil, nil // no commit in common: another repository
	}
	b.base = base
	log, err := b.git(ctx, "log", "--format=%s", base+"..HEAD")
	if err != nil || log == "" {
		return nil, err
	}
	return release.ShortChanges(strings.Split(log, "\n")), nil
}

// isCommit guards the command line of git, for another gateway gives the text.
func isCommit(s string) bool {
	return len(s) == 40 && strings.Trim(s, "0123456789abcdef") == ""
}

// build makes a program for each kind of computer, and names it in content.
func (b *builder) build(ctx context.Context, content *release.Content, states []control.GatewayState, app bool) (map[release.Target][]byte, error) {
	programs := map[release.Target][]byte{}
	content.Files = map[release.Target]release.File{}
	for i, t := range upgradeTargets {
		if i >= alwaysBuilt && !slices.ContainsFunc(states, func(g control.GatewayState) bool { return g.Target == t }) {
			continue
		}
		fmt.Fprintf(b.c.errOut, "Build %.7s for %s\n", content.Commit, t)
		goos, goarch, _ := strings.Cut(string(t), "/")
		out := filepath.Join(b.dir, goos+"-"+goarch)
		cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=true", "-o", out, "./cmd/vakhter")
		cmd.Dir = b.source()
		// The settings of this shell must not change what the commit builds.
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "GOFLAGS=", "GOWORK=off")
		if err := runTool(cmd); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(out)
		if err != nil {
			return nil, err
		}
		programs[t] = data
	}
	switch {
	case !app:
	case !hasMacApp():
		fmt.Fprintln(b.c.errOut, "! This computer has no vakhter app for the Mac, so the release does not update the app of a Mac")
	default:
		fmt.Fprintf(b.c.errOut, "Build %.7s of the Mac app\n", content.Commit)
		data, err := b.macApp(ctx)
		if err != nil {
			return nil, err
		}
		programs[release.MacApp] = data
	}
	for t, data := range programs {
		content.Files[t] = release.File{Hash: approval.Hash(sha256.Sum256(data)), Size: int64(len(data))}
	}
	return programs, content.Check()
}

// putRelease gives the files to the gateway of this computer, which sends them
// to the others after the approval.
func putRelease(ctx context.Context, c *cli, f socketFlags, content release.Content, programs map[release.Target][]byte) error {
	for _, t := range content.Targets() {
		data := programs[t]
		for has := int64(0); has < int64(len(data)); {
			part := data[has:min(has+release.MaxPart, int64(len(data)))]
			res, err := askSoon[control.ReleasePutResult](ctx, c, f, "release.put", control.ReleasePutArgs{Content: content, Target: t, Offset: has, Data: part})
			if err != nil {
				return err
			}
			if res.Has <= has {
				return fmt.Errorf("the gateway did not keep a part of the program for %s", t)
			}
			has = res.Has
		}
	}
	return nil
}

// awaitRelease tells what came of the release on each computer of names. The
// gateways restart in this time, this one too, so no answer is not a failure.
func (c *cli) awaitRelease(ctx context.Context, f socketFlags, number uint64, names []string) error {
	ctx, cancel := context.WithTimeout(ctx, upgradeWait)
	defer cancel()
	failed := 0
	for {
		states, _ := askSoon[[]control.GatewayState](ctx, c, f, "gateways", nil)
		for _, g := range states {
			i := slices.Index(names, g.Name)
			if i < 0 || g.Error != "" || g.Upgrade == nil || g.Upgrade.Release < number {
				continue
			}
			names = slices.Delete(names, i, i+1)
			if news := outcomeNews(g.Upgrade); news != "" {
				failed++
				fmt.Fprintf(c.out, "✗ %s: %s\n", g.Name, news)
			} else {
				fmt.Fprintf(c.out, "✓ %s: runs %s\n", g.Name, programLine(g.Program))
			}
		}
		if len(names) == 0 {
			break
		}
		select {
		case <-time.After(upgradePoll):
			continue
		case <-ctx.Done():
		}
		return fmt.Errorf("no result yet from %s: the upgrade goes on without this command, and vakhter status shows the result", strings.Join(names, ", "))
	}
	if failed > 0 {
		return fmt.Errorf("the release failed on %d of the computers: see above", failed)
	}
	return nil
}
