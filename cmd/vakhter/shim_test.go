package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// shimWorld is a fake machine: a vakhter binary, a shim folder, a folder with
// the real tools, and a mise shim folder.
type shimWorld struct {
	self, shims, bin, miseShims, miseTools string
}

func newShimWorld(t *testing.T) *shimWorld {
	t.Helper()
	root := t.TempDir()
	w := &shimWorld{
		self:      filepath.Join(root, "vk", "vakhter"),
		shims:     filepath.Join(root, "shims"),
		bin:       filepath.Join(root, "bin"),
		miseShims: filepath.Join(root, "mise", "shims"),
		miseTools: filepath.Join(root, "tools"),
	}
	for _, d := range []string{filepath.Dir(w.self), w.shims, w.bin, w.miseShims, w.miseTools} {
		os.MkdirAll(d, 0o755)
	}
	w.file(t, w.self)
	resolvedSelf, _ := filepath.EvalSymlinks(w.self)
	w.self = resolvedSelf
	oldBin, oldMise := vakhterBinary, miseWhich
	vakhterBinary = func() (string, error) { return w.self, nil }
	miseWhich = func(string) (string, error) { return "", errors.New("no mise") }
	t.Cleanup(func() { vakhterBinary, miseWhich = oldBin, oldMise })
	return w
}

func (w *shimWorld) file(t *testing.T, p string) {
	t.Helper()
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (w *shimWorld) shim(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.Symlink(w.self, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

func TestFindRealSkipsTheShimFolderAndLinksToVakhter(t *testing.T) {
	w := newShimWorld(t)
	w.shim(t, w.shims, "gh")
	other := t.TempDir()
	w.shim(t, other, "gh") // a link to vakhter in another folder
	w.file(t, filepath.Join(w.bin, "gh"))
	path := strings.Join([]string{w.shims, other, w.bin}, ":")
	got, err := findReal("gh", path, []string{w.shims}, w.self)
	if err != nil || got != filepath.Join(w.bin, "gh") {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestFindRealSkipsANonExecutableAndAFolder(t *testing.T) {
	w := newShimWorld(t)
	os.WriteFile(filepath.Join(w.miseTools, "gh"), []byte("x"), 0o644)
	os.Mkdir(filepath.Join(w.bin, "gh"), 0o755)
	late := t.TempDir()
	w.file(t, filepath.Join(late, "gh"))
	got, err := findReal("gh", strings.Join([]string{w.miseTools, w.bin, late}, ":"), nil, w.self)
	if err != nil || got != filepath.Join(late, "gh") {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestFindRealAsksMiseForAMiseShim(t *testing.T) {
	w := newShimWorld(t)
	w.file(t, filepath.Join(w.miseShims, "npm"))
	real := filepath.Join(w.miseTools, "npm")
	w.file(t, real)
	miseWhich = func(name string) (string, error) { return real, nil }
	got, err := findReal("npm", w.miseShims+":"+w.bin, nil, w.self)
	if err != nil || got != real {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestFindRealSkipsAMiseShimFolderThatMiseDoesNotAnswerFor(t *testing.T) {
	w := newShimWorld(t)
	w.file(t, filepath.Join(w.miseShims, "gh"))
	w.file(t, filepath.Join(w.bin, "gh"))
	// mise has no answer, or answers with the vakhter shim itself.
	for _, answer := range []func(string) (string, error){
		func(string) (string, error) { return "", errors.New("not provided") },
		func(string) (string, error) { return w.self, nil },
	} {
		miseWhich = answer
		got, err := findReal("gh", w.miseShims+":"+w.bin, nil, w.self)
		if err != nil || got != filepath.Join(w.bin, "gh") {
			t.Fatalf("got %q, %v", got, err)
		}
	}
}

func TestFindRealFailsWhenOnlyShimsExist(t *testing.T) {
	w := newShimWorld(t)
	w.shim(t, w.shims, "gh")
	_, err := findReal("gh", w.shims, []string{w.shims}, w.self)
	if err == nil || err.Error() != "gh: no gh executable found" {
		t.Fatalf("err %v", err)
	}
}

// shimRun runs shimMain for a shim named gh with the fakes in place. It
// returns what the exec saw and what went to stderr.
func shimRun(t *testing.T, w *shimWorld, socket bool, gateway func() error) (path string, argv []string, stderr string) {
	t.Helper()
	w.file(t, filepath.Join(w.bin, "gh"))
	t.Setenv("PATH", w.shims+":"+w.bin)
	t.Setenv("HOME", t.TempDir())
	short, err := os.MkdirTemp("/tmp", "vk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	sock := filepath.Join(short, "s")
	if socket {
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
	}
	t.Setenv("VAKHTER_SOCKET", sock)
	oldArgs := os.Args
	os.Args = []string{filepath.Join(w.shims, "gh"), "pr", "list"}
	oldExec, oldGW := execCommand, throughGateway
	execCommand = func(p string, a, _ []string) error { path, argv = p, a; return nil }
	throughGateway = func(_ context.Context, _ gatewayOpts, p string, a []string) error {
		path, argv = p, a
		return gateway()
	}
	t.Cleanup(func() { os.Args, execCommand, throughGateway = oldArgs, oldExec, oldGW })
	errOut := captureStderr(t, func() { shimMain(context.Background(), "gh", []string{"pr", "list"}) })
	return path, argv, errOut
}

func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	r, wr, _ := os.Pipe()
	old := os.Stderr
	os.Stderr = wr
	f()
	os.Stderr = old
	wr.Close()
	var b bytes.Buffer
	b.ReadFrom(r)
	return b.String()
}

func TestShimWithNoSocketRunsTheRealCommandPlainAndSilently(t *testing.T) {
	w := newShimWorld(t)
	path, argv, stderr := shimRun(t, w, false, func() error { t.Fatal("gateway used"); return nil })
	if path != filepath.Join(w.bin, "gh") || !slices.Equal(argv, []string{"gh", "pr", "list"}) || stderr != "" {
		t.Fatalf("%q %q %q", path, argv, stderr)
	}
}

func TestShimWithASocketRunsThroughTheGatewayWithTheRealPath(t *testing.T) {
	w := newShimWorld(t)
	path, argv, stderr := shimRun(t, w, true, func() error { return nil })
	if path != filepath.Join(w.bin, "gh") || !slices.Equal(argv, []string{"gh", "pr", "list"}) || stderr != "" {
		t.Fatalf("%q %q %q", path, argv, stderr)
	}
}

func TestShimRunsPlainWithOneLineWhenTheGatewayFails(t *testing.T) {
	w := newShimWorld(t)
	w.file(t, filepath.Join(w.bin, "gh"))
	path, argv, stderr := shimRun(t, w, true, func() error { return errors.New("gateway does not answer") })
	want := "vakhter: gateway does not answer; gh runs without the gateway\n"
	if stderr != want {
		t.Fatalf("stderr %q", stderr)
	}
	if path != filepath.Join(w.bin, "gh") || !slices.Equal(argv, []string{"gh", "pr", "list"}) {
		t.Fatalf("%q %q", path, argv)
	}
}

func TestShimWithNoRealCommandExits127(t *testing.T) {
	w := newShimWorld(t)
	t.Setenv("PATH", w.shims)
	t.Setenv("HOME", t.TempDir())
	os.Args = []string{filepath.Join(w.shims, "zzz")}
	var code int
	msg := captureStderr(t, func() { code = shimMain(context.Background(), "zzz", nil) })
	if code != 127 || msg != "zzz: no zzz executable found\n" {
		t.Fatalf("%d %q", code, msg)
	}
}

func TestShimsSync(t *testing.T) {
	w := newShimWorld(t)
	dir := filepath.Join(t.TempDir(), "shims")
	sync := func(args ...string) (string, error) {
		var out bytes.Buffer
		c := &cli{out: &out, errOut: &bytes.Buffer{}}
		err := c.syncShims(args)
		return out.String(), err
	}

	out, err := sync("--dir", dir, "gh", "ssh")
	if err != nil || out != dir+"\n" {
		t.Fatalf("%q %v", out, err)
	}
	for _, n := range []string{"gh", "ssh"} {
		if got, _ := os.Readlink(filepath.Join(dir, n)); got != w.self {
			t.Fatalf("%s -> %q", n, got)
		}
	}

	before, _ := os.Lstat(filepath.Join(dir, "gh"))
	if _, err := sync("--dir", dir, "gh", "ssh"); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Lstat(filepath.Join(dir, "gh"))
	if !os.SameFile(before, after) {
		t.Fatal("a second sync replaced a link")
	}

	foreign := filepath.Join(dir, "keep")
	os.WriteFile(foreign, []byte("mine"), 0o755)
	otherLink := filepath.Join(dir, "other")
	os.Symlink("/bin/echo", otherLink)
	if _, err := sync("--dir", dir, "gh"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "ssh")); !os.IsNotExist(err) {
		t.Fatal("unlisted shim stays")
	}
	for _, p := range []string{filepath.Join(dir, "gh"), foreign, otherLink} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("lost %s", p)
		}
	}

	// A broken link of an old vakhter that moved is still a shim to remove.
	os.Symlink("/gone/vakhter", filepath.Join(dir, "old"))
	if _, err := sync("--dir", dir, "gh"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "old")); !os.IsNotExist(err) {
		t.Fatal("old shim stays")
	}

	// A listed name that a foreign file holds is an error and the file stays.
	if _, err := sync("--dir", dir, "keep"); err == nil {
		t.Fatal("overwrote a foreign file")
	}
	if b, _ := os.ReadFile(foreign); string(b) != "mine" {
		t.Fatal("foreign file changed")
	}
}

func TestShimsSyncRejectsBadNames(t *testing.T) {
	newShimWorld(t)
	dir := t.TempDir()
	for _, n := range []string{"", "a/b", "vakhter", "vakhter-wrap"} {
		c := &cli{out: &bytes.Buffer{}, errOut: &bytes.Buffer{}}
		if err := c.syncShims([]string{"--dir", dir, n}); err == nil {
			t.Errorf("accepted %q", n)
		}
	}
	if es, _ := os.ReadDir(dir); len(es) != 0 {
		t.Fatal("made links for bad names")
	}
}
