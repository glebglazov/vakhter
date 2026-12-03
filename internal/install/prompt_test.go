package install

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// promptOptions builds a "program" whose bytes are version, and hashes a file
// as "hash of <its bytes>".
func promptOptions(version *string) PromptOptions {
	return PromptOptions{
		Owner: 501,
		Build: func(out string) error { return os.WriteFile(out, []byte(*version), 0o755) },
		CodeHash: func(path string) (string, error) {
			data, err := os.ReadFile(path)
			return "hash-of-" + string(data), err
		},
	}
}

func installedWorld(t *testing.T) (*world, *fakeSystem) {
	t.Helper()
	w := newWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	return w, f
}

func TestInstallPromptPutsTheProgramWherePinnedAndLoadsItInTheOwnersSession(t *testing.T) {
	w, f := installedWorld(t)
	version := "prompt v1"
	rep, err := InstallPrompt(f, f, w.layout, promptOptions(&version))
	if err != nil {
		t.Fatal(err)
	}
	if rep.NotRunning != "" || rep.CodeHash != "hash-of-prompt v1" {
		t.Fatalf("%+v", rep)
	}
	if got := w.read(t, w.layout.PromptBinary); got != version {
		t.Fatalf("binary %q", got)
	}
	if fi, _ := os.Stat(filepath.Join(w.root, w.layout.PromptBinary)); fi.Mode().Perm() != 0o755 || f.owners[strings.TrimPrefix(w.layout.PromptBinary, "/")] != "0:0" {
		t.Errorf("root must own the program, and only root may write it: %v %v", fi.Mode(), f.owners)
	}
	if fi, _ := os.Stat(filepath.Join(w.root, w.layout.PromptPlist)); fi.Mode().Perm() != 0o644 || f.owners[strings.TrimPrefix(w.layout.PromptPlist, "/")] != "0:0" {
		t.Errorf("root must own the plist: %v %v", fi.Mode(), f.owners)
	}
	if got := w.read(t, filepath.Join(w.layout.State, "prompt-pin")); got != "hash-of-prompt v1\n" {
		t.Fatalf("pin %q", got)
	}
	if !f.loaded["gui/501/"+PromptLabel] {
		t.Fatalf("the agent is not loaded in the owner's session: %v", f.loaded)
	}
	plist := w.read(t, w.layout.PromptPlist)
	if !strings.Contains(plist, "<string>"+w.layout.PromptBinary+"</string>") || strings.Contains(plist, "--") {
		t.Errorf("the agent starts the program with no argument: %s", plist)
	}
	if !strings.Contains(w.read(t, w.layout.Daemon.File), "<string>"+w.layout.PromptBinary+"</string>") {
		t.Error("the daemon is told where the program is")
	}
}

func TestInstallPromptAgainChangesNothingAndAnotherBuildReplacesAndRestarts(t *testing.T) {
	w, f := installedWorld(t)
	version := "prompt v1"
	if _, err := InstallPrompt(f, f, w.layout, promptOptions(&version)); err != nil {
		t.Fatal(err)
	}
	before := w.listing(t, f)
	f.calls = nil
	if _, err := InstallPrompt(f, f, w.layout, promptOptions(&version)); err != nil {
		t.Fatal(err)
	}
	if f.called("BootstrapAgent", "BootoutAgent") || w.listing(t, f) != before {
		t.Fatalf("a second run changed something: %v", f.calls)
	}

	version = "prompt v2"
	f.calls = nil
	rep, err := InstallPrompt(f, f, w.layout, promptOptions(&version))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Steps[0].Already || w.read(t, w.layout.PromptBinary) != "prompt v2" || w.read(t, filepath.Join(w.layout.State, "prompt-pin")) != "hash-of-prompt v2\n" {
		t.Fatalf("%+v", rep)
	}
	var order []string
	for _, c := range f.calls {
		if c == "BootoutAgent" || c == "BootstrapAgent" {
			order = append(order, c)
		}
	}
	if strings.Join(order, ",") != "BootoutAgent,BootstrapAgent" {
		t.Fatalf("the program that runs must be the new one: %v", f.calls)
	}
}

func TestInstallPromptWithNoGraphicalSessionFinishesAndSaysWhy(t *testing.T) {
	w, f := installedWorld(t)
	f.noSession = true
	version := "prompt v1"
	rep, err := InstallPrompt(f, f, w.layout, promptOptions(&version))
	if err != nil || !strings.Contains(rep.NotRunning, "no graphical session") {
		t.Fatalf("%+v %v", rep, err)
	}
	if w.read(t, filepath.Join(w.layout.State, "prompt-pin")) == "" {
		t.Fatal("the pin must be there for the next login")
	}
}

func TestInstallPromptStopsWhenTheBuildFailsOrDoesNotMatchItsSignature(t *testing.T) {
	w, f := installedWorld(t)
	o := promptOptions(new(string))
	o.Build = func(string) error { return errors.New("swiftc is missing") }
	if _, err := InstallPrompt(f, f, w.layout, o); err == nil || !strings.Contains(err.Error(), "swiftc is missing") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(w.root, w.layout.PromptBinary)); err == nil {
		t.Fatal("a failed build left a program")
	}
	version := "v"
	o = promptOptions(&version)
	o.CodeHash = func(string) (string, error) { return "", errors.New("code object is not signed at all") }
	if _, err := InstallPrompt(f, f, w.layout, o); err == nil {
		t.Fatal("an unsigned build was installed")
	}
}

func TestPromptFaultsNameAFileThatRootDoesNotOwnOrOthersMayWrite(t *testing.T) {
	w, f := installedWorld(t)
	version := "v"
	if _, err := InstallPrompt(f, f, w.layout, promptOptions(&version)); err != nil {
		t.Fatal(err)
	}
	root := func(string) (int, error) { return 0, nil }
	if got, err := PromptFaults(w.layout, root); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
	os.Chmod(filepath.Join(w.root, w.layout.PromptBinary), 0o775)
	if got, _ := PromptFaults(w.layout, root); len(got) != 1 || !strings.Contains(got[0], "others may write") {
		t.Fatalf("%v", got)
	}
	if got, _ := PromptFaults(w.layout, func(string) (int, error) { return 501, nil }); len(got) < 2 || !strings.Contains(got[0], "not root") {
		t.Fatalf("%v", got)
	}
	os.Remove(filepath.Join(w.root, w.layout.PromptPlist))
	if got, _ := PromptFaults(w.layout, root); !strings.Contains(strings.Join(got, ";"), "is missing") {
		t.Fatalf("%v", got)
	}
}

func TestUninstallTakesTheProgramTheAgentAndThePinAway(t *testing.T) {
	w, f := installedWorld(t)
	version := "v"
	if _, err := InstallPrompt(f, f, w.layout, promptOptions(&version)); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(f, f, w.layout, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{w.layout.PromptBinary, w.layout.PromptPlist, filepath.Join(w.layout.State, "prompt-pin")} {
		if _, err := os.Stat(filepath.Join(w.root, p)); err == nil {
			t.Errorf("%s stays", p)
		}
	}
	if f.loaded["gui/501/"+PromptLabel] {
		t.Error("the agent still runs")
	}
}
