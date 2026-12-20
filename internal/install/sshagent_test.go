package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func sshAgentOptions(w *world) SSHAgentOptions {
	return SSHAgentOptions{Owner: 501, OwnerHome: w.home, TokenFile: filepath.Join(OwnerDataDir(w.home), "gleb.token")}
}

func TestInstallSSHAgentLoadsARootOwnedLaunchAgentOfTheInstalledBinaryInTheOwnersSession(t *testing.T) {
	w, f := installedWorld(t)
	rep, err := InstallSSHAgent(f, f, w.layout, sshAgentOptions(w))
	if err != nil || rep.NotRunning != "" {
		t.Fatalf("%+v %v", rep, err)
	}
	path := filepath.Join(w.root, w.layout.SSHAgentPlist)
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 || f.owners[strings.TrimPrefix(w.layout.SSHAgentPlist, "/")] != "0:0" {
		t.Fatalf("root must own the plist, and only root may write it: %v %v %v", fi, err, f.owners)
	}
	if !f.loaded["gui/501/"+SSHAgentLabel] {
		t.Fatalf("the agent is not loaded in the owner's session: %v", f.loaded)
	}
	data, _ := os.ReadFile(path)
	args, err := plistArgs(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{w.layout.Binary, "ssh-agent",
		"--listen", filepath.Join(OwnerDataDir(w.home), "ssh-agent", "agent.sock"),
		"--token-file", filepath.Join(OwnerDataDir(w.home), "gleb.token"),
		"--only-uid", "501", "--launchd-setenv"}
	if !slices.Equal(args, want) {
		t.Fatalf("args %q\nwant %q", args, want)
	}
	if !strings.Contains(string(data), "<key>SuccessfulExit</key>") || !strings.Contains(string(data), "<string>Aqua</string>") {
		t.Errorf("the agent must start again only after a failure, in a graphical session: %s", data)
	}
}

func TestInstallSSHAgentAgainChangesNothingAndANewBinaryRestartsIt(t *testing.T) {
	w, f := installedWorld(t)
	if _, err := InstallSSHAgent(f, f, w.layout, sshAgentOptions(w)); err != nil {
		t.Fatal(err)
	}
	before := w.listing(t, f)
	f.calls = nil
	rep, err := InstallSSHAgent(f, f, w.layout, sshAgentOptions(w))
	if err != nil {
		t.Fatal(err)
	}
	if f.called("BootstrapAgent", "BootoutAgent") || w.listing(t, f) != before {
		t.Fatalf("a second run changed something: %v", f.calls)
	}
	for _, s := range rep.Steps {
		if !s.Already {
			t.Errorf("step %q is not reported as done already", s.Name)
		}
	}
	o := sshAgentOptions(w)
	o.Restart = true
	f.calls = nil
	if _, err := InstallSSHAgent(f, f, w.layout, o); err != nil {
		t.Fatal(err)
	}
	if !f.called("BootoutAgent") || !f.called("BootstrapAgent") || !f.loaded["gui/501/"+SSHAgentLabel] {
		t.Fatalf("a new binary does not start the agent again: %v", f.calls)
	}
}

func TestInstallSSHAgentWithNoGraphicalSessionSaysWhy(t *testing.T) {
	w, f := installedWorld(t)
	f.noSession = true
	rep, err := InstallSSHAgent(f, f, w.layout, sshAgentOptions(w))
	if err != nil || rep.NotRunning == "" {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := os.Stat(filepath.Join(w.root, w.layout.SSHAgentPlist)); err != nil {
		t.Fatal("the plist is not written, so the next login cannot start the agent")
	}
}

func TestUninstallStopsTheSSHAgentAndRemovesItsPlist(t *testing.T) {
	w, f := installedWorld(t)
	if _, err := InstallSSHAgent(f, f, w.layout, sshAgentOptions(w)); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(f, f, w.layout, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(w.root, w.layout.SSHAgentPlist)); err == nil {
		t.Error("the plist stays")
	}
	if f.loaded["gui/501/"+SSHAgentLabel] {
		t.Error("the agent still runs")
	}
}
