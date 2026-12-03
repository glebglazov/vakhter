package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newLinuxWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.layout = DefaultLayoutFor("linux")
	w.layout.Root = w.root
	return w
}

func TestInstallOnLinuxStartsTheGatewayAndTheRenewalTimerFromSystemdUnits(t *testing.T) {
	w := newLinuxWorld(t)
	f := newFake(w.root)
	rep, err := Install(f, w.layout, w.options())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Steps) != 7 || f.called("AgentLoaded", "BootstrapAgent") {
		t.Errorf("steps %+v, calls %v", rep.Steps, f.calls)
	}
	l := w.layout
	if f.users[User] != 301 || !f.loaded[SystemdService] || !f.loaded[SystemdTimer] {
		t.Errorf("users=%v loaded=%v", f.users, f.loaded)
	}
	unit := w.read(t, l.Daemon.File)
	for _, want := range []string{
		"User=_vakhter", "Group=_vakhter", "Restart=always", "RuntimeDirectory=vakhter",
		`ExecStart="/usr/local/libexec/vakhter/vakhter" "serve" "--state" "/var/lib/vakhter/state"`,
		`"--socket" "/run/vakhter/vakhter.sock"`,
		`"--approve-name" "mac.tail1234.ts.net" "--approve-addr" "100.64.0.1:8443"`,
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "prompt") {
		t.Errorf("a gateway with no prompt program is told about one:\n%s", unit)
	}
	service := w.read(t, l.RenewalRun)
	if !strings.Contains(service, `ExecStart="/usr/local/libexec/vakhter/vakhter" "cert" "renew"`) || !strings.Contains(service, "Type=oneshot") || strings.Contains(service, "User=") {
		t.Errorf("renewal service runs as root, once:\n%s", service)
	}
	timer := w.read(t, l.Renewal.File)
	if !strings.Contains(timer, "OnCalendar=*-*-* 04:17:00") || !strings.Contains(timer, "Persistent=true") {
		t.Errorf("timer:\n%s", timer)
	}
	// systemd makes /run/vakhter at each start; install must not.
	if _, err := os.Stat(filepath.Join(w.root, l.SocketDir)); err == nil {
		t.Error("install made the socket folder, which a reboot would remove")
	}
	if got := f.owners[strings.TrimPrefix(l.Daemon.File, "/")]; got != "0:0" {
		t.Errorf("owner of the unit: %q", got)
	}
}

func TestASecondInstallOnLinuxChangesNothing(t *testing.T) {
	w := newLinuxWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	before := w.listing(t, f)
	f.calls = nil
	rep, err := Install(f, w.layout, w.options())
	if err != nil {
		t.Fatal(err)
	}
	if w.listing(t, f) != before || f.called("LoadService", "UnloadService") {
		t.Errorf("a second run changed something: %v", f.calls)
	}
	for _, s := range rep.Steps {
		if !s.Already {
			t.Errorf("%q is not done already", s.Name)
		}
	}
}

func TestAChangedUnitRestartsTheGatewayOnLinux(t *testing.T) {
	w := newLinuxWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	o := w.options()
	o.ApproveAddr = "100.64.0.2:8443"
	if _, err := Install(f, w.layout, o); err != nil {
		t.Fatal(err)
	}
	if !f.called("UnloadService") || !f.loaded[SystemdService] || !strings.Contains(w.read(t, w.layout.Daemon.File), "100.64.0.2:8443") {
		t.Errorf("calls %v", f.calls)
	}
}

func TestUnitValuesStayOneWordEach(t *testing.T) {
	got, err := renderDaemonUnit(DefaultLayoutFor("linux"), Options{ApproveName: "a b\"c%d$e\\f"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `"--approve-name" "a b\"c%%d$$e\\f"`) {
		t.Errorf("not quoted:\n%s", got)
	}
}

func TestTheSocketFolderMustBeWhereSystemdMakesIt(t *testing.T) {
	l := DefaultLayoutFor("linux")
	l.SocketDir = "/var/lib/vakhter/run"
	if _, err := renderDaemonUnit(l, Options{}); err == nil {
		t.Fatal("a socket folder that systemd does not make was accepted")
	}
}

func TestFolderFaultsOnLinuxIgnoreTheSocketFolder(t *testing.T) {
	w := newLinuxWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	faults, err := FolderFaults(f, w.layout, func(string) (int, error) { return 301, nil })
	if err != nil || len(faults) != 0 {
		t.Fatalf("%v %v", faults, err)
	}
}

func TestUninstallOnLinuxRemovesTheUnitsAndTouchesNoPromptProgram(t *testing.T) {
	w := newLinuxWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if err := Uninstall(f, nil, w.layout, false); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{w.layout.Daemon.File, w.layout.Renewal.File, w.layout.RenewalRun, w.layout.Binary} {
		if _, err := os.Stat(filepath.Join(w.root, gone)); err == nil {
			t.Errorf("%s stays", gone)
		}
	}
	if len(f.loaded) != 0 || len(f.users) != 0 {
		t.Errorf("loaded=%v users=%v", f.loaded, f.users)
	}
}
