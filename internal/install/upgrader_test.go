package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheUpgraderIsAJobOfRootOnEachSystem(t *testing.T) {
	for goos, want := range map[string]map[string][]string{
		"darwin": {
			UpgraderLabel + ".plist": {"<string>/Library/Application Support/vakhter/upgrade/vakhter</string>\n\t\t<string>upgrader</string>\n\t\t<string>run</string>",
				"<key>RunAtLoad</key>", "<key>WatchPaths</key>", "state/release/files</string>", "state/roster.json</string>"},
		},
		"linux": {
			SystemdUpgraderService: {"Type=oneshot", `ExecStart="/var/lib/vakhter/upgrade/vakhter" "upgrader" "run"`, "StartLimitIntervalSec=0"},
			SystemdUpgraderPath:    {"PathChanged=/var/lib/vakhter/state/release/files\n", "PathChanged=/var/lib/vakhter/state/roster.json\n"},
			SystemdUpgraderTimer:   {"OnBootSec=", "OnUnitInactiveSec="},
		},
	} {
		w := newWorld(t)
		w.layout = DefaultLayoutFor(goos)
		w.layout.Root = w.root
		f := newFake(w.root)
		if _, err := Install(f, w.layout, w.options()); err != nil {
			t.Fatal(err)
		}
		for i, already := range []bool{false, true} {
			if got, err := InstallUpgrader(f, w.layout, []byte("program")); err != nil || got != already {
				t.Fatalf("%s, install %d: already %v, %v", goos, i, got, err)
			}
		}
		if name, installed, err := UpgraderMissing(f, w.layout); name != "" || !installed || err != nil {
			t.Errorf("%s: %q %v %v", goos, name, installed, err)
		}
		dir := filepath.Dir(w.layout.Upgrader[0].File)
		for name, parts := range want {
			b, err := os.ReadFile(filepath.Join(w.root, dir, name))
			if err != nil {
				t.Fatal(err)
			}
			for _, part := range parts {
				if !strings.Contains(string(b), part) {
					t.Errorf("%s lacks %q:\n%s", name, part, b)
				}
			}
			if strings.Contains(string(b), User+"\n") || strings.Contains(string(b), "UserName") {
				t.Errorf("%s does not run as root:\n%s", name, b)
			}
		}

		if err := Uninstall(f, f, w.layout, true); err != nil {
			t.Fatal(err)
		}
		for _, s := range w.layout.Upgrader {
			if f.loaded[s.Name] {
				t.Errorf("%s: %s is loaded after uninstall", goos, s.Name)
			}
		}
		for name := range want {
			if _, err := os.Stat(filepath.Join(w.root, dir, name)); !os.IsNotExist(err) {
				t.Errorf("%s stays after uninstall: %v", name, err)
			}
		}
		if _, err := os.Stat(w.layout.At(w.layout.Upgrade)); !os.IsNotExist(err) {
			t.Errorf("%s: the upgrader folder stays after uninstall --purge: %v", goos, err)
		}
	}
}
