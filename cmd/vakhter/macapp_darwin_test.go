package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

// newMacApp makes a small app with this ID and a signature of nobody. It runs
// until somebody ends it.
func newMacApp(t *testing.T, dir, id, version string) string {
	t.Helper()
	app := filepath.Join(dir, "Vakhter.app")
	program := filepath.Join(app, "Contents", "MacOS", "Vakhter")
	info := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>` + id +
		`</string><key>CFBundleExecutable</key><string>Vakhter</string><key>CFBundleVersion</key><string>` + version + `</string></dict></plist>`
	sleep, err := os.ReadFile("/bin/sleep")
	if err := errors.Join(err, os.MkdirAll(filepath.Dir(program), 0o755), os.WriteFile(program, sleep, 0o755),
		os.WriteFile(filepath.Join(app, "Contents", "Info.plist"), []byte(info), 0o644)); err != nil {
		t.Fatal(err)
	}
	if err := runTool(exec.Command("/usr/bin/codesign", "-f", "-s", "-", app)); err != nil {
		t.Fatal(err)
	}
	return app
}

func zipped(t *testing.T, app string) *os.File {
	t.Helper()
	zip := filepath.Join(t.TempDir(), "app.zip")
	if err := runTool(exec.Command("/usr/bin/ditto", "-c", "-k", "--keepParent", app, zip)); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(zip)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func appVersion(t *testing.T, app string) string {
	t.Helper()
	info, err := os.ReadFile(filepath.Join(app, "Contents", "Info.plist"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(info), "<key>CFBundleVersion</key><string>")
	version, _, _ := strings.Cut(rest, "<")
	return version
}

func TestTheMacAppIsReplacedOnlyByAWholeOneWithTheSameKeys(t *testing.T) {
	for _, tt := range []struct {
		name, id string
		broken   bool
		want     string // the version after it
		says     string
	}{
		{name: "a new version", id: "com.example.vakhter", want: "2"},
		{name: "another app ID", id: "com.example.other", want: "1", says: "would lose its keys"},
		{name: "a file changed", id: "com.example.vakhter", broken: true, want: "1", says: "codesign"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, _, l := useMac(t)
			apps := filepath.Dir(l.At(macAppPath))
			app := newMacApp(t, apps, "com.example.vakhter", "1")
			next := newMacApp(t, t.TempDir(), tt.id, "2")
			if tt.broken {
				if err := os.WriteFile(filepath.Join(next, "Contents", "Info.plist"), []byte("other"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			running := exec.Command(filepath.Join(app, "Contents", "MacOS", "Vakhter"), "60")
			if err := running.Start(); err != nil {
				t.Fatal(err)
			}
			ended := make(chan error, 1)
			go func() { ended <- running.Wait() }()
			t.Cleanup(func() { running.Process.Kill() })

			var out strings.Builder
			err := (&cli{out: &out, errOut: &out, in: zipped(t, next)}).upgrader(context.Background(), []string{"app"})
			if (err != nil) != (tt.says != "") || err != nil && !strings.Contains(err.Error(), tt.says) {
				t.Errorf("%v", err)
			}
			if got := appVersion(t, app); got != tt.want {
				t.Errorf("version %s is there, want %s", got, tt.want)
			}
			if replaced := tt.says == ""; strings.Contains(out.String(), appWasOpen) != replaced {
				t.Errorf("it said %q", out.String())
			} else if replaced {
				select {
				case <-ended:
				case <-time.After(5 * time.Second):
					t.Error("the old app still runs")
				}
			}
			if left, _ := os.ReadDir(apps); len(left) != 1 {
				t.Errorf("left in the folder: %v", left)
			}
		})
	}
}

// Root gives the app to a program of the owner, and opens it again only when it
// was open.
func TestFinishReplacesTheMacAppAsTheOwner(t *testing.T) {
	_, _, l := useMac(t)
	file := filepath.Join(l.At(l.Upgrade), upgrade.MacAppFile)
	if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o700), os.WriteFile(file, []byte("zip"), 0o600)); err != nil {
		t.Fatal(err)
	}
	old := asOwner
	t.Cleanup(func() { asOwner = old })
	s := upgrade.Settings{Install: install.Options{Owner: 501}}
	for _, open := range []bool{true, false} {
		var ran []string
		asOwner = func(_ context.Context, in io.Reader, args ...string) (string, error) {
			ran = append(ran, strings.Join(args, " "))
			if in != nil {
				if data, _ := io.ReadAll(in); string(data) != "zip" {
					t.Errorf("the program got %q", data)
				}
				if open {
					return appWasOpen + "\n", nil
				}
			}
			return "", nil
		}
		if err := (&cli{}).finishMacApp(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		want := []string{"/usr/bin/sudo -n -H -u #501 " + l.At(l.Binary) + " upgrader app"}
		if open {
			want = append(want, "/bin/launchctl asuser 501 /usr/bin/sudo -n -H -u #501 /usr/bin/open "+l.At(macAppPath))
		}
		if !slices.Equal(ran, want) {
			t.Errorf("ran %q, want %q", ran, want)
		}
	}
}

// The upload is a real make in the clone, of a Makefile that only says what it
// got.
func TestUpgradeUploadsTheIPhoneAppOnlyWhenItChanged(t *testing.T) {
	repo, commits := newRepository(t, "First")
	commit := func(name, body string) string {
		t.Helper()
		p := filepath.Join(repo, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(body), 0o644)); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("sh", "-c", `cd "$0" && git add . && git -c user.name=T -c user.email=t@fake.example -c commit.gpgsign=false commit --quiet -m change && git rev-parse HEAD`, repo).CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commit("Makefile", "testflight:\n\t@cat apple/Local.xcconfig\n\t@test ! -e apple/fails\n")
	phone := commit("apple/iOS/Home.swift", "1")
	mac := commit("apple/Mac/Main.swift", "1")
	commit("docs/x.md", "1")
	for _, tt := range []struct {
		name, base string
		flags      []string
		noApp      bool
		uploads    bool
	}{
		{name: "the iPhone app changed", base: commits[0], uploads: true},
		{name: "no known commit", base: strings.Repeat("a", 40), uploads: true},
		{name: "only the Mac app changed", base: phone},
		{name: "no app changed", base: mac},
		{name: "the owner does not want it", base: commits[0], flags: []string{"--no-testflight"}},
		{name: "a computer with no app", base: commits[0], noApp: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := newUpgradeGateway(t, []control.GatewayState{computer("mac", tt.base)}, map[string]upgrade.Result{"mac": {Release: 4, Outcome: upgrade.Installed}})
			useSigner(t, !tt.noApp)
			out, errOut, err := runCLI(g.fakeGateway, append([]string{"upgrade", "--no-app", "--from", repo}, tt.flags...)...)
			if err != nil {
				t.Fatalf("%v\n%s", err, errOut)
			}
			if got := strings.Contains(out, "iPhone app: uploaded"); got != tt.uploads || strings.Contains(errOut, "DEVELOPMENT_TEAM = TEAM1") != tt.uploads {
				t.Errorf("uploaded %v, want %v\n%s\n%s", got, tt.uploads, out, errOut)
			}
		})
	}
	t.Run("a failed upload", func(t *testing.T) {
		commit("apple/fails", "")
		g := newUpgradeGateway(t, []control.GatewayState{computer("mac", commits[0])}, map[string]upgrade.Result{"mac": {Release: 4, Outcome: upgrade.Installed}})
		useSigner(t, true)
		out, _, err := runCLI(g.fakeGateway, "upgrade", "--no-app", "--from", repo)
		if err == nil || !strings.Contains(err.Error(), "not on TestFlight") || !strings.Contains(out, "✓ mac: runs") {
			t.Errorf("%v\n%s", err, out)
		}
	})
}

// useSigner says who signed the Mac app of this computer, if it has one.
func useSigner(t *testing.T, app bool) {
	t.Helper()
	old := readAppSigner
	t.Cleanup(func() { readAppSigner = old })
	readAppSigner = func(context.Context, string) (appSigner, error) {
		return appSigner{Team: "TEAM1", ID: "com.example.vakhter"}, nil
	}
	if app {
		if err := os.MkdirAll(layout.At(macAppPath), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}
