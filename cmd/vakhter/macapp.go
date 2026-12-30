package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

const macAppPath = "/Applications/Vakhter.app"

// appSigner is who signed an app, and its app ID. macOS gives the keys of an app
// only to a program with the same two values.
type appSigner struct{ Team, ID string }

func (s appSigner) String() string { return s.ID + " of the team " + s.Team }

var (
	signerLine = regexp.MustCompile(`(?m)^(Identifier|TeamIdentifier)=(.*)$`)
	signerForm = regexp.MustCompile(`^[A-Za-z0-9.-]{1,155}$`)
)

// A variable, because only an app with an Apple team can sign.
var readAppSigner = func(ctx context.Context, app string) (appSigner, error) {
	out, err := exec.CommandContext(ctx, "/usr/bin/codesign", "-dvv", app).CombinedOutput()
	if err != nil {
		return appSigner{}, fmt.Errorf("read the signature of %s: %w: %s", app, err, bytes.TrimSpace(out))
	}
	var s appSigner
	for _, m := range signerLine.FindAllStringSubmatch(string(out), -1) {
		if m[1] == "Identifier" {
			s.ID = m[2]
		} else {
			s.Team = m[2]
		}
	}
	return s, nil
}

func hasMacApp() bool {
	_, err := os.Stat(layout.At(macAppPath))
	return runtime.GOOS == "darwin" && err == nil
}

// signAsHere makes the clone sign its apps as the Mac app that is on this Mac.
func (b *builder) signAsHere(ctx context.Context) (appSigner, error) {
	signer, err := readAppSigner(ctx, layout.At(macAppPath))
	if err != nil {
		return signer, err
	}
	if !signerForm.MatchString(signer.Team) || !signerForm.MatchString(signer.ID) {
		return signer, errors.New("the app on this Mac has no Apple team in its signature: install it once with make install-mac")
	}
	config := fmt.Sprintf("DEVELOPMENT_TEAM = %s\nPRODUCT_BUNDLE_IDENTIFIER = %s\n", signer.Team, signer.ID)
	return signer, os.WriteFile(filepath.Join(b.source(), "apple", "Local.xcconfig"), []byte(config), 0o600)
}

// macApp builds the Mac app of the clone and gives it as a zip.
func (b *builder) macApp(ctx context.Context) ([]byte, error) {
	signer, err := b.signAsHere(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w\nTo release without the Mac app, add --no-app", err)
	}
	built := filepath.Join(b.dir, "app")
	args := append([]string{"-quiet", "-project", filepath.Join(b.source(), "apple", "Vakhter.xcodeproj"), "-scheme", "VakhterMac",
		"-configuration", "Release", "-derivedDataPath", built}, append(xcodeSigning, "build")...)
	if err := runTool(exec.CommandContext(ctx, "xcodebuild", args...)); err != nil {
		return nil, fmt.Errorf("the Mac app: %w\nTo release without it, add --no-app", err)
	}
	app := filepath.Join(built, "Build", "Products", "Release", "Vakhter.app")
	if err := checkMacApp(ctx, app, signer); err != nil {
		return nil, err
	}
	zip := filepath.Join(b.dir, "app.zip")
	if err := runTool(exec.CommandContext(ctx, "/usr/bin/ditto", "-c", "-k", "--keepParent", app, zip)); err != nil {
		return nil, err
	}
	return os.ReadFile(zip)
}

// testFlight uploads the iPhone app of the clone when its code is newer than the
// computers were. The owner still installs it, in the TestFlight app.
func (b *builder) testFlight(ctx context.Context) error {
	if !hasMacApp() {
		return nil // no app here says how to sign, and another computer can upload
	}
	if b.base != "" {
		changed, err := b.git(ctx, "diff", "--name-only", b.base, "HEAD", "--", "apple", ":!apple/Mac")
		if err != nil || changed == "" {
			return err
		}
	}
	fmt.Fprintln(b.c.errOut, "\nUpload the iPhone app to TestFlight")
	_, err := b.signAsHere(ctx)
	if err == nil {
		cmd := exec.CommandContext(ctx, "make", "testflight")
		cmd.Dir, cmd.Stdout, cmd.Stderr = b.source(), b.c.errOut, b.c.errOut
		err = cmd.Run()
	}
	if err != nil {
		return fmt.Errorf("the iPhone app is not on TestFlight: %w\nTry again with make testflight in a clone of vakhter. If you do not use TestFlight, add --no-testflight", err)
	}
	fmt.Fprintln(b.c.out, "✓ iPhone app: uploaded. Install it in the TestFlight app when Apple has processed it.")
	return nil
}

// xcodeSigning lets Xcode renew the Apple profile, as make install-mac does.
var xcodeSigning = []string{"-allowProvisioningUpdates"}

// checkMacApp refuses an app that is broken, or that could not read the keys of
// the app that is there now: its Mac would have to be paired again.
func checkMacApp(ctx context.Context, app string, now appSigner) error {
	if err := runTool(exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", "--deep", app)); err != nil {
		return err
	}
	got, err := readAppSigner(ctx, app)
	if err != nil {
		return err
	}
	if got != now {
		return fmt.Errorf("the Mac app here is %s, and the one of the release is %s, so it would lose its keys: install the new one once with make install-mac, and pair it again", now, got)
	}
	return nil
}

// finishMacApp is the half of root: it gives the app that it checked to a program
// of the owner. Root itself writes nothing in /Applications, where each program
// of the owner can put a link.
func (c *cli) finishMacApp(ctx context.Context, s upgrade.Settings) error {
	zip, err := os.Open(filepath.Join(layout.At(layout.Upgrade), upgrade.MacAppFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil // the release has no app, or this computer has none
	}
	if err != nil {
		return err
	}
	defer zip.Close()
	if s.Install.Owner == 0 {
		return errors.New("the Mac app: setup ran with no sudo, so nobody knows whose app it is")
	}
	owner := []string{"/usr/bin/sudo", "-n", "-H", "-u", fmt.Sprintf("#%d", s.Install.Owner)}
	out, err := asOwner(ctx, zip, append(owner, layout.At(layout.Binary), "upgrader", "app")...)
	// It was open, so the owner has a session in which it can open again. That is
	// also right when the old app stays.
	if strings.Contains(out, appWasOpen) {
		_, openErr := asOwner(ctx, nil, append([]string{"/bin/launchctl", "asuser", fmt.Sprint(s.Install.Owner)}, append(owner, "/usr/bin/open", layout.At(macAppPath))...)...)
		err = errors.Join(err, openErr)
	}
	if err != nil {
		return fmt.Errorf("the Mac app: %w", err)
	}
	return nil
}

const appWasOpen = "the app was open"

// asOwner runs a command that changes to the owner. A test puts a fake here.
var asOwner = func(ctx context.Context, in io.Reader, args ...string) (stdout string, err error) {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	var out, errOut bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, &out, &errOut
	if err = cmd.Run(); err != nil {
		err = fmt.Errorf("%w: %s", err, bytes.TrimSpace(errOut.Bytes()))
	}
	return out.String(), err
}

// replaceMacApp is the half of the owner: it puts the app of the zip in the place
// of the one that is there, and closes it first.
func (c *cli) replaceMacApp(ctx context.Context) error {
	app := layout.At(macAppPath)
	now, err := readAppSigner(ctx, app)
	if err != nil {
		return err
	}
	// In the same folder, so that the two can change places.
	dir, err := os.MkdirTemp(filepath.Dir(app), ".vakhter-app-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	zip := filepath.Join(dir, "app.zip")
	f, err := os.OpenFile(zip, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.LimitReader(c.in, release.MaxSize))
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := runTool(exec.CommandContext(ctx, "/usr/bin/ditto", "-x", "-k", zip, filepath.Join(dir, "new"))); err != nil {
		return err
	}
	next := filepath.Join(dir, "new", filepath.Base(app))
	if err := checkMacApp(ctx, next, now); err != nil {
		return err
	}
	open, err := closeMacApp(ctx, app)
	if open {
		fmt.Fprintln(c.out, appWasOpen)
	}
	if err != nil {
		return err
	}
	return swapFolders(next, app)
}

// closeMacApp ends the app at this path, and says if it was open.
func closeMacApp(ctx context.Context, app string) (open bool, err error) {
	program := "^" + regexp.QuoteMeta(filepath.Join(app, "Contents", "MacOS")) + "/"
	running := func() bool { return exec.CommandContext(ctx, "/usr/bin/pgrep", "-f", program).Run() == nil }
	if !running() {
		return false, nil
	}
	exec.CommandContext(ctx, "/usr/bin/pkill", "-f", program).Run()
	for range 100 {
		if !running() {
			return true, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return true, errors.New("the app does not close")
}

// finishSSHAgent starts the SSH agent of the owner again, for it runs the old
// program.
func finishSSHAgent(s upgrade.Settings) error {
	if !layout.HasSSHAgent() || s.TokenFile == "" {
		return nil
	}
	_, err := install.InstallSSHAgent(system, agents, layout, install.SSHAgentOptions{
		Owner: s.Install.Owner, OwnerHome: s.Install.OwnerHome, TokenFile: s.TokenFile, Restart: true,
	})
	return err
}
