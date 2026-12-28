//go:build sandbox

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const sandboxAppID = "dev.vakhter.sandbox"

// sandboxDevices gives the simulator device type of each name in list, and
// whether the app opens on this Mac too.
func sandboxDevices(list string) (out []string, mac bool, err error) {
	if list == "none" || list == "" {
		return nil, false, nil
	}
	for _, name := range strings.Split(list, ",") {
		switch name {
		case "iphone":
			out = append(out, "iPhone 17")
		case "ipad":
			out = append(out, "iPad Pro 11-inch (M5)")
		case "mac":
			mac = true
		default:
			return nil, false, fmt.Errorf("--app %q: use iphone, ipad and mac, with commas, or none", list)
		}
	}
	return out, mac, nil
}

// startMacApp builds the app with the compile flag SANDBOX and opens it. That
// build has keys in memory that ask for no finger, and it finds the gateway
// "one" in dir. It gives what closes the app.
func startMacApp(ctx context.Context, source, dir string, log io.Writer) (func(), error) {
	apple := filepath.Join(source, "apple")
	products := filepath.Join(apple, "build", "sandbox-mac")
	fmt.Fprintln(log, "Building the Mac app ...")
	if _, err := tool(ctx, "xcodebuild", "-quiet", "-project", filepath.Join(apple, "Vakhter.xcodeproj"), "-scheme", "VakhterMac",
		"-configuration", "Debug", "-derivedDataPath", products, "PRODUCT_BUNDLE_IDENTIFIER="+sandboxAppID,
		"SWIFT_ACTIVE_COMPILATION_CONDITIONS=DEBUG SANDBOX", "CODE_SIGN_STYLE=Manual", "CODE_SIGN_IDENTITY=-",
		"CODE_SIGN_ENTITLEMENTS=", "INFOPLIST_FILE=VakhterMacSandbox.plist", // macOS refuses a CA of our own without it
		"ONLY_ACTIVE_ARCH=YES", "build"); err != nil {
		return nil, err
	}
	app := exec.Command(filepath.Join(products, "Build", "Products", "Debug", "Vakhter.app", "Contents", "MacOS", "Vakhter"))
	app.Env = append(os.Environ(), "VAKHTER_SANDBOX="+dir)
	if err := app.Start(); err != nil {
		return nil, err
	}
	return func() {
		app.Process.Kill()
		app.Wait()
		tool(context.Background(), "defaults", "delete", sandboxAppID) // where its windows were
	}, nil
}

// simulators are the ones that this sandbox made. It makes its own, because
// they must trust its CA, and it deletes them when it stops.
type simulators []string

// startSimulators builds the app and opens it in a new simulator for each
// device type. It gives the simulators that it made, also with an error.
func startSimulators(ctx context.Context, source, dir string, types []string, log io.Writer) (simulators, error) {
	apple := filepath.Join(source, "apple")
	products := filepath.Join(apple, "build", "sandbox")
	fmt.Fprintln(log, "Building the app ...")
	if _, err := tool(ctx, "xcodebuild", "-quiet", "-project", filepath.Join(apple, "Vakhter.xcodeproj"), "-scheme", "Vakhter",
		"-destination", "generic/platform=iOS Simulator", "-derivedDataPath", products,
		"PRODUCT_BUNDLE_IDENTIFIER="+sandboxAppID+"$(APP_ID_SUFFIX)", // of the extension
		"ONLY_ACTIVE_ARCH=YES", "ARCHS=arm64", "build"); err != nil {
		return nil, err
	}
	var sims simulators
	for _, t := range types {
		fmt.Fprintf(log, "Starting a new %s simulator ...\n", t)
		udid, err := tool(ctx, "xcrun", "simctl", "create", "vakhter sandbox "+t, t)
		if err != nil {
			return sims, err
		}
		sims = append(sims, udid)
	}
	ready := make(chan error, len(sims))
	for _, udid := range sims {
		go func() { ready <- openAppIn(ctx, udid, filepath.Join(dir, "ca.pem"), products) }()
	}
	var errs []error
	for range sims {
		errs = append(errs, <-ready)
	}
	if err := errors.Join(errs...); err != nil {
		return sims, err
	}
	var face strings.Builder
	face.WriteString("#!/bin/sh\n")
	for _, udid := range sims {
		for _, sensor := range []string{"pearl", "fingerTouch"} {
			fmt.Fprintf(&face, "xcrun simctl spawn %s notifyutil -p com.apple.BiometricKit_Sim.%s.match\n", udid, sensor)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "face"), []byte(face.String()), 0o700); err != nil {
		return sims, err
	}
	showSimulators(ctx, log)
	return sims, nil
}

func openAppIn(ctx context.Context, udid, ca, products string) error {
	for _, args := range [][]string{
		{"bootstatus", udid, "-b"},
		{"keychain", udid, "add-root-cert", ca},
		{"spawn", udid, "notifyutil", "-s", "com.apple.BiometricKit.enrollmentChanged", "1"}, // a face is enrolled
		{"spawn", udid, "notifyutil", "-p", "com.apple.BiometricKit.enrollmentChanged"},
		{"install", udid, filepath.Join(products, "Build", "Products", "Debug-iphonesimulator", "Vakhter.app")},
		{"launch", udid, sandboxAppID},
	} {
		if _, err := tool(ctx, "xcrun", append([]string{"simctl"}, args...)...); err != nil {
			return err
		}
	}
	return nil
}

// showSimulators opens the window of the simulators. They run without it, so
// a failure is only a note.
func showSimulators(ctx context.Context, log io.Writer) {
	developer, err := tool(ctx, "xcode-select", "-p")
	for _, app := range []string{"../Applications/DeviceHub.app", "Applications/Simulator.app"} { // Xcode 27, and before
		if err == nil {
			if _, openErr := tool(ctx, "open", filepath.Join(developer, app)); openErr == nil {
				return
			}
		}
	}
	fmt.Fprintln(log, "The simulators run, but their window did not open. Open it from Xcode.")
}

func (s simulators) remove() {
	for _, udid := range s {
		// Not the context of the sandbox: that one is done by now.
		tool(context.Background(), "xcrun", "simctl", "shutdown", udid)
		if _, err := tool(context.Background(), "xcrun", "simctl", "delete", udid); err != nil {
			fmt.Fprintln(os.Stderr, "vakhter:", err)
		}
	}
}

func tool(ctx context.Context, name string, args ...string) (string, error) {
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w\n%s%s", name, strings.Join(args, " "), err, errOut.Bytes(), out.Bytes())
	}
	return strings.TrimSpace(out.String()), nil
}
