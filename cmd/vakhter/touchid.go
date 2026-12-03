package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/glebglazov/vakhter/internal/codeid"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/prompt"
)

// promptInstaller builds and installs the Touch ID prompt program. Tests
// replace it: the real one needs swiftc and codesign.
var promptInstaller = func(ctx context.Context, owner int) (install.PromptReport, error) {
	socket := filepath.Join(layout.SocketDir, install.SocketName)
	return install.InstallPrompt(system, agents, layout, install.PromptOptions{
		Owner: owner,
		Build: func(out string) error {
			return prompt.Build(ctx, out, prompt.BuildOptions{Socket: socket})
		},
		CodeHash: func(path string) (string, error) {
			id, err := codeid.Static(path)
			return id.CDHash, err
		},
	})
}

// installPrompt is a step of setup. The gateway works with the passkey alone,
// so a Mac that cannot build the program gets a note and no failure.
func (c *cli) installPrompt(ctx context.Context, owner int) (installed bool) {
	rep, err := promptInstaller(ctx, owner)
	for _, s := range rep.Steps {
		c.done(s.Already, s.Name)
	}
	if err != nil {
		fmt.Fprintf(c.errOut, "Touch ID is not set up: %v\nThe passkey on the phone still works. Run sudo vakhter setup again when this is fixed.\n", err)
		return false
	}
	if rep.NotRunning != "" {
		fmt.Fprintf(c.out, "! the prompt program does not run yet: %s\n", rep.NotRunning)
	}
	return true
}

// enrollTouchID is the last step of setup for Touch ID: it waits for the
// program to connect, then enrolls the key of the Mac with a passkey proof.
// Nothing here fails the setup. The owner can run it again.
func (c *cli) enrollTouchID(ctx context.Context, f socketFlags) {
	var st control.Status
	wait := setupWait
	if wait > 20*time.Second {
		wait = 20 * time.Second
	}
	for deadline := time.Now().Add(wait); ; {
		st, _ = ask[control.Status](ctx, c, f, "status", nil)
		if st.TouchID.Attached || time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(setupPoll):
		}
	}
	switch {
	case !st.TouchID.Attached:
		fmt.Fprintln(c.out, "! the prompt program is not connected, so Touch ID is not enrolled: log in at the Mac, then run vakhter proof enroll --touch-id")
	case st.TouchID.Enrolled && st.TouchID.Failure == "":
		c.done(true, "Touch ID key enrolled")
	default:
		if err := c.enrollTouchIDKey(ctx, f); err != nil {
			fmt.Fprintf(c.errOut, "Touch ID is not enrolled: %v\nRun vakhter proof enroll --touch-id to try again.\n", err)
			return
		}
		c.done(false, "Touch ID key enrolled")
	}
}

// enrollTouchIDKey asks the program for a new key. The gateway takes the
// key only with a proof that is not Touch ID, so Touch ID cannot enroll itself.
func (c *cli) enrollTouchIDKey(ctx context.Context, f socketFlags) error {
	fmt.Fprintln(c.out, "Enrolling Touch ID: approve on the phone, then touch the sensor once when the Mac asks.")
	_, err := ask[control.TouchIDEnrolled](ctx, c, f, "touchid.enroll", nil)
	return err
}

// printTouchIDStatus is the Touch ID lines of vakhter status.
func (c *cli) printTouchIDStatus(t control.TouchIDStatus) {
	if !t.Pinned {
		return
	}
	state := "the prompt program is not connected"
	switch {
	case t.Attached && t.Enrolled && t.Failure == "":
		state = "ready"
	case t.Attached && t.Enrolled:
		state = "the key does not work (" + t.Failure + "): run vakhter proof enroll --touch-id"
	case t.Attached:
		state = "connected, no key enrolled: run vakhter proof enroll --touch-id"
	}
	fmt.Fprintf(c.out, "touch id: %s\n", state)
}

// ownerOfFile is the uid that owns a file; PromptFaults checks it is root.
// Tests replace it: they cannot own files as root.
var ownerOfFile = func(path string) (int, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("%s: no owner information", path)
	}
	return int(st.Uid), nil
}
