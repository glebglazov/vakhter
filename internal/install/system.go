// Package install puts the gateway on its own system user, as steps that
// are safe to run again. Everything that touches the operating system goes
// through System, so tests run the steps against a temp folder and a fake.
package install

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// User is the system user, and the group with the same name and number.
const User = "_vakhter"

// Label is the launchd label of the gateway daemon.
const Label = "dev.glebglazov.vakhter"

// System is the part of the operating system that the install steps change:
// the system user, who owns a path, and the service manager. The files are
// not here: the steps write them under Layout.Root.
type System interface {
	// UserID says whether the user exists with all its records, and its uid.
	UserID(name string) (uid int, ok bool, err error)
	// CreateUser makes the user and the group of the same name. Install
	// passes the same number for both. A half-made user from an earlier run is replaced.
	CreateUser(name string, uid, gid int) error
	// FreeSystemID returns a number in 200..499 that no user has as uid and
	// no group has as gid.
	FreeSystemID() (int, error)
	// DeleteUser removes the user and the group. Missing ones are fine.
	DeleteUser(name string) error
	// Chown sets the owner of an open file or folder. It takes no path: a path
	// in a folder of _vakhter can lead to a file of root by the time of the call.
	Chown(f *os.File, uid, gid int) error
	// Sync returns when the file is on the disk, so that a power loss keeps it.
	Sync(f *os.File) error
	// PortBusy says whether a process listens on the address.
	PortBusy(addr string) (bool, error)
	Services
}

// Services is the service manager: launchd or systemd. A job has a name in
// the manager and a definition file.
type Services interface {
	// ServiceLoaded says whether the manager has the job and keeps it: loaded
	// in launchd's system domain, or enabled and active in systemd.
	ServiceLoaded(name string) (bool, error)
	// LoadService makes the manager start the job from its definition file,
	// now and at every boot.
	LoadService(name, file string) error
	// UnloadService stops the job and takes it out of the manager. It can
	// return before ServiceLoaded says no: stopService waits for that.
	UnloadService(name string) error
}

// OwnerAgents is the part of launchd that runs programs in the owner's
// graphical session, such as the owner SSH agent. Only macOS has it.
type OwnerAgents interface {
	// AgentLoaded says whether launchd has the LaunchAgent in the owner's
	// graphical session, the gui/<uid> domain.
	AgentLoaded(uid int, label string) (bool, error)
	// BootstrapAgent loads the LaunchAgent in the plist file into the owner's
	// graphical session. It fails while that user has no session.
	BootstrapAgent(uid int, plist string) error
	// BootoutAgent stops the LaunchAgent in the owner's session and unloads it.
	// It can return before AgentLoaded says no: stopAgent waits for that.
	BootoutAgent(uid int, label string) error
	// AgentAnswers says whether a process listens on the Unix socket.
	AgentAnswers(socket string) bool
}

func portBusy(addr string) (bool, error) {
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false, nil
	}
	conn.Close()
	return true, nil
}

func run(name string, args ...string) (string, int, error) {
	cmd := exec.Command(name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return out.String(), exit.ExitCode(), nil
	}
	if err != nil {
		return "", -1, fmt.Errorf("%s: %w", name, err)
	}
	return out.String(), 0, nil
}

func mustRun(name string, args ...string) error {
	out, code, err := run(name, args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("%s %s: exit %d: %s", name, strings.Join(args, " "), code, strings.TrimSpace(out))
	}
	return nil
}
