package install

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Linux is the real System on Linux. It runs getent, useradd and systemctl,
// and it must run as root.
type Linux struct{ Systemd }

const (
	getentNotFound = 2 // getent exit status for a key that is not there
	lastLinuxID    = 999
)

// lookup returns the first line that getent prints for the key, and whether
// the database has the key.
func lookup(database, key string) (line string, found bool, err error) {
	out, code, err := run("getent", database, key)
	if err != nil {
		return "", false, err
	}
	switch code {
	case 0:
		line, _, _ = strings.Cut(out, "\n")
		return line, true, nil
	case getentNotFound:
		return "", false, nil
	}
	return "", false, fmt.Errorf("getent %s %s: exit %d: %s", database, key, code, strings.TrimSpace(out))
}

// idOf reads the third field of a passwd or group line, the uid or the gid.
func idOf(line string) (int, error) {
	fields := strings.Split(line, ":")
	if len(fields) < 3 {
		return 0, fmt.Errorf("bad line %q", line)
	}
	return strconv.Atoi(fields[2])
}

// UserID says ok only when the group exists too: CreateUser makes the group
// first, so a user with a group is a user that is whole.
func (Linux) UserID(name string) (int, bool, error) {
	line, found, err := lookup("passwd", name)
	if err != nil || !found {
		return 0, false, err
	}
	if _, found, err := lookup("group", name); err != nil || !found {
		return 0, false, err
	}
	uid, err := idOf(line)
	if err != nil {
		return 0, false, fmt.Errorf("getent passwd %s: %w", name, err)
	}
	return uid, true, nil
}

// FreeSystemID counts down from 999, the top of the system range on Linux,
// to 200, and returns the first number that no user and no group has.
func (Linux) FreeSystemID() (int, error) {
	used := map[int]bool{}
	for _, database := range []string{"passwd", "group"} {
		out, code, err := run("getent", database)
		if err != nil {
			return 0, err
		}
		if code != 0 {
			return 0, fmt.Errorf("getent %s: exit %d: %s", database, code, strings.TrimSpace(out))
		}
		for _, line := range strings.Split(out, "\n") {
			if id, err := idOf(line); err == nil {
				used[id] = true
			}
		}
	}
	for id := lastLinuxID; id >= firstSystemID; id-- {
		if !used[id] {
			return id, nil
		}
	}
	return 0, fmt.Errorf("no free uid and gid in %d..%d", firstSystemID, lastLinuxID)
}

// CreateUser makes the group first and the user last, so UserID only says ok
// for a user that is whole. The user has no home folder and no shell.
func (l Linux) CreateUser(name string, uid, gid int) error {
	if err := l.DeleteUser(name); err != nil {
		return err
	}
	if err := mustRun("groupadd", "--system", "--gid", strconv.Itoa(gid), name); err != nil {
		return err
	}
	return mustRun("useradd", "--system", "--uid", strconv.Itoa(uid), "--gid", name,
		"--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin",
		"--comment", "vakhter gateway", name)
}

// DeleteUser removes the user, then the group when it is still there. Each
// is looked up first, because userdel and groupdel fail for a missing name.
func (Linux) DeleteUser(name string) error {
	for _, step := range []struct{ database, command string }{{"passwd", "userdel"}, {"group", "groupdel"}} {
		_, found, err := lookup(step.database, name)
		if err != nil {
			return err
		}
		if found {
			if err := mustRun(step.command, name); err != nil {
				return err
			}
		}
	}
	return nil
}

func (Linux) Chown(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }

func (Linux) PortBusy(addr string) (bool, error) { return portBusy(addr) }

// Real is the System of the system that runs now. The second value is the
// part that runs programs in the owner's session: nil where there is none.
func Real(goos string) (System, OwnerAgents) {
	if goos == "linux" {
		return Linux{}, nil
	}
	return MacOS{}, MacOS{}
}

func (Linux) Sync(f *os.File) error { return f.Sync() }
