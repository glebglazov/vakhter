package install

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// MacOS is the real System on macOS. It runs dscl and launchctl, and it must
// run as root.
type MacOS struct{ Launchd }

const (
	firstSystemID   = 200
	lastSystemID    = 499
	dsRecordMissing = 56 // dscl exit status for eDSRecordNotFound
)

func (MacOS) UserID(name string) (int, bool, error) {
	out, code, err := run("dscl", ".", "-read", "/Users/"+name, "UniqueID")
	if err != nil {
		return 0, false, err
	}
	if code == dsRecordMissing {
		return 0, false, nil
	}
	if code != 0 {
		return 0, false, fmt.Errorf("dscl read %s: exit %d: %s", name, code, strings.TrimSpace(out))
	}
	// A record with no UniqueID prints "No such key" and exits 0.
	value, found := strings.CutPrefix(strings.TrimSpace(out), "UniqueID:")
	if !found {
		return 0, false, nil
	}
	uid, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, false, fmt.Errorf("dscl read %s: bad UniqueID %q", name, value)
	}
	return uid, true, nil
}

// usedIDs reads the last column of a "dscl . -list" listing.
func usedIDs(path, attribute string, used map[int]bool) error {
	out, code, err := run("dscl", ".", "-list", path, attribute)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("dscl list %s: exit %d: %s", path, code, strings.TrimSpace(out))
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if id, err := strconv.Atoi(fields[len(fields)-1]); err == nil {
			used[id] = true
		}
	}
	return nil
}

func (MacOS) FreeSystemID() (int, error) {
	used := map[int]bool{}
	if err := usedIDs("/Users", "UniqueID", used); err != nil {
		return 0, err
	}
	if err := usedIDs("/Groups", "PrimaryGroupID", used); err != nil {
		return 0, err
	}
	for id := firstSystemID; id <= lastSystemID; id++ {
		if !used[id] {
			return id, nil
		}
	}
	return 0, fmt.Errorf("no free uid and gid in %d..%d", firstSystemID, lastSystemID)
}

// CreateUser writes the group first and the user's UniqueID last, so UserID
// only says ok for a user that is whole.
func (m MacOS) CreateUser(name string, uid, gid int) error {
	if err := m.DeleteUser(name); err != nil {
		return err
	}
	id, gidText := strconv.Itoa(uid), strconv.Itoa(gid)
	g, u := "/Groups/"+name, "/Users/"+name
	steps := [][]string{
		{"-create", g},
		{"-create", g, "PrimaryGroupID", gidText},
		{"-create", g, "Password", "*"},
		{"-create", u},
		{"-create", u, "UserShell", "/usr/bin/false"},
		{"-create", u, "RealName", "vakhter gateway"},
		{"-create", u, "NFSHomeDirectory", "/var/empty"},
		{"-create", u, "PrimaryGroupID", gidText},
		{"-create", u, "IsHidden", "1"},
		{"-create", u, "Password", "*"},
		{"-create", u, "UniqueID", id},
	}
	for _, step := range steps {
		if err := mustRun("dscl", append([]string{"."}, step...)...); err != nil {
			return err
		}
	}
	return nil
}

// DeleteUser reads each record before it deletes it: dscl -delete of a
// missing record exits with a status that also means other failures
// (185, eDSUnknownNodeName, on macOS 27).
func (MacOS) DeleteUser(name string) error {
	for _, record := range []string{"/Users/" + name, "/Groups/" + name} {
		out, code, err := run("dscl", ".", "-read", record, "RecordName")
		if err != nil {
			return err
		}
		if code == dsRecordMissing {
			continue
		}
		if code != 0 {
			return fmt.Errorf("dscl read %s: exit %d: %s", record, code, strings.TrimSpace(out))
		}
		if err := mustRun("dscl", ".", "-delete", record); err != nil {
			return err
		}
	}
	return nil
}

func (MacOS) Chown(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }

func (MacOS) PortBusy(addr string) (bool, error) { return portBusy(addr) }

func (MacOS) Sync(f *os.File) error { return f.Sync() }
