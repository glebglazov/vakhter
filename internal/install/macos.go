package install

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// MacOS is the real System. It runs dscl and launchctl, and it must run as root.
type MacOS struct{}

const (
	firstSystemID    = 200
	lastSystemID     = 499
	dsRecordMissing  = 56  // dscl exit status for eDSRecordNotFound
	launchdNoService = 113 // launchctl exit status for a service it does not know
)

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

func (MacOS) Chown(path string, uid, gid int) error {
	return os.Chown(path, uid, gid)
}

func (MacOS) ServiceLoaded(label string) (bool, error) {
	out, code, err := run("launchctl", "print", "system/"+label)
	if err != nil {
		return false, err
	}
	switch code {
	case 0:
		return true, nil
	case launchdNoService:
		return false, nil
	}
	return false, fmt.Errorf("launchctl print %s: exit %d: %s", label, code, strings.TrimSpace(out))
}

func (MacOS) Bootstrap(plist string) error {
	return mustRun("launchctl", "bootstrap", "system", plist)
}

func guiDomain(uid int) string { return "gui/" + strconv.Itoa(uid) }

func (MacOS) AgentLoaded(uid int, label string) (bool, error) {
	out, code, err := run("launchctl", "print", guiDomain(uid)+"/"+label)
	if err != nil {
		return false, err
	}
	switch code {
	case 0:
		return true, nil
	case launchdNoService:
		return false, nil
	}
	return false, fmt.Errorf("launchctl print %s/%s: exit %d: %s", guiDomain(uid), label, code, strings.TrimSpace(out))
}

func (MacOS) BootstrapAgent(uid int, plist string) error {
	return mustRun("launchctl", "bootstrap", guiDomain(uid), plist)
}

func (MacOS) BootoutAgent(uid int, label string) error {
	return mustRun("launchctl", "bootout", guiDomain(uid)+"/"+label)
}

func (MacOS) PortBusy(addr string) (bool, error) {
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false, nil
	}
	conn.Close()
	return true, nil
}

func (MacOS) Bootout(label string) error {
	return mustRun("launchctl", "bootout", "system/"+label)
}
