package install

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Launchd is the service manager of macOS, through launchctl. It runs as root.
type Launchd struct{}

const launchdNoService = 113 // launchctl exit status for a service it does not know

func (Launchd) ServiceLoaded(label string) (bool, error) {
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

func (Launchd) LoadService(_, plist string) error {
	return mustRun("launchctl", "bootstrap", "system", plist)
}

func guiDomain(uid int) string { return "gui/" + strconv.Itoa(uid) }

func (Launchd) AgentLoaded(uid int, label string) (bool, error) {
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

func (Launchd) BootstrapAgent(uid int, plist string) error {
	return mustRun("launchctl", "bootstrap", guiDomain(uid), plist)
}

func (Launchd) BootoutAgent(uid int, label string) error {
	return mustRun("launchctl", "bootout", guiDomain(uid)+"/"+label)
}

func (Launchd) AgentAnswers(socket string) bool {
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (Launchd) UnloadService(label string) error {
	return mustRun("launchctl", "bootout", "system/"+label)
}
