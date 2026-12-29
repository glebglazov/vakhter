package install

import "path/filepath"

// Manager is the service manager of the system: it starts the daemon at boot
// and keeps it running, and it runs the renewal job.
type Manager int

const (
	ManagerLaunchd Manager = iota
	ManagerSystemd
)

func (m Manager) String() string {
	if m == ManagerSystemd {
		return "systemd"
	}
	return "launchd"
}

// makesSocketDir says whether the manager makes the socket folder at each
// start of the daemon. Then install leaves it alone: it is not there between
// a boot and the start, so it would be a false fault.
func (m Manager) makesSocketDir() bool { return m == ManagerSystemd }

// LogHint says where the daemon's output goes, for a message that sends the
// person to it.
func (l Layout) LogHint() string {
	if l.Manager == ManagerSystemd {
		return "journalctl -u " + l.Daemon.Name
	}
	return filepath.Join(l.State, "serve.log")
}

// unitNoun names the definition file of a job, for the lines of a report.
func (m Manager) unitNoun() string {
	if m == ManagerSystemd {
		return "systemd unit"
	}
	return "LaunchDaemon"
}

// StatusCommand is the command that shows a job to a person who debugs it.
func (m Manager) StatusCommand(name string) string {
	if m == ManagerSystemd {
		return "systemctl status " + name
	}
	return "launchctl print system/" + name
}

// unitFile is one file that defines a job.
type unitFile struct {
	path string // on the running system
	data []byte
}

// daemonFiles are the files that define the gateway daemon.
func (l Layout) daemonFiles(o Options) ([]unitFile, error) {
	render := renderPlist
	if l.Manager == ManagerSystemd {
		render = renderDaemonUnit
	}
	data, err := render(l, o)
	return []unitFile{{l.Daemon.File, data}}, err
}

// renewalFiles are the files that define the daily certificate renewal.
func (l Layout) renewalFiles() ([]unitFile, error) {
	if l.Manager == ManagerSystemd {
		return renderRenewalUnits(l)
	}
	data, err := renderCertPlist(l)
	return []unitFile{{l.Renewal.File, data}}, err
}

// unitPaths are the definition files that setup writes.
func (l Layout) unitPaths() []string {
	paths := []string{l.Daemon.File, l.Renewal.File}
	if l.RenewalRun != "" {
		paths = append(paths, l.RenewalRun)
	}
	for _, svc := range l.Upgrader {
		paths = append(paths, svc.File)
	}
	if l.UpgraderRun != "" {
		paths = append(paths, l.UpgraderRun)
	}
	return paths
}

func anyDiffers(l Layout, files []unitFile) bool {
	for _, f := range files {
		if differs(l.on(f.path), f.data) {
			return true
		}
	}
	return false
}

// writeUnits writes the files, root-owned, and says whether one changed.
func writeUnits(sys System, l Layout, files []unitFile) (changed bool, err error) {
	for _, f := range files {
		c, err := writeFile(sys, l.on(f.path), f.data, 0o644, 0, 0)
		if err != nil {
			return false, err
		}
		changed = changed || c
	}
	return changed, nil
}
