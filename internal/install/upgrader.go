package install

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/template"
)

// The names of the upgrader. On Linux the path unit and the timer start the
// service; launchd has all of it in one job.
const (
	UpgraderLabel          = Label + ".upgrader"
	SystemdUpgraderService = "vakhter-upgrader.service"
	SystemdUpgraderPath    = "vakhter-upgrader.path"
	SystemdUpgraderTimer   = "vakhter-upgrader.timer"
)

// UpgraderProgram is the last program that worked. The upgrader runs it, so a
// new program that does not work cannot break the way back.
func (l Layout) UpgraderProgram() string { return filepath.Join(l.Upgrade, "vakhter") }

// UpgraderLog is in root's folder, as certLog.
func (l Layout) UpgraderLog() string { return filepath.Join(filepath.Dir(l.State), "upgrader.log") }

// upgraderWatches are the files of the gateway whose change starts the upgrader:
// a new release, the last part of its files, and a new roster.
func (l Layout) upgraderWatches() []string {
	return []string{
		filepath.Join(l.State, "release"), filepath.Join(l.State, "release", "files"), filepath.Join(l.State, "roster.json"),
	}
}

// UpgraderSees changes when a watched file does. systemd starts no second job
// for a change that comes while the job runs, so the job compares it itself.
func (l Layout) UpgraderSees() string {
	var b strings.Builder
	for _, path := range l.upgraderWatches() {
		if st, err := os.Stat(l.At(path)); err == nil {
			fmt.Fprintln(&b, st.ModTime().UnixNano())
		} else {
			fmt.Fprintln(&b, "none")
		}
	}
	return b.String()
}

func (l Layout) upgraderArgs() []string { return []string{l.UpgraderProgram(), "upgrader", "run"} }

var upgraderPlistTemplate = template.Must(template.New("upgraderplist").Funcs(plistFuncs).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{{esc .Label}}</string>
	<key>ProgramArguments</key>
	<array>
{{- range .Args}}
		<string>{{esc .}}</string>
{{- end}}
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>StartInterval</key>
	<integer>600</integer>
	<key>WatchPaths</key>
	<array>
{{- range .Watches}}
		<string>{{esc .}}</string>
{{- end}}
	</array>
	<key>StandardOutPath</key>
	<string>{{esc .Log}}</string>
	<key>StandardErrorPath</key>
	<string>{{esc .Log}}</string>
</dict>
</plist>
`))

// A release arrives in many parts, and each one can start the service, so it
// has no start limit: systemd would stop the path unit at the limit.
var upgraderServiceTemplate = template.Must(template.New("upgraderservice").Parse(`[Unit]
Description=Install the vakhter releases that the owner signed
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart={{.ExecStart}}
`))

var upgraderPathTemplate = template.Must(template.New("upgraderpath").Parse(`[Unit]
Description=Start the vakhter upgrader when the gateway has a new release or roster

[Path]
{{- range .Watches}}
PathChanged={{.}}
{{- end}}

[Install]
WantedBy=multi-user.target
`))

const upgraderTimer = `[Unit]
Description=Start the vakhter upgrader after a boot and every 10 minutes

[Timer]
OnBootSec=30
OnUnitInactiveSec=600

[Install]
WantedBy=timers.target
`

// upgraderFiles are the files that define the job of the upgrader, which runs
// as root. A change of the watched files can be missed, so it also starts at
// each boot and every 10 minutes.
func (l Layout) upgraderFiles() ([]unitFile, error) {
	type part struct {
		to   string
		tmpl *template.Template
	}
	parts := []part{{l.Upgrader[0].File, upgraderPlistTemplate}}
	if l.Manager == ManagerSystemd {
		parts = []part{{l.UpgraderRun, upgraderServiceTemplate}, {l.Upgrader[0].File, upgraderPathTemplate}}
	}
	var out []unitFile
	for _, p := range parts {
		var b bytes.Buffer
		if err := p.tmpl.Execute(&b, map[string]any{
			"Label": UpgraderLabel, "Args": l.upgraderArgs(), "ExecStart": unitLine(l.upgraderArgs()),
			"Watches": l.upgraderWatches(), "Log": l.UpgraderLog(),
		}); err != nil {
			return nil, err
		}
		out = append(out, unitFile{p.to, b.Bytes()})
	}
	if l.Manager == ManagerSystemd {
		out = append(out, unitFile{l.Upgrader[1].File, []byte(upgraderTimer)})
	}
	return out, nil
}

// InstallUpgrader puts the program and the job of the upgrader in place. Only
// setup calls it, never the upgrader: to load a changed job, the service manager
// has to stop it, and with it the upgrade that runs.
func InstallUpgrader(sys System, l Layout, program []byte) (already bool, err error) {
	files, err := l.upgraderFiles()
	if err != nil {
		return false, err
	}
	if err := makeDir(sys, l.on(l.Upgrade), 0o755, 0, 0); err != nil {
		return false, err
	}
	changed := differs(l.on(l.UpgraderProgram()), program)
	if err := WriteRootFile(sys, l.on(l.UpgraderProgram()), program, 0o755); err != nil {
		return false, err
	}
	if anyDiffers(l, files) {
		changed = true
		for _, svc := range l.Upgrader {
			if err := stopService(sys, svc.Name); err != nil {
				return false, err
			}
		}
	}
	if _, err := writeUnits(sys, l, files); err != nil {
		return false, err
	}
	for _, svc := range l.Upgrader {
		started, err := startService(sys, svc, l)
		if err != nil {
			return false, err
		}
		changed = changed || started
	}
	return !changed, nil
}

// StartUpgrader loads the job of the upgrader again, for doctor.
func StartUpgrader(sys System, l Layout) error {
	for _, svc := range l.Upgrader {
		if err := restart(sys, l, svc); err != nil {
			return err
		}
	}
	return nil
}

// UpgraderMissing gives the first job of the upgrader that the service manager
// does not have, and whether its file is there.
func UpgraderMissing(sys System, l Layout) (name string, installed bool, err error) {
	for _, svc := range l.Upgrader {
		loaded, err := sys.ServiceLoaded(svc.Name)
		if err != nil || !loaded {
			_, statErr := os.Stat(l.on(svc.File))
			return svc.Name, statErr == nil, err
		}
	}
	return "", true, nil
}
