package install

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"text/template"
)

// The names of the jobs on Linux. The timer starts the renewal service once a day.
const (
	SystemdService     = "vakhter.service"
	SystemdCertService = "vakhter-cert.service"
	SystemdTimer       = "vakhter-cert.timer"
)

// Systemd is the service manager of Linux, through systemctl. It runs as root.
type Systemd struct{}

// ServiceLoaded is true for a job that is enabled, so it starts at boot, and
// active, so it runs now. A job that is enabled and has failed is not loaded:
// LoadService starts it again.
func (Systemd) ServiceLoaded(name string) (bool, error) {
	for _, verb := range []string{"is-enabled", "is-active"} {
		_, code, err := run("systemctl", verb, "--quiet", name)
		if err != nil {
			return false, err
		}
		if code != 0 {
			return false, nil
		}
	}
	return true, nil
}

// LoadService reads the definition files again, then enables the job and
// starts it. A timer starts its service at the times it names.
func (Systemd) LoadService(name, _ string) error {
	if err := mustRun("systemctl", "daemon-reload"); err != nil {
		return err
	}
	return mustRun("systemctl", "enable", "--now", name)
}

func (Systemd) UnloadService(name string) error {
	return mustRun("systemctl", "disable", "--now", name)
}

// unitArg quotes one word of an ExecStart line. systemd reads %, $ and the
// backslash inside quotes, so a value that holds one still stays one word.
func unitArg(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$", "\n", `\n`).Replace(s) + `"`
}

// unitExecStart reads the words of the ExecStart line of a unit that
// renderDaemonUnit wrote, each quoted by unitArg.
func unitExecStart(data []byte) ([]string, error) {
	for line := range strings.Lines(string(data)) {
		rest, ok := strings.CutPrefix(strings.TrimRight(line, "\n"), "ExecStart=")
		if !ok {
			continue
		}
		var args []string
		for rest != "" {
			if rest[0] != '"' {
				return nil, errors.New("an ExecStart word is not quoted")
			}
			var word strings.Builder
			i := 1
			for ; i < len(rest) && rest[i] != '"'; i++ {
				c := rest[i]
				if (c == '\\' || c == '%' || c == '$') && i+1 < len(rest) {
					i++
					if c == '\\' && rest[i] == 'n' {
						c = '\n'
					} else {
						c = rest[i]
					}
				}
				word.WriteByte(c)
			}
			if i == len(rest) {
				return nil, errors.New("an ExecStart word has no closing quote")
			}
			args = append(args, word.String())
			rest = strings.TrimLeft(rest[i+1:], " ")
		}
		return args, nil
	}
	return nil, errors.New("the unit has no ExecStart line")
}

func unitLine(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = unitArg(a)
	}
	return strings.Join(quoted, " ")
}

var daemonUnitTemplate = template.Must(template.New("service").Parse(`[Unit]
Description=vakhter tool gateway
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
User={{.User}}
Group={{.User}}
ExecStart={{.ExecStart}}
Restart=always
RestartSec=2
RuntimeDirectory={{.RuntimeDirectory}}
RuntimeDirectoryMode=0755
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`))

// renderDaemonUnit is the unit of the gateway. systemd makes the socket folder
// at each start, owned by the user: /run is empty after a boot, so a folder
// that install made once would be gone when the daemon starts.
func renderDaemonUnit(l Layout, o Options) ([]byte, error) {
	dir, ok := strings.CutPrefix(l.SocketDir, "/run/")
	if !ok {
		return nil, fmt.Errorf("the socket folder %s is not under /run, where systemd makes it", l.SocketDir)
	}
	var b bytes.Buffer
	err := daemonUnitTemplate.Execute(&b, map[string]any{
		"User":             User,
		"ExecStart":        unitLine(l.serveArgs(o)),
		"RuntimeDirectory": dir,
	})
	return b.Bytes(), err
}

var certServiceTemplate = template.Must(template.New("certservice").Parse(`[Unit]
Description=Renew the certificate of the vakhter approval page
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart={{.ExecStart}}
`))

// The timer has no [Install] user: only root may run tailscale cert, and the
// service has no User line.
const certTimer = `[Unit]
Description=Daily renewal of the certificate of the vakhter approval page

[Timer]
OnCalendar=*-*-* 04:17:00
Persistent=true

[Install]
WantedBy=timers.target
`

// renderRenewalUnits are the service that runs `vakhter cert renew` as root
// and the timer that starts it once a day. Tailscale renews a certificate only
// when it is near its end, so most runs change nothing. Persistent makes a
// machine that was off at 04:17 run the job when it starts.
func renderRenewalUnits(l Layout) ([]unitFile, error) {
	var b bytes.Buffer
	err := certServiceTemplate.Execute(&b, map[string]any{"ExecStart": unitLine([]string{l.Binary, "cert", "renew"})})
	return []unitFile{{l.RenewalRun, b.Bytes()}, {l.Renewal.File, []byte(certTimer)}}, err
}
