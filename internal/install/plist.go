package install

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"text/template"
)

var plistTemplate = template.Must(template.New("plist").Funcs(template.FuncMap{
	"esc": func(s string) (string, error) {
		var b bytes.Buffer
		err := xml.EscapeText(&b, []byte(s))
		return b.String(), err
	},
}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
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
	<key>UserName</key>
	<string>{{esc .User}}</string>
	<key>GroupName</key>
	<string>{{esc .User}}</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>{{esc .Log}}</string>
	<key>StandardErrorPath</key>
	<string>{{esc .Log}}</string>
</dict>
</plist>
`))

// serveArgs is the command line of the gateway daemon, program first. The
// prompt flags are there only where the system has a prompt program.
func (l Layout) serveArgs(o Options) []string {
	args := []string{
		l.Binary, "serve",
		"--state", l.State,
		"--public", l.Public,
		"--socket", filepath.Join(l.SocketDir, SocketName),
	}
	if l.HasPromptProgram() {
		args = append(args, "--prompt-binary", l.PromptBinary, "--prompt-plist", l.PromptPlist)
	}
	if o.ApproveName != "" {
		args = append(args, "--approve-name", o.ApproveName)
	}
	if o.ApproveAddr != "" {
		args = append(args, "--approve-addr", o.ApproveAddr)
	}
	if o.ApproveRPID != "" {
		args = append(args, rpIDFlag, o.ApproveRPID)
	}
	return args
}

const rpIDFlag = "--approve-rp-id"

// InstalledRPID is the passkey address that the installed daemon definition
// gives serve, or "" when it gives none. Setup and doctor --fix write the
// definition again from their own options, so they keep this value when the
// person does not give a new one.
func InstalledRPID(l Layout) (string, error) {
	data, err := os.ReadFile(l.on(l.Daemon.File))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var args []string
	if l.Manager == ManagerSystemd {
		args, err = unitExecStart(data)
	} else {
		args, err = plistArgs(data)
	}
	if err != nil {
		return "", fmt.Errorf("read %s: %w", l.Daemon.File, err)
	}
	if i := slices.Index(args, rpIDFlag); i >= 0 && i+1 < len(args) {
		return args[i+1], nil
	}
	return "", nil
}

// plistArgs reads the ProgramArguments of a plist that renderPlist wrote: the
// strings of its one array.
func plistArgs(data []byte) ([]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var args []string
	inArray := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return args, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch {
			case t.Name.Local == "array":
				inArray = true
			case t.Name.Local == "string" && inArray:
				var v string
				if err := dec.DecodeElement(&v, &t); err != nil {
					return nil, err
				}
				args = append(args, v)
			}
		case xml.EndElement:
			if t.Name.Local == "array" {
				return args, nil
			}
		}
	}
}

// renderPlist is the LaunchDaemon file. The paths in it are the paths on the
// running system, so Root is not part of them.
func renderPlist(l Layout, o Options) ([]byte, error) {
	args := l.serveArgs(o)
	var b bytes.Buffer
	err := plistTemplate.Execute(&b, map[string]any{
		"Label": Label,
		"User":  User,
		"Args":  args,
		"Log":   filepath.Join(l.State, "serve.log"),
	})
	return b.Bytes(), err
}

// CertLabel is the launchd label of the job that renews the certificate.
const CertLabel = Label + ".cert"

var certPlistTemplate = template.Must(template.New("certplist").Funcs(template.FuncMap{
	"esc": func(s string) (string, error) {
		var b bytes.Buffer
		err := xml.EscapeText(&b, []byte(s))
		return b.String(), err
	},
}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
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
	<key>StartCalendarInterval</key>
	<dict>
		<key>Hour</key>
		<integer>4</integer>
		<key>Minute</key>
		<integer>17</integer>
	</dict>
	<key>StandardOutPath</key>
	<string>{{esc .Log}}</string>
	<key>StandardErrorPath</key>
	<string>{{esc .Log}}</string>
</dict>
</plist>
`))

// renderCertPlist is the LaunchDaemon that runs `vakhter cert renew` as root
// once a day. It has no UserName: only root may run `tailscale cert`.
// Tailscale renews a certificate only when it is near its end, so most runs
// change nothing.
func renderCertPlist(l Layout) ([]byte, error) {
	var b bytes.Buffer
	err := certPlistTemplate.Execute(&b, map[string]any{
		"Label": CertLabel,
		"Args":  []string{l.Binary, "cert", "renew"},
		"Log":   filepath.Join(l.State, "cert.log"),
	})
	return b.Bytes(), err
}

// PromptLabel is the launchd label of the Touch ID prompt program.
const PromptLabel = Label + ".prompt"

var promptPlistTemplate = template.Must(template.New("promptplist").Funcs(template.FuncMap{
	"esc": func(s string) (string, error) {
		var b bytes.Buffer
		err := xml.EscapeText(&b, []byte(s))
		return b.String(), err
	},
}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{{esc .Label}}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{{esc .Program}}</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>StandardOutPath</key>
	<string>/dev/null</string>
	<key>StandardErrorPath</key>
	<string>/dev/null</string>
</dict>
</plist>
`))

// renderPromptPlist is the LaunchAgent of the prompt program. It names the
// program and no argument: the program takes none. It runs in the graphical
// session of whoever logs in, as that user, which is the only place where macOS
// shows a Touch ID dialog.
func renderPromptPlist(l Layout) ([]byte, error) {
	var b bytes.Buffer
	err := promptPlistTemplate.Execute(&b, map[string]any{"Label": PromptLabel, "Program": l.PromptBinary})
	return b.Bytes(), err
}

// SSHAgentLabel is the launchd label of the owner SSH agent.
const SSHAgentLabel = Label + ".ssh-agent"

var sshAgentPlistTemplate = template.Must(template.New("sshagentplist").Funcs(template.FuncMap{
	"esc": func(s string) (string, error) {
		var b bytes.Buffer
		err := xml.EscapeText(&b, []byte(s))
		return b.String(), err
	},
}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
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
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>StandardOutPath</key>
	<string>{{esc .Log}}</string>
	<key>StandardErrorPath</key>
	<string>{{esc .Log}}</string>
</dict>
</plist>
`))

// renderSSHAgentPlist is the LaunchAgent of the owner SSH agent. launchd
// loads it in the graphical session of each user who logs in, so the agent
// gets the owner's uid and exits with success for any other user; KeepAlive
// then starts it again only after a failure.
func renderSSHAgentPlist(l Layout, o SSHAgentOptions) ([]byte, error) {
	var b bytes.Buffer
	err := sshAgentPlistTemplate.Execute(&b, map[string]any{
		"Label": SSHAgentLabel,
		"Args": []string{
			l.Binary, "ssh-agent",
			"--listen", OwnerAgentSocket(o.OwnerHome),
			"--token-file", o.TokenFile,
			"--only-uid", strconv.Itoa(o.Owner),
			"--launchd-setenv",
		},
		"Log": OwnerAgentLog(o.OwnerHome),
	})
	return b.Bytes(), err
}
