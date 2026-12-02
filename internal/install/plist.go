package install

import (
	"bytes"
	"encoding/xml"
	"path/filepath"
	"strings"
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

// renderPlist is the LaunchDaemon file. The paths in it are the paths on the
// running system, so Root is not part of them.
func renderPlist(l Layout, o Options) ([]byte, error) {
	args := []string{
		l.Binary, "serve",
		"--state", l.State,
		"--public", l.Public,
		"--socket", filepath.Join(l.SocketDir, SocketName),
	}
	if o.ApproveName != "" {
		args = append(args, "--approve-name", o.ApproveName)
	}
	if o.ApproveAddr != "" {
		args = append(args, "--approve-addr", o.ApproveAddr)
	}
	if len(o.ApproveFrom) > 0 {
		args = append(args, "--approve-from", strings.Join(o.ApproveFrom, ","))
	}
	var b bytes.Buffer
	err := plistTemplate.Execute(&b, map[string]any{
		"Label": Label,
		"User":  User,
		"Args":  args,
		"Log":   filepath.Join(l.State, "serve.log"),
	})
	return b.Bytes(), err
}
