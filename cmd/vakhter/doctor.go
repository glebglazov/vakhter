package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/secrets"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

// The parts of the machine that doctor reads and a test replaces: who owns a
// path, and the certificate that the approval page serves.
var (
	pathOwner = func(path string) (int, error) {
		fi, err := os.Stat(path)
		if err != nil {
			return 0, err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, errors.New("no owner for " + path)
		}
		return int(st.Uid), nil
	}
	tlsDial = func(addr, serverName string) (*x509.Certificate, error) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr,
			// The name and the dates are checked by doctor, so that a bad
			// certificate is described and not only refused.
			&tls.Config{ServerName: serverName, InsecureSkipVerify: true})
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0], nil
	}
)

// minCertDays is how many days a certificate needs left: the renewal job
// asks for a new one 14 days before the end, so less means the job is stuck.
const minCertDays = 14

type verdict int

const (
	pass verdict = iota
	fail
	warn
	skip
)

func (v verdict) mark() string { return [...]string{"✓", "✗", "!", "–"}[v] }

func (v verdict) String() string { return [...]string{"pass", "fail", "warn", "skip"}[v] }

// Who must do a step. An agent loops on doctor --json: it runs the agent
// steps and hands every other step to the person.
const (
	whoAgent  = "agent"  // a command an agent can run
	whoSudo   = "sudo"   // the person types their password
	whoPhone  = "phone"  // the person taps the approval device
	whoPerson = "person" // the person does it at the computer
)

var phoneFixes = []string{"policy approve", "token issue", "proof enroll", "proof device add", "secrets load", "tap the notice", "on the phone", "vakhter app"}

// whoOf says who must do the step that fix names, from what the fix needs.
func whoOf(fix string) string {
	switch {
	case fix == "":
		return ""
	case strings.HasPrefix(fix, "sudo "):
		return whoSudo
	case slices.ContainsFunc(phoneFixes, func(p string) bool { return strings.Contains(fix, p) }):
		return whoPhone
	case fix == "vakhter ca trust": // macOS asks the person at the screen
		return whoPerson
	case strings.HasPrefix(fix, "vakhter "):
		return whoAgent
	}
	return whoPerson
}

// fixKind is a fault that only root can fix by a mechanical step, the ⚙ of
// the plan. Nothing here enrolls, issues a token or changes a proof: each of
// those needs the owner's phone.
type fixKind int

const (
	manualFix fixKind = iota
	fixFolders
	fixInstall
	fixCert
	fixRenewal
	fixUpgrader
	fixRestart
)

const doctorFixCommand = "sudo vakhter doctor --fix"

// finding is what one check says. name is empty for the check's own name.
type finding struct {
	name    string
	verdict verdict
	detail  string
	fix     string  // the one command; empty when the check passed
	mech    fixKind // not manualFix: doctor --fix does it
}

func ok(detail string) []finding { return []finding{{verdict: pass, detail: detail}} }
func bad(detail, fix string) []finding {
	return []finding{{verdict: fail, detail: detail, fix: fix}}
}
func mechanical(detail string, kind fixKind) []finding {
	return []finding{{verdict: fail, detail: detail, fix: doctorFixCommand, mech: kind}}
}

// check runs after the checks in after have passed: when one of them failed or
// was skipped, this one is skipped and names the failure at the head of that
// chain. Checks with no shared ancestor are independent chains.
type check struct {
	name  string
	after []string
	run   func(d *doctor) []finding
}

// row is one printed line.
type row struct {
	check string
	finding
}

// doctor holds what the checks learn from each other.
type doctor struct {
	ctx    context.Context
	c      *cli
	f      socketFlags
	status control.Status
	tn     install.Tailnet
	keys   []control.PasskeyInfo
	leaf   *x509.Certificate
}

func (c *cli) doctor(ctx context.Context, args []string) error {
	fs, f := newFlags("doctor")
	fix := fs.Bool("fix", false, "root: fix the faults that only root can fix, then check again")
	asJSON := fs.Bool("json", false, "print the checks and the next step as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *asJSON && *fix {
		return errors.New("doctor: --json and --fix do not go together")
	}
	if *asJSON {
		return c.reportJSON(c.newDoctor(ctx, f).run())
	}
	if !*fix {
		return c.report(c.newDoctor(ctx, f).run())
	}
	if !isRoot() {
		return errors.New("doctor --fix needs root: run sudo vakhter doctor --fix")
	}
	return c.fixAndCheck(ctx, f)
}

func (c *cli) newDoctor(ctx context.Context, f socketFlags) *doctor {
	return &doctor{ctx: ctx, c: c, f: f}
}

// run goes through the checks in order, which is dependency order.
func (d *doctor) run() []row {
	worst := map[string]verdict{}
	cause := map[string]string{} // the check at the head of a chain that stopped
	var rows []row
	for _, ch := range d.checks() {
		blocker := ""
		for _, a := range ch.after {
			if worst[a] == fail || worst[a] == skip {
				blocker = cause[a]
				break
			}
		}
		if blocker != "" {
			rows = append(rows, row{ch.name, finding{verdict: skip, detail: "skipped: " + blocker + " failed"}})
			worst[ch.name], cause[ch.name] = skip, blocker
			continue
		}
		w := pass
		for _, f := range ch.run(d) {
			rows = append(rows, row{ch.name, f})
			if f.verdict == fail || (f.verdict == warn && w == pass) {
				w = f.verdict
			}
		}
		worst[ch.name], cause[ch.name] = w, ch.name
	}
	return rows
}

func (f finding) who() string { return whoOf(f.fix) }

// nextStep is the first row, in dependency order, that fails or warns and
// names a fix: the one thing to do now. It is nil when nothing is left.
func nextStep(rows []row) *row {
	i := slices.IndexFunc(rows, func(r row) bool { return (r.verdict == fail || r.verdict == warn) && r.fix != "" })
	if i < 0 {
		return nil
	}
	return &rows[i]
}

// checkJSON is one check in doctor --json. fix and who are empty strings when
// the check needs nothing.
type checkJSON struct {
	Name    string `json:"name"`
	Verdict string `json:"verdict"` // pass, fail, warn or skip
	Detail  string `json:"detail"`
	Fix     string `json:"fix"`
	Who     string `json:"who"` // agent, sudo, phone or person
}

// doctorJSON is the whole output of doctor --json. Next is the first step to
// do, or null when no check needs a fix.
type doctorJSON struct {
	Checks []checkJSON `json:"checks"`
	Next   *checkJSON  `json:"next"`
}

func (r row) json() checkJSON {
	return checkJSON{Name: r.label(), Verdict: r.verdict.String(), Detail: r.detail, Fix: r.fix, Who: r.who()}
}

// reportJSON prints the checks as JSON. The verdicts are in the data, so a
// failed check does not fail the command.
func (c *cli) reportJSON(rows []row) error {
	out := doctorJSON{Checks: []checkJSON{}}
	for _, r := range rows {
		out.Checks = append(out.Checks, r.json())
	}
	if n := nextStep(rows); n != nil {
		j := n.json()
		out.Next = &j
	}
	enc := json.NewEncoder(c.out)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func (r row) label() string {
	if r.name != "" {
		return r.name
	}
	return r.check
}

// report prints a line per check, then the root cause and the fixes.
func (c *cli) report(rows []row) error {
	var failed, warned []row
	for _, r := range rows {
		switch {
		case r.verdict == skip:
			fmt.Fprintf(c.out, "%s %s (%s)\n", r.verdict.mark(), r.label(), r.detail)
		case r.detail == "":
			fmt.Fprintf(c.out, "%s %s\n", r.verdict.mark(), r.label())
		default:
			fmt.Fprintf(c.out, "%s %s: %s\n", r.verdict.mark(), r.label(), r.detail)
		}
		switch r.verdict {
		case fail:
			failed = append(failed, r)
		case warn:
			warned = append(warned, r)
		}
	}
	fmt.Fprintln(c.out)
	if len(failed) == 0 && len(warned) == 0 {
		fmt.Fprintln(c.out, "Every check passed.")
		return nil
	}
	if len(failed) > 0 {
		fmt.Fprintf(c.out, "Root cause: %s: %s\n", failed[0].label(), failed[0].detail)
	}
	fmt.Fprintln(c.out, "Fixes:")
	for _, r := range append(slices.Clone(failed), warned...) {
		note := ""
		if r.mech != manualFix {
			note = "  (⚙ mechanical: root can do it)"
		}
		fmt.Fprintf(c.out, "  %s %s: %s%s\n", r.verdict.mark(), r.label(), r.fix, note)
	}
	if n := nextStep(rows); n != nil {
		fmt.Fprintf(c.out, "\nNext step (%s): %s\n", n.who(), n.fix)
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d check(s) failed", len(failed))
	}
	return nil
}

func (d *doctor) checks() []check {
	const installed = "gateway installed"
	checks := []check{
		{"policy source", nil, (*doctor).checkPolicySource},
		{installed, []string{"policy source"}, (*doctor).checkInstalled},
		{"shell wiring", []string{installed}, (*doctor).checkShellWiring},
		{"state, public and socket folders", []string{installed}, (*doctor).checkFolders},
		{"daemon loaded", []string{"state, public and socket folders"}, (*doctor).checkLoaded},
		{"certificate renewal job loaded", []string{"state, public and socket folders"}, (*doctor).checkRenewalLoaded},
		{"upgrader loaded", []string{"state, public and socket folders"}, (*doctor).checkUpgrader},
		{"daemon running", []string{"daemon loaded"}, (*doctor).checkPort},
		{"socket answers this user", []string{"daemon running"}, (*doctor).checkSocket},
		{"daemon binary is this CLI", []string{"socket answers this user"}, (*doctor).checkBinary},
		{"one vakhter on PATH", []string{installed}, (*doctor).checkCopies},
		{"secrets loaded", []string{"socket answers this user"}, (*doctor).checkSecrets},
		{"owner source accounts added to op", []string{"socket answers this user"}, (*doctor).checkOwnerAccounts},
		{"you can approve", []string{"socket answers this user"}, (*doctor).checkApprovers},
		{"notice hub", []string{"socket answers this user"}, (*doctor).checkNoticeHub},
		{"roster", []string{"socket answers this user"}, (*doctor).checkRoster},
		{"policy version", []string{"socket answers this user"}, (*doctor).checkPolicyVersion},
		{"tailnet", []string{installed}, (*doctor).checkTailnet},
		{"approval page answers", []string{"tailnet", "socket answers this user"}, (*doctor).checkPage},
		{"approval certificate name", []string{"approval page answers"}, (*doctor).checkCertName},
		{"approval certificate days left", []string{"approval certificate name"}, (*doctor).checkCertDays},
		{"approver devices", []string{"you can approve", "tailnet"}, (*doctor).checkDevices},
		{"gateway CA trusted by this user", []string{"socket answers this user"}, (*doctor).checkCA},
		{"VAKHTER_TOKEN is set", []string{installed}, (*doctor).checkTokenSet},
		{"token known to the gateway", []string{"VAKHTER_TOKEN is set", "socket answers this user"}, (*doctor).checkTokenKnown},
		{"shims", []string{installed}, (*doctor).checkShims},
		{"agent shims", []string{installed}, (*doctor).checkAgentShims},
		{"no CA key in your folder", nil, (*doctor).checkOwnerCAKeys},
		{"owner SSH agent for apps", []string{installed}, (*doctor).checkOwnerAgent},
		// The last one, so that an old skill never hides a step of the gateway.
		{"agent skill", nil, (*doctor).checkSkill},
	}
	// A system with no LaunchAgents has no owner SSH agent.
	return slices.DeleteFunc(checks, func(c check) bool {
		return c.name == "owner SSH agent for apps" && !layout.HasSSHAgent()
	})
}

// launchdGetenv reads a variable of launchd's environment for this user's
// session, "" when it has none. A test puts its own.
var launchdGetenv = func(name string) (string, error) {
	out, err := exec.Command("launchctl", "getenv", name).Output()
	return strings.TrimSpace(string(out)), err
}

// checkOwnerAgent looks at the owner SSH agent: launchd runs it in this
// user's session, something answers on its socket, and launchd gives its
// socket to the apps that start.
func (d *doctor) checkOwnerAgent() []finding {
	if isRoot() {
		return []finding{{verdict: warn, detail: "not checked: sudo is not your session", fix: "run vakhter doctor without sudo"}}
	}
	if _, err := os.Stat(layout.At(layout.SSHAgentPlist)); err != nil {
		return bad("it is not installed, so apps cannot use your SSH keys", "sudo vakhter setup")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return bad(err.Error(), "set HOME")
	}
	job := fmt.Sprintf("gui/%d/%s", os.Getuid(), install.SSHAgentLabel)
	restart := "launchctl kickstart -k " + job
	loaded, err := agents.AgentLoaded(os.Getuid(), install.SSHAgentLabel)
	switch {
	case err != nil:
		return bad(err.Error(), "launchctl print "+job)
	case !loaded:
		return bad("launchd does not run it in your session", fmt.Sprintf("launchctl bootstrap gui/%d '%s'", os.Getuid(), layout.SSHAgentPlist))
	}
	sock := install.OwnerAgentSocket(home)
	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return bad("nothing answers on "+sock+" (see "+install.OwnerAgentLog(home)+")", restart)
	}
	conn.Close()
	got, err := launchdGetenv(authSockVar)
	if err != nil {
		return bad("launchctl getenv: "+err.Error(), restart)
	}
	if got != sock {
		return bad(fmt.Sprintf("launchd gives apps %s=%q, not the socket of the agent", authSockVar, got),
			restart+", then quit and start again each app that uses ssh")
	}
	return ok(sock + "; an app that started before the agent does not use it")
}

func (d *doctor) checkFolders() []finding {
	faults, err := install.FolderFaults(system, layout, pathOwner)
	if err != nil {
		return bad(err.Error(), "sudo vakhter setup")
	}
	if len(faults) > 0 {
		return mechanical(strings.Join(faults, "; "), fixFolders)
	}
	return ok("")
}

func (d *doctor) checkLoaded() []finding {
	name := layout.Daemon.Name
	loaded, err := system.ServiceLoaded(name)
	switch {
	case err != nil:
		return bad(err.Error(), layout.Manager.StatusCommand(name))
	case loaded:
		return ok(name)
	}
	return mechanical(layout.Manager.String()+" does not have "+name, fixRestart)
}

func (d *doctor) checkRenewalLoaded() []finding {
	name := layout.Renewal.Name
	loaded, err := system.ServiceLoaded(name)
	switch {
	case err != nil:
		return bad(err.Error(), layout.Manager.StatusCommand(name))
	case loaded:
		return ok(name)
	}
	if _, err := os.Stat(layout.At(layout.Renewal.File)); err != nil {
		return bad("the renewal job is not installed", "sudo vakhter setup")
	}
	return mechanical(layout.Manager.String()+" does not have "+name+", so the approval certificate is not renewed", fixRenewal)
}

// checkUpgrader looks at the job, and at what the job said last.
func (d *doctor) checkUpgrader() []finding {
	name, installed, err := install.UpgraderMissing(system, layout)
	switch {
	case err != nil:
		return bad(err.Error(), layout.Manager.StatusCommand(name))
	case !installed:
		return bad("the upgrader is not installed, so this computer gets no release that you sign", "sudo vakhter setup")
	case name != "":
		return mechanical(layout.Manager.String()+" does not have "+name+", so this computer gets no release that you sign", fixUpgrader)
	}
	res, err := upgrade.ReadResult(layout.At(layout.Upgrade))
	switch {
	case err != nil:
		return bad(err.Error(), "sudo vakhter setup")
	case res == nil || res.Release == 0:
		return ok("no release yet")
	case res.Outcome == upgrade.Installed && res.Reason == "":
		return ok(fmt.Sprintf("release %d installed", res.Release))
	}
	return []finding{{verdict: warn, detail: strings.Join(upgraderNews(control.GatewayState{Upgrade: res}), "; "), fix: "sign a new release, or run sudo vakhter setup with the program that you want"}}
}

// checkPort says whether anything listens on the proxy port. The socket check
// after it says whose it is: the daemon exits when it cannot bind the port, so
// an answering socket means the daemon holds it.
func (d *doctor) checkPort() []finding {
	busy, err := system.PortBusy(install.ProxyAddr)
	switch {
	case err != nil:
		return bad(err.Error(), "lsof -nP -iTCP:7841")
	case !busy:
		return mechanical("the daemon is loaded and nothing listens on "+install.ProxyAddr+" (see "+layout.LogHint()+")", fixRestart)
	}
	return ok(install.ProxyAddr + " is in use")
}

func (d *doctor) checkSocket() []finding {
	ctx, cancel := context.WithTimeout(d.ctx, 5*time.Second)
	defer cancel()
	st, err := ask[control.Status](ctx, d.c, d.f, "status", nil)
	switch {
	case errors.Is(err, control.ErrNoGateway):
		return bad(install.ProxyAddr+" is in use but nothing answers on the socket "+*d.f.socket+": a vakhter serve that runs as you may hold the port", "stop that vakhter serve, then run sudo vakhter doctor --fix")
	case err != nil:
		return bad(err.Error(), "run vakhter as the owner of the gateway, or with sudo")
	}
	d.status = st
	return ok(*d.f.socket)
}

func (d *doctor) checkBinary() []finding {
	self, err := selfPath()
	if err != nil {
		return bad(err.Error(), "run vakhter by its path")
	}
	mine, err := install.FileSHA256(self)
	if err != nil {
		return bad(err.Error(), "run vakhter by its path")
	}
	switch theirs := d.status.BinarySHA256; {
	case theirs == "":
		return mechanical("the daemon is older than this CLI: it reports no program hash", fixInstall)
	case theirs != mine:
		return mechanical(fmt.Sprintf("the daemon runs another program: its SHA-256 is %.12s, this CLI's is %.12s", theirs, mine), fixInstall)
	}
	return ok(fmt.Sprintf("SHA-256 %.12s", mine))
}

// checkCopies finds each vakhter on PATH that is not the installed program. An
// upgrade does not change such a copy, so it falls behind the gateway. The fix
// keeps the path, because a config of the owner can name it.
func (d *doctor) checkCopies() []finding {
	if isRoot() {
		return []finding{{verdict: warn, detail: "not checked: sudo changes PATH"}}
	}
	command, program := layout.At(layout.Command), resolved(layout.At(layout.Binary))
	if resolved(command) != program {
		return []finding{{verdict: warn, detail: command + " is not a link to the installed program", fix: "sudo vakhter setup"}}
	}
	var out []finding
	seen := map[string]bool{}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		path := filepath.Join(dir, "vakhter")
		if seen[path] || !isExecutable(path) || resolved(path) == program {
			continue
		}
		seen[path] = true
		out = append(out, finding{verdict: warn, detail: path + " is a copy of its own: an upgrade does not change it", fix: fmt.Sprintf("ln -sf %s '%s'", command, path)})
	}
	if out == nil {
		return ok(command)
	}
	return out
}

// checkSecrets prints a line per source with a secret that did not load, with
// the command that fixes it: a secret zero for a source that the gateway
// reads, vakhter secrets load for one that the owner reads.
func (d *doctor) checkSecrets() []finding {
	if len(d.status.NotLoadedSources) == 0 && len(d.status.NotLoaded) == 0 {
		return ok("")
	}
	if len(d.status.NotLoadedSources) == 0 { // a daemon that does not group them
		return bad(fmt.Sprintf("%d secrets not loaded", len(d.status.NotLoaded)), "vakhter status")
	}
	var out []finding
	for _, name := range sortedKeys(d.status.NotLoadedSources) {
		lines := d.status.NotLoadedSources[name]
		f := finding{name: "secrets of source " + name, verdict: fail, detail: notLoadedSummary(lines), fix: "sudo vakhter source set " + name}
		if slices.Contains(d.status.OwnerSources, name) {
			// No secret zero helps: the owner reads this source.
			f.detail, f.fix = fmt.Sprintf("%d not loaded, read by the owner", len(lines)), "vakhter secrets load"
			if from := d.status.SecretsFrom; from != "" {
				f.detail = fmt.Sprintf("%d not loaded, asked %s for them", len(lines), from)
				f.fix = "tap the notice of " + from + ", or run vakhter secrets load here"
				if d.status.OwnerLoadRefused {
					f.fix = "start " + from + " and tap its notice: the policy refuses a load here"
				}
			}
		}
		if name == "" {
			f.name = "secrets of the default source"
			f.fix = "sign the default source in to 1Password, then run sudo vakhter source set NAME for it in your policy"
		}
		out = append(out, f)
	}
	return out
}

// opAccounts lists the accounts that the op CLI knows. A test puts a fake here.
var opAccounts = secrets.OPAccounts

// checkOwnerAccounts looks at each account of a source that the owner reads.
// Without the 1Password app (SSH, or its integration off), secrets load signs
// in through the op CLI, which must have the account added. With the app, the
// account may do without it, so a missing account is only a warning.
func (d *doctor) checkOwnerAccounts() []finding {
	shown, err := ask[control.PolicyShow](d.ctx, d.c, d.f, "policy.show", nil)
	if err != nil {
		return bad(err.Error(), "vakhter policy show")
	}
	var owned []secrets.Source
	for _, src := range shown.Running.Sources {
		if src.ReadBy == secrets.ByOwner && src.Kind == "1password" {
			owned = append(owned, src.Source)
		}
	}
	if len(owned) == 0 {
		return ok("")
	}
	if d.status.OwnerLoadRefused {
		return ok("not needed: the owner secrets come only from " + d.status.SecretsFrom)
	}
	if isRoot() {
		return []finding{{verdict: warn, detail: "not checked: sudo is not your op session", fix: "run vakhter doctor without sudo"}}
	}
	// The app can serve an account that the op CLI does not have, so a missing
	// one fails only when the owner switched the app off.
	missing := warn
	if secrets.AppIntegrationOff() {
		missing = fail
	}
	accounts, err := opAccounts(d.ctx)
	if err != nil {
		return []finding{{verdict: missing, detail: err.Error(), fix: "install the 1Password CLI: brew install 1password-cli"}}
	}
	var out []finding
	for _, src := range owned {
		if slices.ContainsFunc(accounts, func(a secrets.OPAccount) bool { return a.Is(src.Account) }) {
			out = append(out, finding{name: "op account of source " + src.Name, verdict: pass, detail: src.Account})
			continue
		}
		detail := src.Account + " is not added to the op CLI"
		if missing == warn {
			detail += ", so a load works only where the 1Password app can sign op in"
		}
		out = append(out, finding{name: "op account of source " + src.Name, verdict: missing, detail: detail, fix: "op account add --address " + src.Account})
	}
	return out
}

// notLoadedSummary counts the secrets of one source and names each reason
// once. Each line is "tool/secret (reference in source): reason", and the
// secrets of one source mostly share the reason; vakhter status lists them all.
func notLoadedSummary(lines []string) string {
	var reasons []string
	for _, line := range lines {
		reason := line
		if _, r, ok := strings.Cut(line, "): "); ok {
			reason = r
		}
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	return fmt.Sprintf("%d not loaded: %s", len(lines), strings.Join(reasons, "; "))
}

// checkApprovers looks if the app or a passkey can approve here.
func (d *doctor) checkApprovers() []finding {
	if r := d.status.Roster; r != nil {
		if !r.Listed {
			return bad("this gateway is not on its own roster, so no app can approve here", "sudo vakhter reset")
		}
		return ok("with the vakhter app: " + strings.Join(appNames(r), ", "))
	}
	var unusable []string
	if d.status.OtherAddress > 0 {
		unusable = append(unusable, fmt.Sprintf("%d passkey(s) are for another passkey address than %s", d.status.OtherAddress, d.status.PasskeyAddress))
	}
	if d.status.Passkeys == 0 {
		msg := "no app and no passkey can approve"
		if len(unusable) > 0 {
			msg += " (" + strings.Join(unusable, "; ") + ")"
		}
		return bad(msg, "sudo vakhter setup, or vakhter proof import of a passkey that another gateway exported")
	}
	if d.status.Devices == 0 {
		return bad("no approver device, so no passkey can approve", "vakhter proof device add --name NAME")
	}
	if len(unusable) > 0 {
		return []finding{{verdict: warn, detail: fmt.Sprintf("%d passkey(s) can approve; %s", d.status.Passkeys, strings.Join(unusable, "; ")), fix: "vakhter proof list, then vakhter proof remove for each one that cannot approve"}}
	}
	return ok(fmt.Sprintf("%d passkey(s) for %s, %d approver device(s)", d.status.Passkeys, d.status.PasskeyAddress, d.status.Devices))
}

// checkNoticeHub says how this gateway's notices reach the phone: through the
// notice hub of the policy, with its last answer, or from its own page. A hub
// that did not take the last notice is a warning, because this gateway then
// sent its own. On the hub itself, at least one device or app must get its
// notices.
func (d *doctor) checkNoticeHub() []finding {
	var out []finding
	if hub := d.status.NoticeHub; hub != "" {
		switch last := d.status.NoticeHubLast; {
		case last == nil:
			out = append(out, finding{name: "notice hub " + hub, verdict: pass, detail: "no notice sent to it since the start"})
		case last.OK:
			out = append(out, finding{name: "notice hub " + hub, verdict: pass, detail: "it took the last notice, at " + last.Time.Local().Format(time.DateTime)})
		default:
			out = append(out, finding{name: "notice hub " + hub, verdict: warn,
				detail: fmt.Sprintf("it did not take the last notice, at %s (%s), so this gateway sent its own", last.Time.Local().Format(time.DateTime), last.Error),
				fix:    "vakhter doctor on " + hub})
		}
	}
	if senders := d.status.NoticesFor; len(senders) > 0 {
		name := "notice hub for " + strings.Join(senders, ", ")
		apps := 0
		if d.status.Apple != nil {
			apps = len(d.status.Apple.Apps)
		}
		if d.status.Notices+apps == 0 {
			out = append(out, finding{name: name, verdict: fail, detail: "no device gets notices from this gateway, so the others send their own",
				fix: "open the vakhter app on the phone and allow notices (with no Apple push key here: sudo vakhter notices key), or open the root of this gateway's approval page from the Home Screen and turn on notices"})
		} else {
			out = append(out, finding{name: name, verdict: pass, detail: fmt.Sprintf("%d device(s) and %d app(s) get its notices", d.status.Notices, apps)})
		}
	}
	if a := d.status.Apple; a != nil {
		f := finding{name: "notices through Apple", verdict: pass, detail: appleLine(a)}
		switch {
		case a.Last != nil && !a.Last.OK:
			f.verdict, f.fix = warn, "see what Apple said: docs/app.md, Notices"
		case len(a.Apps) == 0:
			f.verdict, f.fix = warn, "open the vakhter app on the phone and allow notices"
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		return ok("none: this gateway sends its own notices")
	}
	return out
}

// checkRoster shows the roster, so that a person can compare the gateways. A
// gateway works with no roster, so none is no fault.
func (d *doctor) checkRoster() []finding {
	r := d.status.Roster
	out := ok(rosterLine(r))
	if r == nil {
		return out
	}
	for _, a := range r.Approvers {
		if left := time.Until(a.Ends); !a.Ends.IsZero() && left < appWarning {
			out = append(out, finding{verdict: warn, detail: fmt.Sprintf("the vakhter app on %s stops on %s, when its Apple profile or its TestFlight build ends", a.Name, a.Ends.Local().Format("2 Jan 2006")), fix: "build the app again and install it on " + a.Name})
		}
	}
	return out
}

// appWarning is how long before its end the app and doctor warn.
const appWarning = 30 * 24 * time.Hour

// checkPolicyVersion says which policy version runs, and warns of changes that
// run on this gateway only: they end with the next version.
func (d *doctor) checkPolicyVersion() []finding {
	v := d.status.PolicyVersion
	if v.Files != "" && len(v.Local) > 0 {
		return []finding{{verdict: warn, detail: policyVersionLine(v),
			fix: "stage the files that every gateway must have with vakhter policy stage, and approve them in the vakhter app"}}
	}
	return ok(policyVersionLine(v))
}

func (d *doctor) checkTailnet() []finding {
	tn, err := tailscale.Tailnet()
	if err != nil {
		return bad(err.Error(), "start Tailscale and sign in, and turn on HTTPS certificates in the Tailscale admin console")
	}
	d.tn = tn
	return ok(fmt.Sprintf("%s, %s", tn.Name, tn.IP))
}

func (d *doctor) checkPage() []finding {
	if !d.status.ApprovePage {
		return mechanical("the daemon runs with no approval page, so no passkey can prove", fixInstall)
	}
	leaf, err := tlsDial(d.tn.ApproveAddr(), d.tn.Name)
	if err != nil {
		return mechanical("TLS to "+d.tn.ApproveAddr()+" fails: "+err.Error(), fixCert)
	}
	d.leaf = leaf
	return ok("TLS to " + d.tn.ApproveAddr())
}

func (d *doctor) checkCertName() []finding {
	if err := d.leaf.VerifyHostname(d.tn.Name); err != nil {
		return mechanical("the certificate is not for "+d.tn.Name+": "+err.Error(), fixCert)
	}
	return ok(d.tn.Name)
}

func (d *doctor) checkCertDays() []finding {
	left := time.Until(d.leaf.NotAfter)
	days := int(left / (24 * time.Hour))
	if left < minCertDays*24*time.Hour {
		return mechanical(fmt.Sprintf("%d days left, less than %d", days, minCertDays), fixCert)
	}
	return ok(fmt.Sprintf("%d days left", days))
}

// checkDevices looks at each approver device: its address must be a device of
// this tailnet. An offline device is a warning: it fixes itself when the
// device comes back.
func (d *doctor) checkDevices() []finding {
	if d.status.Roster != nil {
		return ok("none: this gateway approves with the vakhter app")
	}
	devices, err := ask[[]control.DeviceInfo](d.ctx, d.c, d.f, "device.list", nil)
	if err != nil {
		return bad(err.Error(), "vakhter proof device list")
	}
	peers, err := tailscale.Peers()
	if err != nil {
		return bad(err.Error(), "tailscale status")
	}
	var out []finding
	for _, dev := range devices {
		ip, err := netip.ParseAddr(dev.From)
		if err != nil {
			return bad(err.Error(), "vakhter proof device list")
		}
		name := "approver device " + dev.Name + " (" + dev.From + ")"
		i := slices.IndexFunc(peers, func(p install.Peer) bool { return slices.Contains(p.IPs, ip) })
		switch {
		case i < 0:
			out = append(out, finding{name: name, verdict: fail, detail: "its address is not a device of this tailnet", fix: "vakhter proof device remove " + dev.Name})
		case !peers[i].Online:
			out = append(out, finding{name: name, verdict: warn, detail: peers[i].Name + " is offline", fix: "switch on the device and open the Tailscale app"})
		default:
			out = append(out, finding{name: name, verdict: pass, detail: peers[i].Name + " is online"})
		}
	}
	return out
}

func (d *doctor) checkCA() []finding {
	ca := filepath.Join(layout.At(layout.Public), "ca.pem")
	if _, err := os.Stat(ca); err != nil {
		return bad("no "+ca, "sudo vakhter doctor --fix, then vakhter ca renew")
	}
	if err := userKeychain.Verify(ca); err != nil {
		return bad(err.Error(), userKeychain.Fix(ca))
	}
	var out []finding
	if line := rootsLine(d.status); line != "" {
		out = append(out, finding{verdict: warn, detail: line, fix: "vakhter ca trust"})
	}
	for _, r := range d.status.Roots {
		if r.State != control.RootTrusted {
			continue
		}
		path, done, err := rootFile(r)
		if err != nil {
			return bad(err.Error(), "")
		}
		err = userKeychain.Verify(path)
		done()
		if err != nil {
			out = append(out, finding{verdict: fail, detail: "the root of " + r.Name + ": " + err.Error(), fix: "vakhter ca trust"})
		}
	}
	if line := caLacksLine(d.status); line != "" {
		out = append(out, finding{verdict: warn, detail: line})
	}
	if out != nil {
		return out
	}
	if n := d.status.NextCA; n != nil {
		return []finding{{verdict: warn, detail: "a new gateway CA waits: " + nextCALine(*n), fix: "vakhter ca trust"}}
	}
	return ok("")
}

// checkOwnerCAKeys finds the CA keys that an install before the system user
// left in the owner's folder. Any process of the owner reads them there, and
// the key of the CA that runs signs certificates that this system trusts.
func (d *doctor) checkOwnerCAKeys() []finding {
	dir := ownerTokenDir().path
	var found []string
	for _, name := range []string{"ca-key.pem", "old-ca"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			found = append(found, filepath.Join(dir, name))
		}
	}
	if len(found) == 0 {
		return ok("")
	}
	fix := "sudo vakhter setup"
	if found[0] == filepath.Join(dir, "ca-key.pem") { // the CA that runs may be this one
		fix += ", then vakhter ca renew"
	}
	return bad(strings.Join(found, ", ")+": any process of yours can read the keys", fix)
}

// agentSessionFinding passes the owner-token checks in an agent session: the
// agent holds no owner token by design, so no fix here may offer one.
func agentSessionFinding() []finding {
	return ok("agent session: vakhter run gets a session token")
}

func (d *doctor) checkTokenSet() []finding {
	if agentProcess(os.Environ()) {
		return agentSessionFinding()
	}
	if isRoot() {
		return []finding{{verdict: warn, detail: "not checked: sudo clears your environment", fix: "run vakhter doctor without sudo"}}
	}
	if os.Getenv("VAKHTER_TOKEN") != "" {
		return ok("")
	}
	return bad("it is not set in this shell", tokenExportCommand())
}

// tokenExportCommand names the token file of the owner when there is one.
func tokenExportCommand() string {
	dir := ownerTokenDir().path
	files, _ := filepath.Glob(filepath.Join(dir, "*.token"))
	switch len(files) {
	case 0:
		return "sudo vakhter setup"
	case 1:
		return `export VAKHTER_TOKEN="$(cat '` + files[0] + `')"`
	}
	return `export VAKHTER_TOKEN="$(cat '` + filepath.Join(dir, "NAME.token") + `')"`
}

func (d *doctor) checkTokenKnown() []finding {
	if agentProcess(os.Environ()) {
		return agentSessionFinding()
	}
	if isRoot() {
		return []finding{{verdict: warn, detail: "not checked under sudo"}}
	}
	id := callers.TokenID(os.Getenv("VAKHTER_TOKEN"))
	tokens, err := ask[[]control.TokenInfo](d.ctx, d.c, d.f, "token.list", nil)
	if err != nil {
		return bad(err.Error(), "vakhter token list")
	}
	i := slices.IndexFunc(tokens, func(t control.TokenInfo) bool { return t.ID == id })
	if i < 0 {
		return bad("the gateway does not know this token: it was revoked, or is from another install", "sudo vakhter setup")
	}
	t := tokens[i]
	if t.Expires == nil {
		return ok(t.Name + ", does not expire")
	}
	left := time.Until(*t.Expires)
	switch msg := tokenEndText(t.Name, left); {
	case left <= 0:
		return bad(msg, renewTokenCommand(t.Name))
	case msg != "":
		return []finding{{verdict: warn, detail: msg, fix: renewTokenCommand(t.Name)}}
	}
	return ok(fmt.Sprintf("%s, %d days left", t.Name, int(left/(24*time.Hour))))
}

// checkShims looks at the shims folder: it must hold links to this vakhter,
// and each shimmed command must meet its shim first on PATH, or the command
// runs without the gateway.
func (d *doctor) checkShims() []finding {
	return checkShimFolder(shimsDir(defaultHome()), "shim for ", "vakhter shims sync", defaultShims)
}

// checkAgentShims is checkShims for the agent shims folder. A folder that
// setup did not make is no fault: the person chose no agent shims.
func (d *doctor) checkAgentShims() []finding {
	dir := agentShimsDir(defaultHome())
	if _, err := os.Stat(dir); err != nil {
		return []finding{{verdict: skip, detail: "no agent shims folder at " + dir}}
	}
	return checkShimFolder(dir, "agent shim for ", "vakhter shims sync --agent", defaultAgentShims)
}

// shellInitLine is the profile line that puts the shims first on PATH.
func shellInitLine() string {
	return `eval "$(vakhter shell-init ` + profileShell() + `)"`
}

// profileShell is zsh or bash, from $SHELL; shell-init takes only those two.
func profileShell() string {
	if filepath.Base(os.Getenv("SHELL")) == "bash" {
		return "bash"
	}
	return "zsh"
}

func checkShimFolder(dir, prefix, syncCmd string, defaults []string) []finding {
	if isRoot() {
		return []finding{{verdict: warn, detail: "not checked: sudo changes PATH"}}
	}
	syncFix := syncCmd + " " + strings.Join(defaults, " ")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []finding{{verdict: warn, detail: "no shims folder at " + dir, fix: syncFix}}
	}
	self, err := vakhterBinary()
	if err != nil {
		return []finding{{verdict: warn, detail: err.Error()}}
	}
	var out []finding
	var names []string
	for _, e := range entries {
		if e.Type()&os.ModeSymlink == 0 {
			continue
		}
		names = append(names, e.Name())
	}
	if len(names) == 0 {
		return []finding{{verdict: warn, detail: "no shims in " + dir, fix: syncFix}}
	}
	fix := syncCmd + " " + strings.Join(names, " ")
	wire := "add " + shellInitLine() + " to your shell profile"
	for _, name := range names {
		label := prefix + name
		link := filepath.Join(dir, name)
		if to := resolved(link); to != self && to != resolved(layout.At(layout.Binary)) {
			out = append(out, finding{name: label, verdict: warn, detail: link + " does not point at this vakhter", fix: fix})
			continue
		}
		path, err := exec.LookPath(name)
		switch {
		case err != nil:
			out = append(out, finding{name: label, verdict: warn, detail: dir + " is not on PATH", fix: wire})
		case resolved(filepath.Dir(path)) != resolved(dir):
			out = append(out, finding{name: label, verdict: warn, detail: name + " on PATH is " + path + ", not the shim: " + dir + " must come first on PATH", fix: wire})
		default:
			out = append(out, finding{name: label, verdict: pass, detail: link})
		}
	}
	return out
}

// checkPolicySource is the first step of a new user: a policy that setup
// copies into the gateway. A gateway that is installed has its own policy.
func (d *doctor) checkPolicySource() []finding {
	if gatewayInstalled() {
		return ok("the gateway has its policy")
	}
	dir := defaultPolicyDir()
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return ok(dir)
	}
	return bad("no policy source at "+dir, "vakhter init")
}

func gatewayInstalled() bool {
	_, err := os.Stat(layout.At(layout.Daemon.File))
	return err == nil
}

func (d *doctor) checkInstalled() []finding {
	if !gatewayInstalled() {
		return bad("no gateway is installed on this machine", "sudo vakhter setup")
	}
	return ok("")
}

// checkShellWiring looks for the profile line that puts the shims first on
// PATH. A shell that already has the shims folder on PATH needs no line.
func (d *doctor) checkShellWiring() []finding {
	if isRoot() {
		return []finding{{verdict: warn, detail: "not checked: sudo is not your shell"}}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return []finding{{verdict: warn, detail: err.Error()}}
	}
	files := []string{".zshrc", ".zprofile", ".zshenv"}
	if profileShell() == "bash" {
		files = []string{".bashrc", ".bash_profile", ".profile"}
	}
	for _, f := range files {
		if body, err := os.ReadFile(filepath.Join(home, f)); err == nil && strings.Contains(string(body), "vakhter shell-init") {
			return ok("shell-init in ~/" + f)
		}
	}
	shims := shimsDir(defaultHome())
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if p == shims {
			return ok(shims + " is on PATH")
		}
	}
	return []finding{{verdict: warn, detail: "your shell profile does not run vakhter shell-init", fix: "add " + shellInitLine() + " to ~/" + files[0]}}
}

// fixOrder is the order of the mechanical fixes: the folders first, because
// the daemon needs them, and a restart last.
var fixOrder = []fixKind{fixFolders, fixInstall, fixCert, fixRenewal, fixUpgrader, fixRestart}

// maxFixRounds bounds the loop of fix and check. A fault hides the checks
// below it, so a fix can show the next fault.
const maxFixRounds = 3

// fixAndCheck applies each mechanical fix that a failed check asks for, then
// checks again, a few times over. A fix runs once: if its fault stays, the
// last check says so. Nothing here asks the phone for anything.
func (c *cli) fixAndCheck(ctx context.Context, f socketFlags) error {
	applied := map[fixKind]bool{}
	var rows []row
	for round := 0; ; round++ {
		rows = c.newDoctor(ctx, f).run()
		todo := pendingFixes(rows, applied)
		if len(todo) == 0 || round == maxFixRounds {
			break
		}
		for _, kind := range todo {
			applied[kind] = true
			if kind == fixInstall {
				applied[fixRestart], applied[fixRenewal] = true, true // an install starts both again
			}
			if err := c.applyFix(ctx, f, kind); err != nil {
				fmt.Fprintf(c.out, "✗ %v\n", err)
			}
		}
	}
	if len(applied) > 0 {
		fmt.Fprintln(c.out, "\nChecking again:")
	}
	return c.report(rows)
}

// pendingFixes lists, in fixOrder, the mechanical fixes that failed checks ask
// for and that have not run yet.
func pendingFixes(rows []row, applied map[fixKind]bool) []fixKind {
	asked := map[fixKind]bool{}
	for _, r := range rows {
		if r.verdict == fail && r.mech != manualFix && !applied[r.mech] {
			asked[r.mech] = true
		}
	}
	if asked[fixInstall] { // an install starts the daemon and the renewal job again
		delete(asked, fixRestart)
		delete(asked, fixRenewal)
	}
	var todo []fixKind
	for _, kind := range fixOrder {
		if asked[kind] {
			todo = append(todo, kind)
		}
	}
	return todo
}

func (c *cli) applyFix(ctx context.Context, f socketFlags, kind fixKind) error {
	switch kind {
	case fixFolders:
		if err := install.RepairFolders(system, layout); err != nil {
			return fmt.Errorf("folders: %w", err)
		}
		c.done(false, "owner and mode of the state, public and socket folders")
	case fixCert:
		tn, err := install.RenewCert(system, tailscale, layout)
		if err != nil {
			return fmt.Errorf("certificate: %w", err)
		}
		c.done(false, "certificate of the approval page for "+tn.Name)
	case fixRenewal:
		if err := install.RestartRenewal(system, layout); err != nil {
			return fmt.Errorf("renewal job: %w", err)
		}
		c.done(false, "certificate renewal job "+layout.Renewal.Name+" loaded")
	case fixUpgrader:
		if err := install.StartUpgrader(system, layout); err != nil {
			return fmt.Errorf("upgrader: %w", err)
		}
		c.done(false, "upgrader loaded")
	case fixInstall:
		u, done, err := c.takeOver(ctx, false)
		if err != nil {
			return err
		}
		defer done()
		return c.keepVault(ctx, f, func() error { return c.installOrRestart(ctx, f, u) })
	case fixRestart:
		_, done, err := c.takeOver(ctx, false)
		if err != nil {
			return err
		}
		defer done()
		return c.keepVault(ctx, f, func() error { return c.restartDaemon(ctx, f) })
	}
	return nil
}

// installOrRestart puts this program file in place when the installed file
// differs. When the installed file is already this one, the daemon only holds
// the old copy in memory, and a restart is enough.
func (c *cli) installOrRestart(ctx context.Context, f socketFlags, u upgrade.Upgrader) error {
	opts, _, _, err := installOptions("")
	if err != nil {
		return err
	}
	mine, _ := install.FileSHA256(opts.SelfBinary)
	if installed, err := install.FileSHA256(layout.At(layout.Binary)); err == nil && installed == mine {
		return c.restartDaemon(ctx, f)
	}
	if err := u.Bringing(control.ThisProgram().Time); err != nil {
		return err
	}
	rep, err := install.Install(system, layout, opts)
	if err != nil {
		return fmt.Errorf("install: %w", err)
	}
	c.done(false, "installed this program at "+layout.Binary)
	if rep.OldServe {
		return errors.New("a vakhter serve that runs as you holds " + install.ProxyAddr + ": stop it, then run sudo vakhter doctor --fix again")
	}
	if err := c.waitFor(ctx, "the gateway at "+*f.socket, c.gatewayUp(ctx, f)); err != nil {
		return err
	}
	s, had, err := upgrade.ReadSettings(u.Dir)
	if err != nil || !had { // the check of the upgrader names setup
		return err
	}
	return c.installUpgrader(u, opts, s.TokenFile)
}

func (c *cli) restartDaemon(ctx context.Context, f socketFlags) error {
	if err := install.RestartDaemon(system, layout); err != nil {
		return err
	}
	c.done(false, "daemon restarted")
	return c.waitFor(ctx, "the gateway at "+*f.socket, c.gatewayUp(ctx, f))
}

// gatewayUp says whether the socket answers a status call yet.
func (c *cli) gatewayUp(ctx context.Context, f socketFlags) func() (bool, error) {
	return func() (bool, error) {
		_, err := askSoon[control.Status](ctx, c, f, "status", nil)
		return err == nil, nil
	}
}
