package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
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
	fs, f := newFlags("doctor", false)
	fix := fs.Bool("fix", false, "root: fix the faults that only root can fix, then check again")
	if err := fs.Parse(args); err != nil {
		return err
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
	if len(failed) > 0 {
		return fmt.Errorf("%d check(s) failed", len(failed))
	}
	return nil
}

func (d *doctor) checks() []check {
	checks := []check{
		{"state, public and socket folders", nil, (*doctor).checkFolders},
		{"daemon loaded", []string{"state, public and socket folders"}, (*doctor).checkLoaded},
		{"certificate renewal job loaded", []string{"state, public and socket folders"}, (*doctor).checkRenewalLoaded},
		{"daemon running", []string{"daemon loaded"}, (*doctor).checkPort},
		{"socket answers this user", []string{"daemon running"}, (*doctor).checkSocket},
		{"daemon binary is this CLI", []string{"socket answers this user"}, (*doctor).checkBinary},
		{"secrets loaded", []string{"socket answers this user"}, (*doctor).checkSecrets},
		{"owner source accounts added to op", []string{"socket answers this user"}, (*doctor).checkOwnerAccounts},
		{"a passkey can approve", []string{"socket answers this user"}, (*doctor).checkPasskeys},
		{"Touch ID can prove", []string{"socket answers this user"}, (*doctor).checkTouchID},
		{"notice hub", []string{"socket answers this user"}, (*doctor).checkNoticeHub},
		{"policy version", []string{"socket answers this user"}, (*doctor).checkPolicyVersion},
		{"tailnet", nil, (*doctor).checkTailnet},
		{"approval page answers", []string{"tailnet", "socket answers this user"}, (*doctor).checkPage},
		{"approval certificate name", []string{"approval page answers"}, (*doctor).checkCertName},
		{"approval certificate days left", []string{"approval certificate name"}, (*doctor).checkCertDays},
		{"approver devices", []string{"a passkey can approve", "tailnet"}, (*doctor).checkDevices},
		{"gateway CA trusted by this user", []string{"socket answers this user"}, (*doctor).checkCA},
		{"VAKHTER_TOKEN is set", nil, (*doctor).checkTokenSet},
		{"token known to the gateway", []string{"VAKHTER_TOKEN is set", "socket answers this user"}, (*doctor).checkTokenKnown},
		{"shims", nil, (*doctor).checkShims},
		{"no CA key in your folder", nil, (*doctor).checkOwnerCAKeys},
	}
	if layout.HasPromptProgram() {
		return checks
	}
	// A system with no prompt program has no Touch ID to check.
	return slices.DeleteFunc(checks, func(c check) bool { return c.name == "Touch ID can prove" })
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
	if _, err := os.Stat(layout.At(layout.Daemon.File)); err != nil {
		return bad("the daemon is not installed", "sudo vakhter setup")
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
	missing := warn
	if !secrets.AppIntegrationInUse() {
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
			detail += ", and the 1Password app serves op here"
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

// checkTouchID speaks only when the policy lists touch_id or setup pinned a
// program: a Mac with no Touch ID wish has nothing to fault.
func (d *doctor) checkTouchID() []finding {
	t := d.status.TouchID
	wanted := slices.Contains(d.status.Proofs, policy.TouchID)
	if !wanted && !t.Pinned {
		return []finding{{verdict: skip, detail: "not set up: the policy does not list touch_id"}}
	}
	if !t.Pinned {
		return bad("the policy lists touch_id, but no prompt program is pinned", "sudo vakhter setup")
	}
	faults, err := install.PromptFaults(layout, ownerOfFile)
	if err != nil {
		return bad(err.Error(), "sudo vakhter setup")
	}
	if len(faults) > 0 {
		return bad(strings.Join(faults, "; "), "sudo vakhter setup")
	}
	if !t.Attached {
		return bad("the prompt program is not connected, or its code is not the pinned code", "sudo vakhter setup")
	}
	if !t.Enrolled || t.Failure != "" {
		detail := "no Touch ID key is enrolled"
		if t.Failure != "" {
			detail = "the Touch ID key does not work (" + t.Failure + "): the fingerprints on this Mac changed"
		}
		return bad(detail, "vakhter proof enroll --touch-id")
	}
	if !wanted {
		return []finding{{verdict: warn, detail: "ready, but the policy does not list touch_id in gateway proofs", fix: "add touch_id to gateway: proofs in the policy"}}
	}
	return ok("program connected, key enrolled")
}

func (d *doctor) checkPasskeys() []finding {
	var unusable []string
	if d.status.OtherAddress > 0 {
		unusable = append(unusable, fmt.Sprintf("%d passkey(s) are for another passkey address than %s", d.status.OtherAddress, d.status.PasskeyAddress))
	}
	if d.status.Passkeys == 0 {
		msg := "no passkey can approve"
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
// sent its own. On the hub itself, at least one device must get its notices.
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
		if d.status.Notices == 0 {
			out = append(out, finding{name: name, verdict: fail, detail: "no device gets notices from this gateway, so the others send their own",
				fix: "on the phone, open the root of this gateway's approval page from the Home Screen and turn on notices"})
		} else {
			out = append(out, finding{name: name, verdict: pass, detail: fmt.Sprintf("%d device(s) get its notices", d.status.Notices)})
		}
	}
	if len(out) == 0 {
		return ok("none: this gateway sends its own notices")
	}
	return out
}

// checkPolicyVersion says which signed policy version runs. A signed policy
// that waits is a warning: a passkey approved files on another gateway that
// this gateway has not staged.
func (d *doctor) checkPolicyVersion() []finding {
	v := d.status.PolicyVersion
	if v.Signed > 0 {
		return []finding{{verdict: warn, detail: policyVersionLine(v),
			fix: "stage here the same policy files as on the gateway where the passkey signed: vakhter policy stage"}}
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

func (d *doctor) checkTokenSet() []finding {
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
	days := int(left / (24 * time.Hour))
	switch {
	case left <= 0:
		return bad(t.Name+": the token expired", "sudo vakhter setup")
	case days < 3:
		return []finding{{verdict: warn, detail: fmt.Sprintf("%s: %s left", t.Name, left.Round(time.Minute)), fix: "sudo vakhter setup"}}
	}
	return ok(fmt.Sprintf("%s, %d days left", t.Name, days))
}

// checkShims looks at the shims folder: it must hold links to this vakhter,
// and each shimmed command must meet its shim first on PATH, or the command
// runs without the gateway.
func (d *doctor) checkShims() []finding {
	if isRoot() {
		return []finding{{verdict: warn, detail: "not checked: sudo changes PATH", fix: "run vakhter doctor without sudo"}}
	}
	dir := filepath.Join(defaultHome(), "shims")
	const syncFix = "vakhter shims sync gh npm"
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
	fix := "vakhter shims sync " + strings.Join(names, " ")
	for _, name := range names {
		label := "shim for " + name
		link := filepath.Join(dir, name)
		if resolved(link) != self {
			out = append(out, finding{name: label, verdict: warn, detail: link + " does not point at this vakhter", fix: fix})
			continue
		}
		path, err := exec.LookPath(name)
		switch {
		case err != nil:
			out = append(out, finding{name: label, verdict: warn, detail: dir + " is not on PATH", fix: "put " + dir + " first on PATH"})
		case resolved(filepath.Dir(path)) != resolved(dir):
			out = append(out, finding{name: label, verdict: warn, detail: name + " on PATH is " + path + ", not the shim: " + dir + " must come first on PATH", fix: "put " + dir + " first on PATH"})
		default:
			out = append(out, finding{name: label, verdict: pass, detail: link})
		}
	}
	return out
}

// fixOrder is the order of the mechanical fixes: the folders first, because
// the daemon needs them, and a restart last.
var fixOrder = []fixKind{fixFolders, fixInstall, fixCert, fixRenewal, fixRestart}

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
	case fixInstall:
		return c.keepVault(ctx, f, func() error { return c.installOrRestart(ctx, f) })
	case fixRestart:
		return c.keepVault(ctx, f, func() error { return c.restartDaemon(ctx, f) })
	}
	return nil
}

// installOrRestart puts this program file in place when the installed file
// differs. When the installed file is already this one, the daemon only holds
// the old copy in memory, and a restart is enough.
func (c *cli) installOrRestart(ctx context.Context, f socketFlags) error {
	opts, _, _, err := installOptions("")
	if err != nil {
		return err
	}
	mine, _ := install.FileSHA256(opts.SelfBinary)
	if installed, err := install.FileSHA256(layout.At(layout.Binary)); err == nil && installed == mine {
		return c.restartDaemon(ctx, f)
	}
	rep, err := install.Install(system, layout, opts)
	if err != nil {
		return fmt.Errorf("install: %w", err)
	}
	c.done(false, "installed this program at "+layout.Binary)
	if rep.OldServe {
		return errors.New("a vakhter serve that runs as you holds " + install.ProxyAddr + ": stop it, then run sudo vakhter doctor --fix again")
	}
	return c.waitFor(ctx, "the gateway at "+*f.socket, c.gatewayUp(ctx, f))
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
		_, err := ask[control.Status](ctx, c, f, "status", nil)
		return err == nil, nil
	}
}
