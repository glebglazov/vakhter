package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/policy"
)

// A command that talks to the gateway has --socket, and one that may need a
// proof also has --sudo.
type socketFlags struct {
	socket *string
	sudo   *bool
}

func newFlags(name string, withSudo bool) (*flag.FlagSet, socketFlags) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	f := socketFlags{socket: fs.String("socket", defaultSocket(), "the gateway's control socket")}
	if withSudo {
		f.sudo = fs.Bool("sudo", false, "prove with the sudo password where the policy accepts it")
	}
	return fs, f
}

// parseMixed parses args so that a flag may come before or after a name, and
// returns the names in order. A "--" ends the flags, as flag.Parse does.
func parseMixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var names []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return names, nil
		}
		if len(rest) < len(args) && args[len(args)-len(rest)-1] == "--" {
			return append(names, rest...), nil
		}
		names = append(names, rest[0])
		args = rest[1:]
	}
}

// selfPath and sudoProve are variables so that a test sees what would run.
var (
	selfPath  = executablePath
	sudoProve = func(self, socket, nonce string, c *cli) error {
		cmd := exec.Command("sudo", "-k", self, "prove", "--socket", socket, nonce)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = c.in, c.errOut, c.errOut
		return cmd.Run()
	}
	// sudoWithoutPassword says whether sudo would run with no password, which
	// makes the sudo proof no proof at all.
	sudoWithoutPassword = func() bool { return exec.Command("sudo", "-n", "true").Run() == nil }
)

// onChallenge prints what the gateway says before it waits, and, with --sudo,
// proves with the sudo password where the challenge accepts it. The text and
// the link go to stderr, so that stdout holds only the result.
func (c *cli) onChallenge(f socketFlags) func(control.Challenge) error {
	return func(ch control.Challenge) error {
		fmt.Fprintln(c.errOut, ch.Text)
		if ch.Link != "" {
			fmt.Fprintf(c.errOut, "Open this link on the phone, or scan the code:\n%s\n", ch.Link)
			// A code that cannot be drawn leaves the link, which is enough.
			if code, err := terminalQR(ch.Link); err == nil {
				fmt.Fprint(c.errOut, code)
			}
		}
		if ch.Nonce == "" { // a second line of enroll: nothing to prove here
			return nil
		}
		if f.sudo != nil && *f.sudo {
			if !slices.Contains(ch.Accepts, policy.SudoPassword) {
				return errors.New("the policy does not accept the sudo password for this: use the passkey")
			}
			self, err := selfPath()
			if err != nil {
				return err
			}
			if err := sudoProve(self, *f.socket, ch.Nonce, c); err != nil {
				return fmt.Errorf("sudo proof: %w", err)
			}
			return nil
		}
		if slices.Contains(ch.Accepts, policy.TouchID) {
			fmt.Fprintln(c.errOut, "Or touch the sensor at the Mac when it asks.")
		}
		fmt.Fprintf(c.errOut, "Waiting for the proof until %s ...\n", ch.Expires.Local().Format("15:04:05"))
		return nil
	}
}

// ask sends one operation and returns its result.
func ask[R any](ctx context.Context, c *cli, f socketFlags, op string, args any) (R, error) {
	return control.Call[R](ctx, *f.socket, op, args, c.onChallenge(f))
}

func (c *cli) status(ctx context.Context, args []string) error {
	fs, f := newFlags("status", false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := ask[control.Status](ctx, c, f, "status", nil)
	if err != nil {
		return err
	}
	proofs := make([]string, len(st.Proofs))
	for i, p := range st.Proofs {
		proofs[i] = string(p)
	}
	if st.Name != "" {
		fmt.Fprintf(c.out, "gateway name: %s\n", st.Name)
	}
	fmt.Fprintf(c.out, "gateway key: %s\n", st.GatewayKey)
	fmt.Fprintf(c.out, "gateway CA: SHA-1 %s\naccepted proofs: %s\npasskeys enrolled: %d\n", st.CASHA1, strings.Join(proofs, ", "), st.Passkeys)
	c.printTouchIDStatus(st.TouchID)
	if st.BinarySHA256 != "" {
		fmt.Fprintf(c.out, "daemon binary: SHA-256 %.12s\n", st.BinarySHA256)
	}
	if st.Passkeys > 0 && st.Devices == 0 {
		fmt.Fprintln(c.out, "warning: no approver device, so no passkey can approve: add one with vakhter proof device add --name NAME")
	}
	if st.OtherAddress > 0 {
		fmt.Fprintf(c.out, "warning: %d passkey(s) were made for another passkey address and cannot sign here: remove them with vakhter proof remove\n", st.OtherAddress)
	}
	if !st.ApprovePage {
		fmt.Fprintln(c.out, "approval page: not running (serve has no --approve-name and --approve-addr), so a passkey cannot prove")
	}
	if st.ApprovePage {
		fmt.Fprintf(c.out, "passkey address: %s\napprover devices: %d\ndevices with notices: %d\n", st.PasskeyAddress, st.Devices, st.Notices)
	}
	if st.NoticeHub != "" {
		last := "no notice sent to it since the start"
		if a := st.NoticeHubLast; a != nil && a.OK {
			last = "took the last notice at " + a.Time.Local().Format(time.DateTime)
		} else if a != nil {
			last = "did not take the last notice at " + a.Time.Local().Format(time.DateTime) + ", so this gateway sent its own: " + a.Error
		}
		fmt.Fprintf(c.out, "notice hub: %s (%s)\n", st.NoticeHub, last)
	}
	if len(st.NoticesFor) > 0 {
		fmt.Fprintf(c.out, "notice hub for: %s\n", strings.Join(st.NoticesFor, ", "))
	}
	fmt.Fprintf(c.out, "policy version: %s\n", policyVersionLine(st.PolicyVersion))
	for _, w := range st.Waiting {
		fmt.Fprintf(c.out, "waiting for approval: %s\n", w)
	}
	for _, n := range st.NotLoaded {
		fmt.Fprintf(c.out, "secret not loaded: %s\n", n)
	}
	if slices.Contains(st.Proofs, policy.SudoPassword) && sudoWithoutPassword() {
		fmt.Fprintln(c.out, "warning: sudo runs with no password for you, so the sudo proof proves nothing")
	}
	return nil
}

func (c *cli) issueToken(ctx context.Context, args []string) error {
	fs, f := newFlags("token issue", true)
	as := fs.String("as", "", "name of the caller, as the policy lists it")
	ttl := fs.Duration("ttl", 0, "lifetime of the token; default: 30 days for a human, the session_ttl for an agent")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *as == "" {
		return errors.New("--as is required")
	}
	if *ttl < 0 {
		return errors.New("--ttl must not be negative")
	}
	return c.issueTo(ctx, f, *as, *ttl, ownerTokenDir())
}

// issueTo asks for a token and puts it where its kind says. A human's token
// goes to a file of the owner, so that it is never in a terminal's scrollback
// or a shell history, and only its path is printed. An agent's token goes to
// stdout, for the program that starts the session.
func (c *cli) issueTo(ctx context.Context, f socketFlags, as string, ttl time.Duration, dir tokenDir) error {
	res, err := ask[control.IssueResult](ctx, c, f, "token.issue", control.IssueArgs{As: as, TTL: ttl})
	if err != nil {
		return err
	}
	if res.Kind != policy.Human {
		fmt.Fprintln(c.out, res.Token)
		return nil
	}
	path, err := dir.write(as, res.Token)
	if err != nil {
		return err
	}
	expires := "never"
	if !res.Expires.IsZero() {
		expires = res.Expires.Local().Format(time.RFC3339)
	}
	fmt.Fprintf(c.out, "token file: %s\nexpires: %s\n", path, expires)
	return nil
}

func (c *cli) listTokens(ctx context.Context, args []string) error {
	fs, f := newFlags("token list", false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	tokens, err := ask[[]control.TokenInfo](ctx, c, f, "token.list", nil)
	if err != nil {
		return err
	}
	now := time.Now()
	for _, t := range tokens {
		expires := "never"
		if t.Expires != nil {
			expires = t.Expires.Local().Format(time.RFC3339)
			if !now.Before(*t.Expires) {
				expires += " (expired)"
			}
		}
		fmt.Fprintf(c.out, "%s  %s  expires %s\n", t.ID, t.Name, expires)
	}
	return nil
}

var tokenID = regexp.MustCompile(`^[0-9a-f]{8}$`)

// revokeTokens removes tokens by ID, as token list and the audit log show it,
// or each token of one caller. No proof: a revoke only takes rights away.
func (c *cli) revokeTokens(ctx context.Context, args []string) error {
	fs, f := newFlags("token revoke", false)
	as := fs.String("as", "", "revoke each token of this caller")
	if err := fs.Parse(args); err != nil {
		return err
	}
	for _, a := range fs.Args() {
		if !tokenID.MatchString(a) {
			return errors.New("an argument is not a token ID: give the 8 hex characters that token list shows")
		}
	}
	if (*as == "") == (len(fs.Args()) == 0) {
		return errors.New("give either --as NAME or token IDs")
	}
	revoked, err := ask[[]control.TokenInfo](ctx, c, f, "token.revoke", control.RevokeArgs{As: *as, IDs: fs.Args()})
	if err != nil {
		return err
	}
	for _, t := range revoked {
		fmt.Fprintf(c.out, "revoked %s  %s\n", t.ID, t.Name)
	}
	return nil
}

// stagePolicy sends the files of a policy folder. It needs no proof: a removal
// applies at once and an addition waits for policy approve.
func (c *cli) stagePolicy(ctx context.Context, args []string) error {
	fs, f := newFlags("policy stage", false)
	names, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	dir := filepath.Join(defaultHome(), "policy.d")
	switch len(names) {
	case 0:
	case 1:
		dir = names[0]
	default:
		return errors.New("policy stage takes one folder")
	}
	files := map[string][]byte{}
	err = filepath.WalkDir(dir, func(path string, d iofs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !policy.IsPolicyFile(path) {
			return err
		}
		data, err := os.ReadFile(path)
		rel, _ := filepath.Rel(dir, path)
		files[filepath.ToSlash(rel)] = data
		return err
	})
	if err != nil {
		return fmt.Errorf("read the policy folder: %w", err)
	}
	res, err := ask[control.StageResult](ctx, c, f, "policy.stage", control.StageArgs{Files: files})
	if err != nil {
		return err
	}
	for _, r := range res.Removals {
		fmt.Fprintf(c.out, "applied: %s\n", r)
	}
	if res.Version > 0 {
		fmt.Fprintf(c.out, "the signed policy version %d approved these files\n", res.Version)
	}
	if res.Applied {
		fmt.Fprintln(c.out, "the policy is applied")
		return nil
	}
	for _, a := range res.Additions {
		fmt.Fprintf(c.out, "waiting: %s\n", a)
	}
	fmt.Fprintln(c.out, "run vakhter policy approve to apply what waits")
	return nil
}

func (c *cli) approvePolicy(ctx context.Context, args []string) error {
	fs, f := newFlags("policy approve", true)
	if err := fs.Parse(args); err != nil {
		return err
	}
	return c.approveWithSecrets(ctx, f)
}

// showPolicy prints the policy that runs, with the file of each entry, and
// what waits. References are pointers, not secrets, so they may be printed.
func (c *cli) showPolicy(ctx context.Context, args []string) error {
	fs, f := newFlags("policy show", false)
	as := fs.String("as", "", "show what the calls of this caller get, host by host")
	if err := fs.Parse(args); err != nil {
		return err
	}
	shown, err := ask[control.PolicyShow](ctx, c, f, "policy.show", nil)
	if err != nil {
		return err
	}
	if *as != "" {
		return showPolicyAs(shown.Running, *as, c.out)
	}
	printPolicy(shown.Running, c.out)
	fmt.Fprintf(c.out, "policy version: %s\n", policyVersionLine(shown.Version))
	for _, w := range shown.Waiting {
		fmt.Fprintf(c.out, "waiting for approval: %s\n", w)
	}
	return nil
}

// policyVersionLine says which signed policy version runs, and which signed
// policy waits for its files, with the hashes that a person compares between
// gateways.
func policyVersionLine(v control.PolicyVersion) string {
	line := fmt.Sprint(v.Runs)
	if v.Runs == 0 {
		line += " (no passkey has signed a policy here yet)"
	}
	if v.Signed > 0 {
		staged := "nothing is staged"
		if v.StagedFiles != "" {
			staged = "the staged files are " + v.StagedFiles
		}
		line += fmt.Sprintf("; the signed version %d waits for the files %s (%s)", v.Signed, v.SignedFiles, staged)
	}
	return line
}

func (c *cli) renewCA(ctx context.Context, args []string) error {
	fs, f := newFlags("ca renew", true)
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := ask[control.CARenewResult](ctx, c, f, "ca.renew", nil)
	if err != nil {
		return err
	}
	return c.trustRenewed(res)
}

// trustRenewed makes this user trust the new CA and takes the old one out.
func (c *cli) trustRenewed(res control.CARenewResult) error {
	fmt.Fprintf(c.out, "new gateway CA (SHA-1 %s): %s\n", res.NewSHA1, res.CertPath)
	if err := userKeychain.Trust(res.CertPath); err != nil {
		return fmt.Errorf("%w; trust %s by hand", err, res.CertPath)
	}
	fmt.Fprintf(c.out, "trusted in %s\n", userKeychain.Where())
	if res.OldSHA1 == "" {
		return nil
	}
	fmt.Fprintf(c.out, "old CA kept in %s\n", res.OldKept)
	if err := userKeychain.Remove(res.OldSHA1); err != nil {
		fmt.Fprintf(c.out, "the old CA is not removed from %s (%v); remove it with: security delete-certificate -Z %s\n", userKeychain.Where(), err, res.OldSHA1)
	} else {
		fmt.Fprintf(c.out, "old CA removed from %s\n", userKeychain.Where())
	}
	// The gateway signs with the new CA at once, but a program reads the CA
	// file only when it starts, and Node keeps it in memory.
	fmt.Fprintln(c.out, "restart each program that vakhter run started, such as each claude-personal session: it trusts only the old CA, and its calls through the gateway fail TLS")
	return nil
}

func (c *cli) enrollProof(ctx context.Context, args []string) error {
	fs, f := newFlags("proof enroll", true)
	name := fs.String("name", "phone", "a name for the passkey")
	touchID := fs.Bool("touch-id", false, "enroll the Touch ID key of this Mac instead of a passkey")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *touchID {
		return c.enrollTouchIDKey(ctx, f)
	}
	return c.enrollPasskey(ctx, f, *name)
}

// enrollPasskey registers a passkey on the phone and keeps it only when the
// person says that the address it came from is the device in their hand. That
// device becomes an approver device.
func (c *cli) enrollPasskey(ctx context.Context, f socketFlags, name string) error {
	res, err := ask[control.EnrollResult](ctx, c, f, "proof.enroll", control.EnrollArgs{Name: name})
	if err != nil {
		return err
	}
	kept, err := c.confirmAddress(ctx, f, res, "The passkey came from %s. Is this your device? [y/N] ", "not kept: the passkey is not enrolled")
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "enrolled the passkey %s from %s\n", kept.Passkey, kept.From)
	if kept.Device != "" {
		fmt.Fprintf(c.out, "%s is the approver device %s\n", kept.From, kept.Device)
	}
	return nil
}

// confirmAddress asks the person whether the address that registered or
// signed is the device in their hand, and keeps it only on yes. The tailnet
// names do not tell one device from another, the address does.
func (c *cli) confirmAddress(ctx context.Context, f socketFlags, res control.EnrollResult, question, refused string) (control.ConfirmResult, error) {
	fmt.Fprintf(c.errOut, question, res.From)
	answer, _ := bufio.NewReader(c.in).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		fmt.Fprintln(c.out, refused)
		return control.ConfirmResult{}, errors.New("the address was not confirmed")
	}
	return ask[control.ConfirmResult](ctx, c, f, "proof.confirm", control.ConfirmArgs{Confirm: res.Confirm})
}

// addDevice makes a new device an approver device: it signs a link with a
// passkey that the gateway knows, and the person confirms its address.
func (c *cli) addDevice(ctx context.Context, args []string) error {
	fs, f := newFlags("proof device add", true)
	name := fs.String("name", "", "a name for the device, such as ipad")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("give the device a name with --name")
	}
	res, err := ask[control.EnrollResult](ctx, c, f, "device.add", control.DeviceArgs{Name: *name})
	if err != nil {
		return err
	}
	kept, err := c.confirmAddress(ctx, f, res, "The passkey signed from %s. Is this the device "+*name+"? [y/N] ", "not kept: the device is not added")
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "added the approver device %s from %s\n", kept.Device, kept.From)
	return nil
}

func (c *cli) removeDevice(ctx context.Context, args []string) error {
	fs, f := newFlags("proof device remove", true)
	names, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(names) != 1 {
		return errors.New("give the name of one approver device")
	}
	gone, err := ask[control.DeviceInfo](ctx, c, f, "device.remove", control.DeviceArgs{Name: names[0]})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "removed the approver device %s (%s)\n", gone.Name, gone.From)
	return nil
}

func (c *cli) listDevices(ctx context.Context, args []string) error {
	fs, f := newFlags("proof device list", false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	devices, err := ask[[]control.DeviceInfo](ctx, c, f, "device.list", nil)
	if err != nil {
		return err
	}
	for _, d := range devices {
		fmt.Fprintf(c.out, "%s  from %s  added %s\n", d.Name, d.From, d.Added.Local().Format(time.RFC3339))
	}
	return nil
}

func (c *cli) removeProof(ctx context.Context, args []string) error {
	fs, f := newFlags("proof remove", true)
	names, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(names) != 1 {
		return errors.New("give the name or the ID of one passkey")
	}
	if _, err := ask[map[string]int](ctx, c, f, "proof.remove", control.RemoveArgs{Ref: names[0]}); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "removed the passkey %s\n", names[0])
	return nil
}

func (c *cli) listProofs(ctx context.Context, args []string) error {
	fs, f := newFlags("proof list", false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	keys, err := ask[[]control.PasskeyInfo](ctx, c, f, "proof.list", nil)
	if err != nil {
		return err
	}
	for _, k := range keys {
		note := ""
		if k.OtherAddress {
			note = "  (for another passkey address: cannot sign here)"
		}
		fmt.Fprintf(c.out, "%s  %s  added %s%s\n", k.Name, k.ID, k.Added.Local().Format(time.RFC3339), note)
	}
	return nil
}

// exportProofs prints the public half of each passkey that can approve, one
// JSON line each, for proof import on another gateway of the same passkey
// address. Nothing in it is a secret.
func (c *cli) exportProofs(ctx context.Context, args []string) error {
	fs, f := newFlags("proof export", false)
	name := fs.String("name", "", "export only the passkey with this name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	keys, err := ask[[]control.ExportedKey](ctx, c, f, "proof.export", control.ExportArgs{Name: *name})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(c.out)
	for _, k := range keys {
		if err := enc.Encode(k); err != nil {
			return err
		}
	}
	return nil
}

// importProofs reads what proof export printed, from a file or stdin, and
// adds those passkeys with one proof.
func (c *cli) importProofs(ctx context.Context, args []string) error {
	fs, f := newFlags("proof import", true)
	names, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	in := c.in
	switch len(names) {
	case 0:
	case 1:
		file, err := os.Open(names[0])
		if err != nil {
			return err
		}
		defer file.Close()
		in = file
	default:
		return errors.New("proof import reads one file, or stdin")
	}
	var keys []control.ExportedKey
	dec := json.NewDecoder(in)
	dec.DisallowUnknownFields()
	for {
		var k control.ExportedKey
		err := dec.Decode(&k)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read the passkeys: give the lines that vakhter proof export printed: %w", err)
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return errors.New("no passkey to import: give the lines that vakhter proof export printed")
	}
	res, err := ask[control.ImportResult](ctx, c, f, "proof.import", control.ImportArgs{Keys: keys})
	if err != nil {
		return err
	}
	for _, n := range res.Added {
		fmt.Fprintf(c.out, "imported the passkey %s\n", n)
	}
	for _, n := range res.Already {
		fmt.Fprintf(c.out, "the passkey %s is here already\n", n)
	}
	return nil
}

// resetProofs removes every passkey and every approver device, for a lost phone. Root only, and the
// person confirms the count first: the phone cannot prove this, so sudo is
// the proof, and the audit log keeps the names.
func (c *cli) resetProofs(ctx context.Context, args []string) error {
	fs, f := newFlags("proof reset", false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !isRoot() {
		return errors.New("proof reset needs root: run sudo vakhter proof reset")
	}
	keys, err := ask[[]control.PasskeyInfo](ctx, c, f, "proof.list", nil)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		fmt.Fprintln(c.out, "no passkey is enrolled; enroll one with sudo vakhter setup")
		return nil
	}
	fmt.Fprintf(c.errOut, "Remove all %d passkeys? [y/N] ", len(keys))
	answer, _ := bufio.NewReader(c.in).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		return errors.New("not removed: the passkeys stay")
	}
	res, err := ask[control.ResetResult](ctx, c, f, "proof.reset", nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "removed %d passkeys: %s\n", res.Removed, strings.Join(res.Names, ", "))
	if len(res.Devices) > 0 {
		fmt.Fprintf(c.out, "removed the approver devices: %s\n", strings.Join(res.Devices, ", "))
	}
	fmt.Fprintln(c.out, "Next: run sudo vakhter setup to enroll the new phone")
	return nil
}

func (c *cli) readAudit(ctx context.Context, args []string) error {
	fs, f := newFlags("audit", false)
	last := fs.Int("n", 20, "how many of the last lines to print")
	if err := fs.Parse(args); err != nil {
		return err
	}
	lines, err := ask[[]json.RawMessage](ctx, c, f, "audit.read", control.AuditArgs{Last: *last})
	if err != nil {
		return err
	}
	for _, l := range lines {
		fmt.Fprintf(c.out, "%s\n", l)
	}
	return nil
}

// setSource sends the secret zero of a source, read from stdin, so that it
// does not show in a process list or shell history. Root only: the gateway
// refuses any other peer.
func (c *cli) setSource(ctx context.Context, args []string) error {
	fs, f := newFlags("source set", false)
	names, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(names) != 1 {
		return errors.New("give the name of one source")
	}
	zero, err := io.ReadAll(bufio.NewReader(c.in))
	if err != nil {
		return err
	}
	res, err := ask[map[string][]string](ctx, c, f, "source.set", control.SourceSetArgs{Name: names[0], Zero: []byte(strings.TrimSpace(string(zero)))})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "stored the secret zero of source %s\n", names[0])
	for _, n := range res["not_loaded"] {
		fmt.Fprintf(c.out, "secret not loaded: %s\n", n)
	}
	return nil
}

// prove is the root side of the sudo proof: `vakhter --sudo` runs it as
// `sudo -k vakhter prove NONCE`.
func (c *cli) prove(ctx context.Context, args []string) error {
	fs, f := newFlags("prove", false)
	names, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(names) != 1 {
		return errors.New("prove takes the nonce of a challenge")
	}
	_, err = ask[map[string]bool](ctx, c, f, "prove", control.ProveArgs{Nonce: names[0]})
	return err
}
