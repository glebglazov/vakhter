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
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/apns"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/policy"
)

// A command that talks to the gateway has --socket.
type socketFlags struct {
	socket *string
}

func newFlags(name string) (*flag.FlagSet, socketFlags) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	return fs, socketFlags{socket: fs.String("socket", defaultSocket(), "the gateway's control socket")}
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

// selfPath is a variable so that a test sees what would run.
var selfPath = executablePath

// onChallenge prints what the gateway says before it waits. The text and
// the link go to stderr, so that stdout holds only the result.
func (c *cli) onChallenge() func(control.Challenge) error {
	return func(ch control.Challenge) error {
		fmt.Fprintln(c.errOut, ch.Text)
		if slices.Contains(ch.Accepts, policy.App) {
			fmt.Fprintln(c.errOut, "Approve it in the vakhter app.")
		}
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
		fmt.Fprintf(c.errOut, "Waiting for the proof until %s ...\n", ch.Expires.Local().Format("15:04:05"))
		return nil
	}
}

// ask sends one operation and returns its result.
func ask[R any](ctx context.Context, c *cli, f socketFlags, op string, args any) (R, error) {
	return control.Call[R](ctx, *f.socket, op, args, c.onChallenge())
}

// appleLine says which apps get notices, and what Apple said last.
func appleLine(a *control.AppleStatus) string {
	line := "no app gets them yet"
	if len(a.Apps) > 0 {
		line = "to " + strings.Join(a.Apps, ", ")
	}
	if a.Last != nil && !a.Last.OK {
		line += "; the last one failed at " + a.Last.Time.Local().Format(time.DateTime) + ": " + a.Last.Error
	}
	return line
}

func (c *cli) status(ctx context.Context, args []string) error {
	fs, f := newFlags("status")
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
	if n := st.NextCA; n != nil {
		fmt.Fprintf(c.out, "a new gateway CA waits: %s\n", nextCALine(*n))
	}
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
	if a := st.Apple; a != nil {
		fmt.Fprintf(c.out, "notices through Apple: key %s, %s\n", a.KeyID, appleLine(a))
	}
	fmt.Fprintf(c.out, "roster: %s\n", rosterLine(st.Roster))
	fmt.Fprintf(c.out, "policy version: %s\n", policyVersionLine(st.PolicyVersion))
	printDiff(c.out, "waiting for approval:", st.Waiting)
	for _, n := range st.NotLoaded {
		fmt.Fprintf(c.out, "secret not loaded: %s\n", n)
	}
	return nil
}

func (c *cli) issueToken(ctx context.Context, args []string) error {
	fs, f := newFlags("token issue")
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
	fs, f := newFlags("token list")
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
	fs, f := newFlags("token revoke")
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

// stagePolicy sends the files of a policy folder. It needs no proof, because
// the whole change waits for policy approve. With --removals-now this gateway
// applies what the change takes away at once.
func (c *cli) stagePolicy(ctx context.Context, args []string) error {
	fs, f := newFlags("policy stage")
	now := fs.Bool("removals-now", false, "apply what the files take away on this gateway now; the files still wait for policy approve")
	names, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	dir := defaultPolicyDir()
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
	res, err := ask[control.StageResult](ctx, c, f, "policy.stage", control.StageArgs{Files: files, RemovalsNow: *now})
	if err != nil {
		return err
	}
	printDeprecations(c.errOut, res.Deprecations)
	if res.Earlier > 0 {
		fmt.Fprintf(c.errOut, "warning: these are the files of version %d, and version %d runs\n", res.Earlier, res.Version)
	}
	printDiff(c.out, "applied on this gateway only:", res.Removals)
	if res.Applied {
		fmt.Fprintln(c.out, "these files run: nothing waits")
		return nil
	}
	printDiff(c.out, "waiting:", res.Additions)
	fmt.Fprintln(c.out, "run vakhter policy approve to apply what waits")
	return nil
}

func (c *cli) approvePolicy(ctx context.Context, args []string) error {
	fs, f := newFlags("policy approve")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return c.approveWithSecrets(ctx, f)
}

// showPolicy prints the policy that runs, with the file of each entry, and
// what waits. References are pointers, not secrets, so they may be printed.
func (c *cli) showPolicy(ctx context.Context, args []string) error {
	fs, f := newFlags("policy show")
	as := fs.String("as", "", "show what the calls of this caller get, host by host")
	if err := fs.Parse(args); err != nil {
		return err
	}
	shown, err := ask[control.PolicyShow](ctx, c, f, "policy.show", nil)
	if err != nil {
		return err
	}
	printDeprecations(c.errOut, shown.Deprecations)
	if *as != "" {
		return showPolicyAs(shown.Running, *as, c.out)
	}
	printPolicy(shown.Running, c.out)
	fmt.Fprintf(c.out, "policy version: %s\n", policyVersionLine(shown.Version))
	printDiff(c.out, "waiting for approval:", shown.Waiting)
	return nil
}

// printDeprecations warns of the old words in the policy files, which work
// today and go away in a later version.
func printDeprecations(w io.Writer, deprecations []string) {
	for _, d := range deprecations {
		fmt.Fprintln(w, "warning: "+d)
	}
}

// printDiff prints title and then the lines of a diff of the policy files as
// they are, so that they read as git diff prints them. No diff prints nothing.
func printDiff(w io.Writer, title string, diff []string) {
	if len(diff) == 0 {
		return
	}
	fmt.Fprintln(w, title)
	for _, l := range diff {
		fmt.Fprintln(w, l)
	}
}

// policyVersionLine says which policy version runs, with the hash of its files
// that a person compares between gateways.
func policyVersionLine(v control.PolicyVersion) string {
	switch {
	case v.Files == "" && v.Runs == 0:
		return "0 (no app has signed a policy here yet)"
	case v.Files == "":
		return fmt.Sprintf("%d (signed with a passkey; no app has signed a policy here yet)", v.Runs)
	}
	line := fmt.Sprintf("%d (files %s)", v.Runs, v.Files)
	if len(v.Local) > 0 {
		line += ", with changes that run on this gateway only: the next version replaces them"
	}
	return line
}

func nextCALine(n control.NextCA) string {
	return fmt.Sprintf("SHA-1 %s: calls to %s fail until you run vakhter ca trust", n.SHA1, strings.Join(n.Hosts, ", "))
}

// trustCA makes this user trust the CA that waits, and then the gateway starts
// to use it. In the other order, each call would fail until the trust is there.
func (c *cli) trustCA(ctx context.Context, args []string) error {
	fs, f := newFlags("ca trust")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := ask[control.Status](ctx, c, f, "status", nil)
	if err != nil {
		return err
	}
	if st.NextCA == nil {
		fmt.Fprintln(c.out, "no gateway CA waits")
		return nil
	}
	fmt.Fprintf(c.out, "new gateway CA (SHA-1 %s): %s\n", st.NextCA.SHA1, st.NextCA.CertPath)
	if err := c.trust(st.NextCA.CertPath); err != nil {
		return err
	}
	res, err := ask[control.CARenewResult](ctx, c, f, "ca.trust", control.CATrustArgs{SHA1: st.NextCA.SHA1})
	if err != nil {
		return err
	}
	c.dropOldCA(res)
	return nil
}

func (c *cli) renewCA(ctx context.Context, args []string) error {
	fs, f := newFlags("ca renew")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := ask[control.CARenewResult](ctx, c, f, "ca.renew", nil)
	if err != nil {
		return err
	}
	return c.trustRenewed(res)
}

// trustRenewed makes this user trust the new CA and takes the old one out. A CA
// that waits is left to vakhter ca trust.
func (c *cli) trustRenewed(res control.CARenewResult) error {
	fmt.Fprintf(c.out, "new gateway CA (SHA-1 %s): %s\n", res.NewSHA1, res.CertPath)
	if res.Waits {
		fmt.Fprintln(c.out, "it waits beside the old one, and calls to the new hosts fail until then: run vakhter ca trust")
		return nil
	}
	if err := c.trust(res.CertPath); err != nil {
		return err
	}
	c.dropOldCA(res)
	return nil
}

func (c *cli) trust(certPath string) error {
	if err := userKeychain.Trust(certPath); err != nil {
		return fmt.Errorf("%w; trust %s by hand", err, certPath)
	}
	fmt.Fprintf(c.out, "trusted in %s\n", userKeychain.Where())
	return nil
}

// dropOldCA ends the trust in the CA that no longer runs.
func (c *cli) dropOldCA(res control.CARenewResult) {
	if res.OldSHA1 == "" {
		return
	}
	fmt.Fprintf(c.out, "old CA kept in %s\n", res.OldKept)
	if err := userKeychain.Remove(res.OldSHA1); err != nil {
		fmt.Fprintf(c.out, "the old CA is not removed from %s (%v); remove it with: security delete-certificate -Z %s\n", userKeychain.Where(), err, res.OldSHA1)
	} else {
		fmt.Fprintf(c.out, "old CA removed from %s\n", userKeychain.Where())
	}
	// The gateway signs with the new CA at once, but a program reads the CA
	// file only when it starts, and Node keeps it in memory.
	fmt.Fprintln(c.out, "restart each program that vakhter run started, such as each agent session: it trusts only the old CA, and its calls through the gateway fail TLS")
}

func (c *cli) enrollProof(ctx context.Context, args []string) error {
	fs, f := newFlags("proof enroll")
	name := fs.String("name", "phone", "a name for the passkey")
	if err := fs.Parse(args); err != nil {
		return err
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
	fs, f := newFlags("proof device add")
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
	fs, f := newFlags("proof device remove")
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
	fs, f := newFlags("proof device list")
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
	fs, f := newFlags("proof remove")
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
	fs, f := newFlags("proof list")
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
	fs, f := newFlags("proof export")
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
	fs, f := newFlags("proof import")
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
// person confirms the count first: the phone cannot prove this, so root is
// the proof, and the audit log keeps the names.
func (c *cli) resetProofs(ctx context.Context, args []string) error {
	fs, f := newFlags("proof reset")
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
	fs, f := newFlags("audit")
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

// setNoticesKey sends the Apple push key, read from stdin for the same reason
// as in setSource.
func (c *cli) setNoticesKey(ctx context.Context, args []string) error {
	fs, f := newFlags("notices key")
	team := fs.String("team", "", "the ID of your Apple team")
	id := fs.String("key-id", "", "the ID of the push key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *team == "" || *id == "" {
		return errors.New("usage: sudo vakhter notices key --team TEAM-ID --key-id KEY-ID < AuthKey.p8")
	}
	key, err := io.ReadAll(io.LimitReader(c.in, 64<<10))
	if err != nil {
		return err
	}
	st, err := ask[control.AppleStatus](ctx, c, f, "notices.key", apns.Key{Team: *team, ID: *id, PEM: string(key)})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "stored the Apple push key %s\n", st.KeyID)
	if len(st.Apps) == 0 {
		fmt.Fprintln(c.out, "Next: open the vakhter app on each iPhone and iPad, and allow notices.")
	}
	return nil
}

// setSource sends the secret zero of a source, read from stdin, so that it
// does not show in a process list or shell history. Root only: the gateway
// refuses any other peer.
func (c *cli) setSource(ctx context.Context, args []string) error {
	fs, f := newFlags("source set")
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
