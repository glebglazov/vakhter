package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// How long setup waits for the gateway and the approval page to come up after
// it starts them, and how often it looks. Tests make them short.
var (
	setupWait = 90 * time.Second
	setupPoll = time.Second
)

// setup puts the gateway on this machine, from nothing to the owner's token, with
// one command. Each step looks first and does only what is missing, so a rerun
// repairs a half-done install and says "✓" for what was right already. The steps
// that need the owner's phone come last: the app or the passkey, then the proof
// for the token.
func (c *cli) setup(ctx context.Context, args []string) error {
	fs, f := newFlags("setup")
	as := fs.String("as", "", "the human caller of the policy that gets your token; needed when the policy has more than one")
	with := fs.String("with", "", withUsage)
	passkey := fs.String("name", "phone", "a name for the passkey")
	passwordSignIn := fs.Bool("password-signin", false, "load the secrets that you read with the op CLI and your 1Password account password, typed on this terminal, not with the 1Password app and Touch ID; for a terminal away from the Mac")
	rpID := fs.String("approve-rp-id", "", "the passkey address: the tailnet name of this machine or a suffix of it, such as the tailnet, which every gateway can share; default: what the installed gateway has, else the machine's own name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !isRoot() {
		return errors.New("setup needs root: run sudo vakhter setup")
	}
	if err := checkWith(*with); err != nil {
		return err
	}
	opts, owner, tn, err := installOptions(*rpID)
	if err != nil {
		return err
	}
	c.done(true, fmt.Sprintf("tailnet name %s, address %s", tn.Name, tn.IP))
	c.done(true, "passkey address "+cmp.Or(opts.ApproveRPID, tn.Name))

	u, release, err := c.takeOver(ctx, true)
	if err != nil {
		return err
	}
	defer release()
	if err := u.Bringing(control.ThisProgram().Time); err != nil {
		return err
	}
	var rep install.Report
	err = c.keepVault(ctx, f, func() (err error) {
		rep, err = install.Install(system, layout, opts)
		return err
	})
	for _, s := range rep.Steps {
		c.done(s.Already, s.Name)
	}
	if err != nil {
		return err
	}
	if rep.OldServe {
		return errors.New("a vakhter serve that runs as you holds " + install.ProxyAddr + ", so the gateway cannot start: stop it, then run sudo vakhter setup again")
	}
	c.removeOwnerCAKeys(owner)

	if removed, err := install.RemovePrompt(agents, layout); err != nil {
		fmt.Fprintf(c.errOut, "the Touch ID program of an older vakhter is not removed: %v\n", err)
	} else if removed {
		c.done(false, "Touch ID program of an older vakhter removed: the vakhter app took its place")
	}

	renewed, _, err := install.EnsureCert(system, tailscale, layout, time.Now())
	if err != nil {
		return err
	}
	c.done(!renewed, "certificate of the approval page for "+tn.Name)
	if err := c.waitFor(ctx, "the approval page at "+tn.ApproveAddr(), func() (bool, error) {
		return system.PortBusy(tn.ApproveAddr())
	}); err != nil {
		return err
	}

	st, err := c.waitForGateway(ctx, f)
	if err != nil {
		return err
	}
	if !st.ApprovePage {
		return errors.New("the gateway runs without its approval page: no app and no passkey can approve")
	}
	if st.OtherAddress > 0 {
		fmt.Fprintf(c.out, "%d passkey(s) were made for another passkey address and cannot sign here; remove them with vakhter proof remove.\n", st.OtherAddress)
	}
	if err := c.needApprover(ctx, f, st, *with, *passkey); err != nil {
		return err
	}

	token, err := c.ensureToken(ctx, f, *as, owner)
	if err != nil {
		return err
	}
	if layout.HasSSHAgent() {
		c.installSSHAgent(owner, token, rep.BinaryChanged)
	}
	if err := c.trustRoster(u); err != nil {
		return err
	}
	if err := c.installUpgrader(u, opts, token); err != nil {
		return err
	}
	release() // the owner may need time for what is left
	c.trustGatewayCA()
	c.makeShims(owner)
	if err := c.loadOwnerSecrets(ctx, f, owner, *passwordSignIn); err != nil {
		return err
	}
	fmt.Fprintf(c.out, `
Setup is done. Add this line to your shell profile (~/.zshrc, or ~/.bashrc
with bash in place of zsh): it puts the shims first on PATH and sets your
token, except in an agent session:
  eval "$(vakhter shell-init zsh)"
To use your token in this shell now:
  export VAKHTER_TOKEN="$(cat '%s')"
Then run a command through the gateway:
  vakhter run -- COMMAND
`, token)
	return c.sayWhatIsLeft(ctx, f)
}

// trustGatewayCA makes the owner trust the gateway CA, as ca renew does. The
// keychain acts as the owner under sudo. A trust that fails does not undo the
// setup: it prints the command that trusts the CA by hand.
func (c *cli) trustGatewayCA() {
	ca := filepath.Join(layout.At(layout.Public), "ca.pem")
	step := "gateway CA trusted in " + userKeychain.Where()
	if userKeychain.Verify(ca) == nil {
		c.done(true, step)
		return
	}
	if err := userKeychain.Trust(ca); err != nil {
		fmt.Fprintf(c.errOut, "the gateway CA is not trusted: %v\n  run as yourself: %s\n", err, userKeychain.Fix(ca))
		return
	}
	c.done(false, step)
}

// makeShims makes the shims and the agent shims in the owner's folders, as
// the owner, so the owner can change them later. A folder keeps the names
// that it has; an empty one gets the defaults. A failure is printed and the
// setup goes on: a command with no shim still runs, without the gateway.
func (c *cli) makeShims(owner account) {
	// The installed file, not the one that runs now: that can be a build in a
	// folder that goes away, and the next upgrade does not change it.
	program := resolved(layout.At(layout.Binary))
	for _, set := range []struct {
		what, dir string
		defaults  []string
	}{
		{"shims", shimsDir(owner.dataDir()), defaultShims},
		{"agent shims", agentShimsDir(owner.dataDir()), defaultAgentShims},
	} {
		names := shimNames(set.dir)
		if len(names) == 0 {
			names = set.defaults
		}
		step := fmt.Sprintf("%s %s in %s", set.what, strings.Join(names, ", "), set.dir)
		if !slices.ContainsFunc(names, func(n string) bool { return resolved(filepath.Join(set.dir, n)) != program }) {
			c.done(true, step)
			continue
		}
		quiet := &cli{out: io.Discard, errOut: c.errOut, in: c.in}
		if err := runAsOwner(owner, program, append([]string{"shims", "sync", "--dir", set.dir}, names...), nil, quiet); err != nil {
			fmt.Fprintf(c.errOut, "the %s are not made: %v\n", set.what, err)
			continue
		}
		c.done(false, step)
	}
}

// shimNames lists the links in dir that shims sync made: each points at a
// file called vakhter.
func shimNames(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		if target, err := os.Readlink(filepath.Join(dir, e.Name())); err == nil && filepath.Base(target) == "vakhter" {
			names = append(names, e.Name())
		}
	}
	return names
}

// loadOwnerSecrets is the last step of setup: it loads the secrets of the
// sources that the owner reads. Setup runs as root, and only the owner's own
// user has the owner's 1Password session, so the load runs as the owner. A
// load that fails does not undo the setup: it is printed, and left for the
// owner to run again. With passwordSignIn, op signs in with the account
// password on this terminal and not with the 1Password app.
func (c *cli) loadOwnerSecrets(ctx context.Context, f socketFlags, owner account, passwordSignIn bool) error {
	names, err := c.ownerSourcesWaiting(ctx, f)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		c.done(true, "no secret waits for you to load it")
		return nil
	}
	self, err := selfPath()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "+ the secrets of %s are read by you: loading them as your user\n", strings.Join(names, ", "))
	if err := loadAsOwner(owner, self, *f.socket, passwordSignIn, c); err != nil {
		fmt.Fprintf(c.errOut, "the secrets are not loaded: %v\n", err)
	}
	return nil
}

// removeOwnerCAKeys removes the CA keys that an install before the system
// user kept in the owner's folder, where any process of the owner reads them.
// Install has copied them into the state by now. The removal runs as the
// owner, so a symlink in that folder reaches only what the owner may delete.
func (c *cli) removeOwnerCAKeys(owner account) {
	key := filepath.Join(owner.dataDir(), "ca-key.pem")
	var paths []string
	for _, path := range []string{key, filepath.Join(owner.dataDir(), "old-ca")} {
		if _, err := os.Lstat(path); err == nil {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		c.done(true, "your old CA keys removed from your folder")
		return
	}
	err := removeAsOwner(owner, paths)
	if err != nil {
		fmt.Fprintf(c.errOut, "the old CA keys are still in your folder: %v\n", err)
	} else {
		c.done(false, "your old CA keys removed from your folder")
	}
	// A rerun finds no key and cannot say this, so say it even when only the
	// key went.
	if _, statErr := os.Lstat(key); paths[0] == key && errors.Is(statErr, os.ErrNotExist) {
		fmt.Fprintln(c.out, "  The key of the CA that runs was readable by any process of yours: run vakhter ca renew.")
	}
}

// removeAsOwner runs rm as the owner's user. A test that runs as the owner
// already needs no change of user.
var removeAsOwner = func(owner account, paths []string) error {
	cmd := exec.Command("rm", append([]string{"-rf", "--"}, paths...)...) // root's PATH: NixOS has no /bin/rm
	if os.Geteuid() != owner.uid {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(owner.uid), Gid: uint32(owner.gid)}}
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("rm as your user: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// sayWhatIsLeft names what is still not loaded and the command that fixes each
// source: a secret zero where the gateway reads, secrets load where you read.
func (c *cli) sayWhatIsLeft(ctx context.Context, f socketFlags) error {
	st, err := ask[control.Status](ctx, c, f, "status", nil)
	if err != nil {
		return err
	}
	for _, name := range sortedKeys(st.NotLoadedSources) {
		if slices.Contains(st.OwnerSources, name) {
			fmt.Fprintf(c.out, "Still to do: run vakhter secrets load for source %s, which you read\n", name)
		} else {
			fmt.Fprintf(c.out, "Still to do: give source %s its secret zero with sudo vakhter source set %s\n", name, name)
		}
	}
	return nil
}

// loadAsOwner runs `vakhter secrets load` as the owner. With passwordSignIn
// the 1Password app integration is off in its environment, so op asks for the
// account password on this terminal. sudo drops the owner's own
// OP_BIOMETRIC_UNLOCK_ENABLED, so setup sets it again here. It is a variable
// so that a test sees what would run.
var loadAsOwner = func(owner account, self, socket string, passwordSignIn bool, c *cli) error {
	var env []string
	if passwordSignIn {
		env = []string{secrets.NoAppIntegrationEnv}
	}
	return runAsOwner(owner, self, []string{"secrets", "load", "--socket", socket}, env, c)
}

// runAsOwner runs this program with args as the owner's user, with the
// owner's home and env added to this process's environment. A test swaps it
// to run the command in its own process.
var runAsOwner = func(owner account, self string, args, env []string, c *cli) error {
	cmd := exec.Command(self, args...)
	if os.Geteuid() != owner.uid {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(owner.uid), Gid: uint32(owner.gid)}}
	}
	cmd.Env = append(withoutSudoEnv(os.Environ()), "HOME="+owner.home)
	if name := os.Getenv("SUDO_USER"); name != "" {
		cmd.Env = append(cmd.Env, "USER="+name, "LOGNAME="+name)
	}
	cmd.Env = append(cmd.Env, env...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = c.in, c.out, c.errOut
	return cmd.Run()
}

// withoutSudoEnv drops what sudo adds, so that the owner's program does not
// see root's mail or the SUDO_* names.
func withoutSudoEnv(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		return strings.HasPrefix(kv, "SUDO_") || strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "MAIL=") ||
			strings.HasPrefix(kv, "USER=") || strings.HasPrefix(kv, "LOGNAME=")
	})
}

// installOptions is what install needs to know about the owner who ran sudo,
// this program file and the tailnet. Setup and doctor --fix both install.
// rpID is the passkey address that the person gives; empty keeps the one of
// the installed gateway, so that a rerun does not change it. The machine's
// own name is the default, and the definition does not name it.
func installOptions(rpID string) (install.Options, account, install.Tailnet, error) {
	owner, err := sudoOwner()
	if err != nil {
		return install.Options{}, account{}, install.Tailnet{}, err
	}
	self, err := selfPath()
	if err != nil {
		return install.Options{}, account{}, install.Tailnet{}, err
	}
	tn, err := tailscale.Tailnet()
	if err != nil {
		return install.Options{}, account{}, install.Tailnet{}, err
	}
	if rpID == "" {
		if rpID, err = install.InstalledRPID(layout); err != nil {
			return install.Options{}, account{}, install.Tailnet{}, err
		}
	}
	if rpID == tn.Name {
		rpID = ""
	}
	if _, err := proof.NewParty(tn.Name, rpID, ""); err != nil {
		return install.Options{}, account{}, install.Tailnet{}, fmt.Errorf("%w: give --approve-rp-id", err)
	}
	return install.Options{
		Owner: owner.uid, OwnerHome: owner.home, SelfBinary: self,
		ApproveName: tn.Name, ApproveAddr: tn.ApproveAddr(), ApproveRPID: rpID,
	}, owner, tn, nil
}

// done prints one step: "✓" when it was right already, "+" when this run did it.
func (c *cli) done(already bool, step string) {
	mark := "+"
	if already {
		mark = "✓"
	}
	fmt.Fprintf(c.out, "%s %s\n", mark, step)
}

// waitFor looks every setupPoll until ready says yes, for setupWait at most.
func (c *cli) waitFor(ctx context.Context, what string, ready func() (bool, error)) error {
	deadline := time.Now().Add(setupWait)
	for {
		ok, err := ready()
		if err != nil {
			return err
		}
		if ok {
			c.done(true, what+" answers")
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s does not answer after %s: see %s", what, setupWait, layout.LogHint())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(setupPoll):
		}
	}
}

// waitForGateway asks for the status until the daemon answers on its socket.
func (c *cli) waitForGateway(ctx context.Context, f socketFlags) (control.Status, error) {
	var st control.Status
	err := c.waitFor(ctx, "the gateway at "+*f.socket, func() (bool, error) {
		var err error
		st, err = askSoon[control.Status](ctx, c, f, "status", nil)
		return err == nil, nil // not up yet: try again
	})
	return st, err
}

// ensureToken gives the owner a token file for the human caller of the policy,
// unless the file is there and the gateway still lists a token of that caller.
// It returns the path of the file.
func (c *cli) ensureToken(ctx context.Context, f socketFlags, as string, owner account) (string, error) {
	shown, err := ask[control.PolicyShow](ctx, c, f, "policy.show", nil)
	if err != nil {
		return "", err
	}
	var humans []string
	for _, caller := range shown.Running.Callers {
		if caller.Kind == policy.Human {
			humans = append(humans, caller.Name)
		}
	}
	switch {
	case as != "" && !slices.Contains(humans, as):
		return "", fmt.Errorf("--as: the policy has no human caller %q", as)
	case as != "":
	case len(humans) == 1:
		as = humans[0]
	case len(humans) == 0:
		return "", errors.New("the policy has no human caller: add one to your policy.d, run vakhter policy stage and vakhter policy approve, then run sudo vakhter setup again")
	default:
		return "", fmt.Errorf("the policy has several human callers (%s): say which one is you with --as", strings.Join(humans, ", "))
	}

	dir := tokenDir{path: owner.dataDir(), uid: owner.uid, gid: owner.gid, home: owner.home}
	path := dir.file(as)
	tokens, err := ask[[]control.TokenInfo](ctx, c, f, "token.list", nil)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(path); err == nil && slices.ContainsFunc(tokens, func(t control.TokenInfo) bool {
		return t.Name == as && (t.Expires == nil || t.Expires.After(time.Now()))
	}) {
		c.done(true, "token file "+path)
		return path, nil
	}
	if err := c.issueTo(ctx, f, as, 0, dir); err != nil {
		return "", err
	}
	c.done(false, "token for "+as)
	return path, nil
}
