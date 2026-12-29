package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/roster"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

// upgrader is the command of the root job. run looks for a release and installs
// it. place and finish are the two halves that run asks of a program: only a
// program knows its own service files. A person needs none of them.
func (c *cli) upgrader(ctx context.Context, args []string) error {
	if !isRoot() {
		return errors.New("the upgrader needs root")
	}
	switch strings.Join(args, " ") {
	case "run":
		return c.runUpgrader(ctx)
	case "place":
		return c.placeProgram()
	case "finish":
		return c.finishProgram()
	}
	return errors.New(usage)
}

// programWait is for one place or finish.
const programWait = 5 * time.Minute

func (c *cli) newUpgrader() upgrade.Upgrader {
	_, f := newFlags("upgrader")
	quiet := &cli{out: io.Discard, errOut: c.errOut, in: strings.NewReader("")}
	u := upgrade.Upgrader{
		Sys: system, Layout: layout, Dir: layout.At(layout.Upgrade),
		Target: release.Target(runtime.GOOS + "/" + runtime.GOARCH),
		Place:  func(ctx context.Context, program string) error { return runProgram(ctx, program, "place") },
		Finish: func(ctx context.Context, program string) error { return runProgram(ctx, program, "finish") },
		Take: func(ctx context.Context) func() {
			held := quiet.takeVault(ctx, f)
			return func() {
				if len(held) > 0 {
					quiet.returnVault(ctx, f, held, true)
				}
			}
		},
	}
	page := false
	if s, ok, err := upgrade.ReadSettings(u.Dir); err == nil && ok && s.Install.ApproveAddr != "" {
		// A page that did not answer before says nothing about the new program.
		page, _ = system.PortBusy(s.Install.ApproveAddr)
		u.Up = func(ctx context.Context, program approval.Hash) error {
			if err := quiet.programUp(ctx, f, program); err != nil || !page {
				return err
			}
			return quiet.waitFor(ctx, "the approval page at "+s.Install.ApproveAddr, func() (bool, error) {
				return system.PortBusy(s.Install.ApproveAddr)
			})
		}
		return u
	}
	u.Up = func(ctx context.Context, program approval.Hash) error { return quiet.programUp(ctx, f, program) }
	return u
}

// programUp waits for a gateway that runs this program file.
func (c *cli) programUp(ctx context.Context, f socketFlags, program approval.Hash) error {
	return c.waitFor(ctx, "the new gateway at "+*f.socket, func() (bool, error) {
		st, err := askSoon[control.Status](ctx, c, f, "status", nil)
		return err == nil && st.BinarySHA256 == program.String(), nil
	})
}

func (c *cli) runUpgrader(ctx context.Context) error {
	// The limit is for a gateway that never stops writing.
	for range 20 {
		before := layout.UpgraderSees()
		if err := c.upgradeOnce(ctx); err != nil {
			if errors.Is(err, upgrade.ErrBusy) { // a setup runs; the job starts again
				return nil
			}
			return err
		}
		if !seesMore(ctx, before) {
			return nil
		}
	}
	return nil
}

func (c *cli) upgradeOnce(ctx context.Context) error {
	unlock, err := upgrade.Lock(ctx, layout.At(layout.Upgrade))
	if err != nil {
		return err
	}
	defer unlock()
	res, changed, err := c.newUpgrader().Run(ctx)
	if changed {
		fmt.Fprintf(c.out, "%s release %d (%.12s): %s; roster version %d\n", time.Now().UTC().Format(time.RFC3339),
			res.Release, res.Commit, cmp.Or(strings.TrimSuffix(string(res.Outcome)+": "+res.Reason, ": "), "none yet"), res.Roster)
	}
	return err
}

// upgraderStays is how long the job waits for more files before it ends.
var upgraderStays = 3 * time.Second

// seesMore says whether a watched file changed since before. The files of one
// release come close together, and systemd drops a change that comes while the
// job ends, so the job stays a moment. Setup can take the lock in that time.
func seesMore(ctx context.Context, before string) bool {
	for deadline := time.Now().Add(upgraderStays); ; {
		if layout.UpgraderSees() != before {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// runProgram runs one half of an install with another program. Its last lines
// are the reason when it fails.
var runProgram = func(ctx context.Context, program, half string) error {
	ctx, cancel := context.WithTimeout(ctx, programWait)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, program, "upgrader", half)
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = &out, &out, time.Second
	if err := cmd.Run(); err != nil {
		said := strings.TrimSpace(out.String())
		return fmt.Errorf("upgrader %s: %w: %s", half, err, said[max(0, len(said)-300):])
	}
	return nil
}

func (c *cli) placeProgram() error {
	s, err := upgraderSettings()
	if err != nil {
		return err
	}
	opts := s.Install
	if opts.SelfBinary, err = selfPath(); err != nil {
		return err
	}
	opts.Unattended = true
	rep, err := install.Install(system, layout, opts)
	if err == nil && rep.OldServe {
		err = errors.New("another program holds " + install.ProxyAddr)
	}
	return err
}

func (c *cli) finishProgram() error {
	s, err := upgraderSettings()
	if err != nil || !layout.HasSSHAgent() || s.TokenFile == "" {
		return err
	}
	_, err = install.InstallSSHAgent(system, agents, layout, install.SSHAgentOptions{
		Owner: s.Install.Owner, OwnerHome: s.Install.OwnerHome, TokenFile: s.TokenFile, Restart: true,
	})
	return err
}

func upgraderSettings() (upgrade.Settings, error) {
	s, ok, err := upgrade.ReadSettings(layout.At(layout.Upgrade))
	if err == nil && !ok {
		err = errors.New("the upgrader has no settings: run sudo vakhter setup")
	}
	return s, err
}

// takeOver keeps the upgrader away while a person changes the gateway by hand,
// and ends an upgrade that stopped half way. Call done at the end. replaced: the
// caller installs a program, or removes it.
func (c *cli) takeOver(ctx context.Context, replaced bool) (u upgrade.Upgrader, done func(), err error) {
	u = c.newUpgrader()
	if done, err = upgrade.Lock(ctx, u.Dir); err != nil {
		return u, nil, err
	}
	if err := u.Settle(ctx, replaced); err != nil {
		done()
		return u, nil, fmt.Errorf("end the upgrade that stopped half way: %w", err)
	}
	return u, done, nil
}

// installUpgrader is a step of setup: the job that installs each later release.
func (c *cli) installUpgrader(u upgrade.Upgrader, opts install.Options, tokenFile string) error {
	program, err := os.ReadFile(opts.SelfBinary)
	if err != nil {
		return err
	}
	already, err := u.Setup(upgrade.Settings{Install: opts, TokenFile: tokenFile, Built: control.ThisProgram().Time}, program)
	if err != nil {
		return fmt.Errorf("the upgrader: %w", err)
	}
	c.done(already, "upgrader, which installs the releases that you sign")
	return nil
}

// trustRoster gives the upgrader the devices that may sign a release. The
// gateway says which ones, and somebody who took it over could name a device of
// their own. So the owner compares the roster with the one in the app.
func (c *cli) trustRoster(u upgrade.Upgrader) error {
	t, err := u.Trust()
	if err != nil {
		return fmt.Errorf("the roster of the upgrader: %w", err)
	}
	names := func(r roster.Roster) string {
		var out []string
		for _, a := range r.Approvers {
			out = append(out, a.Name)
		}
		return strings.Join(out, ", ")
	}
	switch {
	case t.Own.Version > 0 && t.Offered.Version > 0:
		fmt.Fprintf(c.out, "! The upgrader trusts the roster of %s, and this gateway has another one, of %s. So it installs no release that they sign. If you changed your iPhone or iPad, run sudo vakhter reset.\n", names(t.Own), names(t.Offered))
	case t.Own.Version > 0:
		c.done(true, "the upgrader trusts the roster of "+names(t.Own))
	case t.Offered.Version == 0:
		c.done(true, "the upgrader installs nothing here: only the vakhter app on an iPhone or iPad can sign a release")
	default:
		fmt.Fprintf(c.errOut, "An iPhone or iPad on this list can put a new vakhter on this computer, as root:\n  %s\n  list version %d (%s)\nOpen the vakhter app on your iPhone or iPad. Does it show the same list version and the same 12 characters? [y/N] ",
			names(t.Offered), t.Offered.Version, t.Newest.String()[:12])
		if !c.saysYes() {
			fmt.Fprintln(c.out, "! The upgrader trusts no iPhone or iPad yet, so it installs nothing. To answer again, run sudo vakhter setup. If the app shows another list, run sudo vakhter reset.")
			return nil
		}
		if err := u.Adopt(t); err != nil {
			return fmt.Errorf("the roster of the upgrader: %w", err)
		}
		c.done(false, "the upgrader trusts the roster of "+names(t.Offered))
	}
	return nil
}

// upgraderNews is what vakhter status says about the upgrades of a gateway.
func upgraderNews(g control.GatewayState) []string {
	u := g.Upgrade
	if u == nil {
		return nil
	}
	var news []string
	if n := outcomeNews(u); n != "" {
		news = append(news, n)
	}
	if u.Roster < g.Roster {
		news = append(news, "the upgrader there does not have the newest roster: if this stays, run sudo vakhter setup there")
	}
	return news
}

// outcomeNews says what went wrong with the last release. Empty: nothing.
func outcomeNews(u *upgrade.Result) string {
	switch {
	case u.Outcome == upgrade.WentBack:
		return fmt.Sprintf("release %d (%.7s) did not start, so the old program runs again: %s", u.Release, u.Commit, u.Reason)
	case u.Outcome == upgrade.Refused:
		return fmt.Sprintf("release %d is not installed: %s", u.Release, u.Reason)
	case u.Outcome == upgrade.Installed && u.Reason != "":
		return fmt.Sprintf("release %d runs, but a part of it failed: %s", u.Release, u.Reason)
	}
	return ""
}
