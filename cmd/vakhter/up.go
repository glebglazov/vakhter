package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// up is `vakhter up`: it collects all that waits, asks for one approval, and
// tells what came of it. It builds and reads first, so that the owner approves
// what is there and not what can still fail.
func (c *cli) up(ctx context.Context, args []string) error {
	fs, f := newFlags("up")
	noRelease := fs.Bool("no-release", false, "leave vakhter itself as it is")
	refresh := fs.Bool("refresh", false, "read every secret that you read from 1Password again, also the loaded ones, and send them to each gateway")
	from := fs.String("from", vakhterRepository, "the repository to build: an address, or a folder with a clone")
	noApp := fs.Bool("no-app", false, "leave the Mac app out of the release")
	noTestFlight := fs.Bool("no-testflight", false, "do not upload the iPhone app to TestFlight")
	rest, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return errors.New("usage: vakhter up [--no-release] [--refresh] [--from REPOSITORY] [--no-app] [--no-testflight]")
	}
	// As in secretsSync, this stops a mistake. The approval is what protects.
	if err := refuseAgent(); err != nil {
		return fmt.Errorf("only you can run up, not an agent: %w", err)
	}
	if isRoot() {
		return errors.New("run vakhter up as yourself, without sudo: it needs no root")
	}
	defer endOwnerSessions(context.WithoutCancel(ctx))

	status, err := askSoon[control.Status](ctx, c, f, "status", nil)
	if err != nil {
		return err
	}
	if status.Roster == nil {
		return errors.New("vakhter up needs the vakhter app, and this gateway is not paired with it: run vakhter policy approve and vakhter secrets load")
	}
	states, err := askSoon[[]control.GatewayState](ctx, c, f, "gateways", control.GatewaysArgs{Secrets: true})
	if err != nil {
		return err
	}
	offer := control.UpArgs{Refresh: *refresh, Behind: c.gatewaysBehind(status.Name, states, *refresh)}
	if len(status.Waiting) > 0 {
		fmt.Fprintln(c.out, "A policy change waits. It has the policy files of this computer: if you changed them on another one, stop, get those first, and run vakhter up again.")
	}
	var values []control.LoadValue
	var unread []string
	if status.OwnerLoadRefused {
		fmt.Fprintf(c.errOut, "! this gateway takes no secrets from 1Password: when one is new or changed, run vakhter up on %s\n", status.SecretsFrom)
	} else if values, unread, err = c.readForUp(ctx, f, len(status.Waiting) > 0, *refresh); err != nil {
		return err
	}
	offer.Values = values
	for _, line := range unread {
		fmt.Fprintf(c.errOut, "not read, so it is not in the approval: %s\n", line)
	}

	var waitFor []string
	var b *builder
	if !*noRelease {
		if waitFor, err = c.whoUpgrades(states); err != nil {
			fmt.Fprintf(c.errOut, "! no new vakhter: %v\n", err)
		} else {
			dir, err := os.MkdirTemp("", "vakhter-up-")
			if err != nil {
				return err
			}
			defer os.RemoveAll(dir)
			b = &builder{c: c, dir: dir}
			if offer.Release, err = b.offer(ctx, f, *from, states, !*noApp); err != nil {
				return fmt.Errorf("nothing is changed, for the new vakhter could not be built (vakhter up --no-release does the rest): %w", err)
			}
		}
	}

	res, err := ask[control.UpResult](ctx, c, f, "up.offer", offer)
	if err != nil {
		return err
	}
	if res.Policy == nil && res.Load == nil && len(res.Sent) == 0 && res.Release == 0 {
		err = c.tellNoApproval(ctx, f, states, len(unread) > 0, b != nil)
	} else {
		err = c.tellUp(res, unread)
	}
	if res.Release > 0 {
		fmt.Fprintf(c.out, "Release %d is signed. Each computer installs it now:\n", res.Release)
		err = errors.Join(err, c.awaitRelease(ctx, f, res.Release, waitFor))
		if !*noTestFlight && ctx.Err() == nil {
			err = errors.Join(err, b.testFlight(ctx))
		}
	}
	if res.Failed != "" {
		err = errors.Join(err, fmt.Errorf("the rest is done, and run vakhter up again for this: %s", res.Failed))
	}
	if n := len(unread); n > 0 {
		err = errors.Join(err, fmt.Errorf("%d secrets were not read: see above, then run vakhter up again", n))
	}
	return err
}

// gatewaysBehind counts what each other gateway lacks and a lead can send, and tells about
// each one that holds another value: nobody can say here which one is newer.
func (c *cli) gatewaysBehind(self string, states []control.GatewayState, refresh bool) map[string]int {
	out := map[string]int{}
	for _, g := range states {
		switch {
		case g.Name == self || g.Error != "":
		case g.OwnerNotLoaded > 0:
			out[g.Name] = g.OwnerNotLoaded
		case g.SecretsSame != nil && !*g.SecretsSame && !refresh:
			fmt.Fprintf(c.errOut, "! %s holds other secrets than %s: vakhter up --refresh reads each one again and sends it\n", g.Name, g.SecretsFrom)
		}
	}
	return out
}

// readForUp reads the secrets that this gateway lacks and that the owner reads,
// by the staged policy when one waits.
func (c *cli) readForUp(ctx context.Context, f socketFlags, staged, refresh bool) (values []control.LoadValue, unread []string, err error) {
	needs, err := askSoon[control.NeedsResult](ctx, c, f, "secrets.needs", control.NeedsArgs{Staged: staged, Refresh: refresh})
	if err != nil {
		return nil, nil, err
	}
	for _, ns := range needs.Sources {
		if ns.Source.ReadBy != secrets.ByOwner {
			if refresh {
				fmt.Fprintf(c.errOut, "! the gateway reads source %s itself, so --refresh leaves it as it is: vakhter secrets load --refresh %s reads it again\n", ns.Source.Name, ns.Source.Name)
			} else {
				fmt.Fprintf(c.errOut, "! the gateway reads source %s itself, and lacks %d of its secrets: run vakhter secrets load %s\n", ns.Source.Name, len(ns.Needs), ns.Source.Name)
			}
			continue
		}
		read, failed := c.readOwned(ctx, ns)
		values, unread = append(values, read...), append(unread, failed...)
	}
	return values, unread, nil
}

// tellNoApproval says that nothing waits only when each gateway says so. It asks
// them again, for the answers from before the reads of 1Password are old.
func (c *cli) tellNoApproval(ctx context.Context, f socketFlags, before []control.GatewayState, unread, looked bool) error {
	// Each compare of values that differ counts as a wrong code, and many of them
	// warn the owner. So what differed before is not compared again.
	differs := slices.ContainsFunc(before, func(g control.GatewayState) bool { return g.SecretsSame != nil && !*g.SecretsSame })
	states, err := askSoon[[]control.GatewayState](ctx, c, f, "gateways", control.GatewaysArgs{Secrets: !differs})
	if err != nil {
		return fmt.Errorf("no approval was asked, but vakhter up cannot say if something waits: %w", err)
	}
	status, err := askSoon[control.Status](ctx, c, f, "status", nil)
	if err != nil {
		return fmt.Errorf("no approval was asked, but vakhter up cannot say if something waits: %w", err)
	}
	for i := range states {
		if j := slices.IndexFunc(before, func(o control.GatewayState) bool { return o.Name == states[i].Name }); differs && j >= 0 {
			states[i].SecretsFrom, states[i].SecretsSame = before[j].SecretsFrom, before[j].SecretsSame
		}
	}
	var open []string
	for i, line := range compareGateways(states, control.ThisProgram(), time.Now()) {
		g := states[i]
		sourceOff := slices.ContainsFunc(states, func(o control.GatewayState) bool { return o.Name == g.SecretsFrom && o.Error != "" })
		switch {
		case !line.fine:
			open = append(open, g.Name+": "+line.text)
		case g.SecretsFrom != "" && g.SecretsSame == nil && !sourceOff:
			open = append(open, g.Name+": nobody could compare its secrets with "+g.SecretsFrom)
		}
	}
	if len(status.SendsLeft) > 0 {
		open = append(open, "approved secrets are still on their way to "+strings.Join(status.SendsLeft, ", "))
	}
	switch {
	case len(open) > 0:
		fmt.Fprintln(c.out, "vakhter up asked for no approval, but not all is done:")
		for _, line := range open {
			fmt.Fprintln(c.out, "  "+line)
		}
	case !unread:
		fmt.Fprintln(c.out, "✓ nothing waits: no approval is needed")
		if !looked {
			fmt.Fprintln(c.out, "It did not look for a new vakhter.")
		}
		fmt.Fprintln(c.out, "It does not see a value that you changed in 1Password. vakhter up --refresh reads each secret again that you read yourself. When a gateway reads the source itself, run vakhter secrets load --refresh SOURCE there.")
		fmt.Fprintln(c.out, "It does not see policy files that you changed and did not stage.")
	}
	return nil
}

// tellUp says what the approval did on this computer, and what goes on.
func (c *cli) tellUp(res control.UpResult, unread []string) error {
	var failed []error
	var rejected []string
	loaded := map[string]int{}
	if p := res.Policy; p != nil {
		fmt.Fprintf(c.out, "✓ policy version %d is signed and runs here, and each gateway gets it\n", p.Version)
		loaded, rejected = p.Loaded, p.Failed
		if p.CA != nil {
			if err := c.trustRenewed(*p.CA); err != nil {
				failed = append(failed, fmt.Errorf("the new gateway CA is not trusted: %w", err))
			}
		}
	}
	if l := res.Load; l != nil {
		loaded, rejected = l.Loaded, l.Failed
	}
	rejected = notTold(rejected, unread)
	for _, line := range rejected {
		fmt.Fprintf(c.errOut, "not loaded: %s\n", line)
	}
	if len(rejected) > 0 {
		failed = append(failed, fmt.Errorf("%d secrets did not load: see above. Repair them, then run vakhter up again, or vakhter secrets load SOURCE for a source that the gateway reads itself", len(rejected)))
	}
	n := 0
	for _, of := range loaded {
		n += of
	}
	if n > 0 {
		fmt.Fprintf(c.out, "✓ %d secrets loaded. They stay loaded until the gateway restarts.\n", n)
	}
	if len(res.Sent) > 0 {
		fmt.Fprintf(c.out, "✓ the secrets go to %s. A gateway that is off gets them when it is back in 24 hours.\n", strings.Join(res.Sent, ", "))
	}
	return errors.Join(failed...)
}
