package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// readAsOwner reads one reference of a source with the owner's own session
// of its store. A test puts a fake here.
var readAsOwner = func(ctx context.Context, src secrets.Source, ref secrets.Reference) (string, error) {
	store, ok := secrets.StoreOf(src.Kind)
	if !ok {
		return "", fmt.Errorf("no store reads the kind %q", src.Kind)
	}
	return store.ReadAsOwner(ctx, src, ref)
}

// endOwnerSessions ends the sessions that readAsOwner opened. A test puts a
// fake here.
var endOwnerSessions = secrets.EndOwnerSessions

// secretsLoad is `vakhter secrets load [SOURCE...] [--refresh]`. It asks the
// gateway what it needs, reads the secrets of each source that the owner reads
// with the owner's own session, and sends them with one proof. The gateway
// reads its own sources in the same step.
func (c *cli) secretsLoad(ctx context.Context, args []string) error {
	fs, f := newFlags("secrets load")
	refresh := fs.Bool("refresh", false, "read every granted secret again, also the loaded ones, and replace the values")
	names, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	return c.loadSecrets(ctx, f, names, *refresh)
}

// loadSecrets loads the secrets of the named sources (none named: all of them).
func (c *cli) loadSecrets(ctx context.Context, f socketFlags, names []string, refresh bool) error {
	defer endOwnerSessions(context.WithoutCancel(ctx))
	needs, err := ask[control.NeedsResult](ctx, c, f, "secrets.needs", control.NeedsArgs{Sources: names, Refresh: refresh})
	if err != nil {
		return err
	}
	if len(needs.Sources) == 0 {
		fmt.Fprintln(c.out, "✓ every granted secret is loaded already")
		return nil
	}
	total := 0
	for _, ns := range needs.Sources {
		total += len(ns.Needs)
	}
	fmt.Fprintf(c.out, "The gateway needs %d secrets:\n", total)

	var values []control.LoadValue
	var unread []string
	for _, ns := range needs.Sources {
		src := ns.Source
		if src.ReadBy != secrets.ByOwner {
			fmt.Fprintf(c.out, "  source %s: %d, which the gateway reads itself\n", src.Name, len(ns.Needs))
			continue
		}
		read, failed := c.readOwned(ctx, ns)
		values = append(values, read...)
		unread = append(unread, failed...)
	}
	for _, line := range unread {
		fmt.Fprintf(c.errOut, "not read: %s\n", line)
	}
	if len(values) == 0 && !slices.ContainsFunc(needs.Sources, func(ns control.NeedsSource) bool { return ns.Source.ReadBy != secrets.ByOwner }) {
		return errors.New("nothing was read, so there is nothing to load")
	}

	res, err := ask[control.LoadResult](ctx, c, f, "secrets.load", control.LoadArgs{Sources: names, Refresh: refresh, Values: values})
	if err != nil {
		return err
	}
	loaded := 0
	for _, n := range res.Loaded {
		loaded += n
	}
	fmt.Fprintf(c.out, "✓ %d loaded. They stay loaded until the gateway restarts.\n", loaded)
	for _, line := range res.Failed {
		fmt.Fprintf(c.errOut, "not loaded: %s\n", line)
	}
	if n := len(unread) + len(res.Failed); n > 0 {
		return fmt.Errorf("%d secrets did not load: see above, then run vakhter secrets load again", n)
	}
	return nil
}

// readOwned lists the secrets of a source that the owner reads and reads them.
func (c *cli) readOwned(ctx context.Context, ns control.NeedsSource) (values []control.LoadValue, failed []string) {
	fmt.Fprintf(c.out, "  source %s (%s), read by you:\n", ns.Source.Name, ns.Source.Account)
	for _, n := range ns.Needs {
		fmt.Fprintf(c.out, "    %-28s %s\n", n.ID, n.Reference)
	}
	return c.readSource(ctx, ns)
}

// readSource reads each distinct reference of one source that the owner
// reads. A reference that two secrets share is read once. One that fails is
// named in the second result, with op's reason and never a value.
func (c *cli) readSource(ctx context.Context, ns control.NeedsSource) (values []control.LoadValue, failed []string) {
	fmt.Fprintf(c.errOut, "Reading the secrets of %s with your own session ...\n", ns.Source.Name)
	done := map[secrets.Reference]bool{}
	for _, n := range ns.Needs {
		if done[n.Reference] {
			continue
		}
		done[n.Reference] = true
		value, err := readAsOwner(ctx, ns.Source, n.Reference)
		if err == nil && value == "" {
			err = errors.New("the value is empty")
		}
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s (%s in %s): %v", n.ID, n.Reference, ns.Source.Name, err))
			continue
		}
		values = append(values, control.LoadValue{Source: ns.Source.Name, Reference: n.Reference, Value: value})
	}
	return values, failed
}

// notTold leaves out of lines each secret that told has a line for already.
func notTold(lines, told []string) []string {
	nameOf := func(line string) string { name, _, _ := strings.Cut(line, " ("); return name }
	return slices.DeleteFunc(slices.Clone(lines), func(l string) bool {
		return slices.ContainsFunc(told, func(t string) bool { return nameOf(t) == nameOf(l) })
	})
}

// ownerSourcesWaiting names the sources that the owner reads and that have a
// secret not loaded.
func (c *cli) ownerSourcesWaiting(ctx context.Context, f socketFlags) ([]string, error) {
	needs, err := ask[control.NeedsResult](ctx, c, f, "secrets.needs", control.NeedsArgs{})
	if err != nil {
		return nil, err
	}
	var names []string
	for _, ns := range needs.Sources {
		if ns.Source.ReadBy == secrets.ByOwner {
			names = append(names, ns.Source.Name)
		}
	}
	return names, nil
}

// approveWithSecrets is `vakhter policy approve`. The staged policy can add
// secrets of a source that the owner reads, and only the owner can read them,
// so it asks the gateway which ones, reads them with the owner's own session,
// and sends them with the approval: one proof covers the policy and its
// secrets. The owner chose to approve, so a secret that could not be read does
// not stop the approval. It is named after it, with the command that loads it.
func (c *cli) approveWithSecrets(ctx context.Context, f socketFlags) error {
	defer endOwnerSessions(context.WithoutCancel(ctx))
	needs, err := ask[control.NeedsResult](ctx, c, f, "secrets.needs", control.NeedsArgs{Staged: true})
	if err != nil {
		return err
	}
	var values []control.LoadValue
	var unread []string
	if len(needs.Sources) > 0 {
		fmt.Fprintln(c.out, "The policy change adds secrets that you read:")
	}
	for _, ns := range needs.Sources {
		read, failed := c.readOwned(ctx, ns)
		values = append(values, read...)
		unread = append(unread, failed...)
	}
	for _, line := range unread {
		fmt.Fprintf(c.errOut, "not read: %s\n", line)
	}
	app := false // an app can approve, and so for every gateway
	res, err := control.Call[control.StageResult](ctx, *f.socket, "policy.approve", control.ApproveArgs{Values: values}, func(ch control.Challenge) error {
		app = slices.Contains(ch.Accepts, policy.App)
		if app && slices.Contains(ch.Accepts, policy.Passkey) {
			fmt.Fprintln(c.errOut, "The vakhter app approves for every gateway, and the link for this gateway only.")
		}
		return c.onChallenge()(ch)
	})
	if err != nil {
		return err
	}
	if res.Version > 0 {
		fmt.Fprintf(c.out, "policy version %d is signed, and each gateway gets it\n", res.Version)
	} else if app {
		fmt.Fprintln(c.out, "approved on this gateway only: the next version from an app replaces these files")
	}
	if res.Applied {
		fmt.Fprintln(c.out, "the policy is applied")
	}
	printDiff(c.out, "still waiting:", res.Additions)
	if len(res.Loaded) > 0 {
		loaded := 0
		for _, n := range res.Loaded {
			loaded += n
		}
		fmt.Fprintf(c.out, "✓ %d secrets loaded. They stay loaded until the gateway restarts.\n", loaded)
	}
	res.Failed = notTold(res.Failed, unread)
	for _, line := range res.Failed {
		fmt.Fprintf(c.errOut, "not loaded: %s\n", line)
	}
	if res.CA != nil {
		if err := c.trustRenewed(*res.CA); err != nil {
			return fmt.Errorf("the policy is approved, but the new gateway CA is not trusted: %w", err)
		}
	}
	if n := len(unread) + len(res.Failed); n > 0 {
		return fmt.Errorf("the policy is approved, but %d secrets are not loaded: run vakhter secrets load", n)
	}
	return nil
}
