package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/glebglazov/vakhter/internal/control"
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

// secretsLoad is `vakhter secrets load [SOURCE...] [--refresh]`. It asks the
// gateway what it needs, reads the secrets of each source that the owner reads
// with the owner's own session, and sends them with one proof. The gateway
// reads its own sources in the same step.
func (c *cli) secretsLoad(ctx context.Context, args []string) error {
	fs, f := newFlags("secrets load", true)
	refresh := fs.Bool("refresh", false, "read every granted secret again, also the loaded ones, and replace the values")
	var names []string
	for { // a flag may come before or after a source name
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		names = append(names, fs.Arg(0))
		args = fs.Args()[1:]
	}
	return c.loadSecrets(ctx, f, names, *refresh)
}

// loadSecrets loads the secrets of the named sources (none named: all of them).
func (c *cli) loadSecrets(ctx context.Context, f socketFlags, names []string, refresh bool) error {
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
		fmt.Fprintf(c.out, "  source %s (%s), read by you:\n", src.Name, src.Account)
		for _, n := range ns.Needs {
			fmt.Fprintf(c.out, "    %-28s %s\n", n.ID, n.Reference)
		}
		read, failed := c.readSource(ctx, ns)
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

// loadNewSecrets runs after policy approve. An approval can add a secret of a
// source that the owner reads, and only the owner can read it, so the load
// follows the approval. It is a second proof: the approval cannot hold the
// values, because the gateway knows which references it needs only after the
// policy is applied, and the values must be read before the proof.
func (c *cli) loadNewSecrets(ctx context.Context, f socketFlags) error {
	names, err := c.ownerSourcesWaiting(ctx, f)
	if err != nil {
		fmt.Fprintf(c.errOut, "the policy is approved, but vakhter could not check which secrets need a load: %v\nRun vakhter secrets load.\n", err)
		return nil
	}
	if len(names) == 0 {
		return nil
	}
	fmt.Fprintf(c.out, "The secrets of %s are read by you and are not loaded. Loading them needs a second proof.\n", strings.Join(names, ", "))
	if err := c.loadSecrets(ctx, f, names, false); err != nil {
		return fmt.Errorf("the policy is approved, but the secrets are not loaded: %w", err)
	}
	return nil
}
