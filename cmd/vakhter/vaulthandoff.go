package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/glebglazov/vakhter/internal/control"
)

// keepVault runs a restart of the daemon that root does, and carries the
// secrets of the sources that the owner reads across it. The old daemon gives
// them to this process, the restart empties its memory, and this process gives
// them to the new daemon. They live only in this process's memory: nothing is
// written, printed or put in an error. Whatever fails here, the restart still
// completes and its own error is the one that returns; the secrets that did
// not come across wait for vakhter secrets load, and doctor says so.
func (c *cli) keepVault(ctx context.Context, f socketFlags, restart func() error) error {
	held := c.takeVault(ctx, f)
	err := restart()
	if len(held) > 0 {
		c.returnVault(ctx, f, held, err == nil)
	}
	return err
}

// takeVault asks the running daemon for its owner secrets. A daemon that is
// not there, or is too old to know the operation, has nothing to give.
func (c *cli) takeVault(ctx context.Context, f socketFlags) []control.HandoffValue {
	got, err := askSoon[control.HandoffResult](ctx, c, f, "vault.handoff", nil)
	switch {
	case err == nil:
		return got.Values
	case errors.Is(err, control.ErrNoGateway), strings.Contains(err.Error(), "unknown operation"), strings.Contains(err.Error(), "is for root"):
		return nil
	}
	fmt.Fprintf(c.errOut, "the loaded secrets are not kept across the restart: %v\n", err)
	return nil
}

// returnVault gives the values to the new daemon. After a restart that worked
// it waits until the daemon answers; after one that failed it tries once.
func (c *cli) returnVault(ctx context.Context, f socketFlags, held []control.HandoffValue, restarted bool) {
	if restarted {
		if err := c.waitFor(ctx, "the gateway at "+*f.socket, c.gatewayUp(ctx, f)); err != nil {
			fmt.Fprintf(c.errOut, "the loaded secrets are not given back: %v\n", err)
			return
		}
	}
	got, err := askSoon[control.ReceiveResult](ctx, c, f, "vault.receive", control.ReceiveArgs{Values: held})
	switch {
	case err != nil:
		fmt.Fprintf(c.errOut, "the loaded secrets are not given back: %v\n", err)
	case got.Accepted > 0:
		c.done(false, fmt.Sprintf("%d loaded secrets kept across the restart", got.Accepted))
	}
}
