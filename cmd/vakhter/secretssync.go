package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/glebglazov/vakhter/internal/control"
)

// refuseAgent gives an error when an agent runs this command, by the rule of
// the owner SSH agent. A test puts a fake here.
var refuseAgent = func() error {
	return (&ownerAgent{uid: os.Getuid(), procs: kernelProcs{}}).admit(control.Peer{PID: os.Getpid(), UID: os.Getuid()})
}

// secretsSync is `vakhter secrets sync`. It makes each gateway that gets its
// owner secrets from this one ask for them now. An agent could else fill the
// phone with requests that look like the owner's own. The socket cannot tell
// an agent, so this check stops a mistake and not an attack: the approval of
// each send is what protects the secrets.
func (c *cli) secretsSync(ctx context.Context, args []string) error {
	fs, f := newFlags("secrets sync")
	rest, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return errors.New("usage: vakhter secrets sync")
	}
	if err := refuseAgent(); err != nil {
		return fmt.Errorf("only you can run secrets sync, not an agent: %w", err)
	}
	res, err := ask[control.SyncResult](ctx, c, f, "secrets.sync", nil)
	if err != nil {
		return err
	}
	for _, name := range res.Waiting {
		fmt.Fprintf(c.out, "✓ %s: approve the send in the vakhter app\n", name)
	}
	for _, line := range res.Failed {
		fmt.Fprintf(c.errOut, "not sent: %s\n", line)
	}
	if n := len(res.Failed); n > 0 {
		return fmt.Errorf("%d gateways did not ask for their secrets: see above", n)
	}
	return nil
}
