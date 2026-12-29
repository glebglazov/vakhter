package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

// A gateway approves with the vakhter app or with passkeys. setup makes the
// first of either, and reset takes away what is there and makes a new one.

const (
	withApp     = "app"
	withPasskey = "passkey"
)

const withUsage = "how you approve on this gateway: app, the vakhter app on an iPhone or iPad, or passkey, on the approval page; default: it asks"

// reset is the one way back when a phone is lost, or to change between the app
// and passkeys. Root is the proof, because the lost phone cannot give one.
func (c *cli) reset(ctx context.Context, args []string) error {
	fs, f := newFlags("reset")
	with := fs.String("with", "", withUsage)
	name := fs.String("name", "phone", "a name for the passkey")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) > 0 {
		return errors.New("vakhter reset takes no names")
	}
	if !isRoot() {
		return errors.New("reset needs root: run sudo vakhter reset")
	}
	if err := checkWith(*with); err != nil {
		return err
	}
	st, err := ask[control.Status](ctx, c, f, "status", nil)
	if err != nil {
		return err
	}
	u := c.newUpgrader()
	_, upgrades, err := upgrade.ReadSettings(u.Dir)
	if err != nil {
		return err
	}
	if upgrades {
		unlock, err := upgrade.Lock(ctx, u.Dir)
		if err != nil {
			return err
		}
		defer unlock()
	}
	if st.Roster != nil || st.Passkeys > 0 || st.Devices > 0 {
		if r := st.Roster; r != nil {
			fmt.Fprintf(c.errOut, "These can approve on this gateway now: %s.\n", strings.Join(appNames(r), ", "))
		} else {
			fmt.Fprintf(c.errOut, "%d passkey(s) can approve on this gateway now, from %d device(s).\n", st.Passkeys, st.Devices)
		}
		fmt.Fprint(c.errOut, "After the reset nobody can, until you add one again in the next step. The policy and the loaded secrets stay.\nReset? [y/N] ")
		if !c.saysYes() {
			return errors.New("nothing changed")
		}
	}
	// First: a lost phone must not sign a release, whatever fails after this, and
	// also when the gateway says that nobody can approve.
	if err := u.ForgetRoster(); err != nil {
		return err
	}
	if st.Roster != nil || st.Passkeys > 0 || st.Devices > 0 {
		gone, err := ask[control.ResetResult](ctx, c, f, "reset", nil)
		if err != nil {
			return err
		}
		for _, l := range []struct {
			what  string
			names []string
		}{{"apps", gone.Apps}, {"passkeys", gone.Passkeys}, {"approver devices", gone.Devices}} {
			if len(l.names) > 0 {
				fmt.Fprintf(c.out, "removed the %s: %s\n", l.what, strings.Join(l.names, ", "))
			}
		}
		if st, err = ask[control.Status](ctx, c, f, "status", nil); err != nil {
			return err
		}
	}
	if err := c.addFirstApprover(ctx, f, st, *with, *name); err != nil {
		return fmt.Errorf("nobody can approve here yet: %w; run sudo vakhter reset again", err)
	}
	if !upgrades {
		return nil
	}
	return c.trustRoster(u)
}

func checkWith(with string) error {
	if with != "" && with != withApp && with != withPasskey {
		return fmt.Errorf("--with is %s or %s, not %q", withApp, withPasskey, with)
	}
	return nil
}

// needApprover makes sure that somebody can approve on this gateway. It changes
// nothing when somebody can.
func (c *cli) needApprover(ctx context.Context, f socketFlags, st control.Status, with, name string) error {
	switch {
	case st.Roster != nil && !st.Roster.Listed:
		return errors.New("this gateway is not on its own roster any more, so no app can approve here: run sudo vakhter reset")
	case st.Roster != nil && with == withPasskey, st.Roster == nil && st.Passkeys > 0 && with == withApp:
		return errors.New("this gateway approves in the other way already: run sudo vakhter reset --with " + with)
	case st.Roster != nil:
		c.done(true, "the vakhter app can approve: "+strings.Join(appNames(st.Roster), ", "))
		return nil
	case st.Passkeys > 0:
		c.done(true, fmt.Sprintf("%d passkey(s) enrolled", st.Passkeys))
		if st.Devices == 0 {
			fmt.Fprintln(c.out, "No approver device yet, so no passkey can approve: run vakhter proof device add --name NAME on each device that approves.")
		}
		return nil
	}
	return c.addFirstApprover(ctx, f, st, with, name)
}

// addFirstApprover pairs with the app or enrolls a passkey, as the person says.
func (c *cli) addFirstApprover(ctx context.Context, f socketFlags, st control.Status, with, name string) error {
	if with == "" {
		fmt.Fprint(c.errOut, "How do you want to approve on this gateway?\n  1  with the vakhter app on your iPhone or iPad\n  2  with a passkey, on a web page\nType 1 or 2: ")
		switch c.readLine() {
		case "1":
			with = withApp
		case "2":
			with = withPasskey
		default:
			return errors.New("type 1 for the app or 2 for a passkey")
		}
	}
	if with == withApp {
		if err := c.pair(ctx, f); err != nil {
			return err
		}
		c.done(false, "paired with the vakhter app")
		return nil
	}
	if st.PasskeyAddress != st.Name {
		fmt.Fprintf(c.out, "No passkey can sign here. If another gateway of %s has one, stop here and run vakhter proof export there and sudo vakhter proof import here: then one passkey signs on both.\n", st.PasskeyAddress)
	}
	if err := c.enrollPasskey(ctx, f, name); err != nil {
		return err
	}
	c.done(false, "passkey enrolled")
	return nil
}

func appNames(r *control.RosterStatus) []string {
	var names []string
	for _, a := range r.Approvers {
		names = append(names, a.Name)
	}
	return names
}

func (c *cli) saysYes() bool {
	a := strings.ToLower(c.readLine())
	return a == "y" || a == "yes"
}

// readLine reads one line and nothing after it: the next question, or a program
// that setup starts, reads on from the same input.
func (c *cli) readLine() string {
	var line []byte
	for b := make([]byte, 1); ; {
		n, err := c.in.Read(b)
		if n == 1 && b[0] != '\n' {
			line = append(line, b[0])
		}
		if n == 1 && b[0] == '\n' || err != nil {
			return strings.TrimSpace(string(line))
		}
	}
}
