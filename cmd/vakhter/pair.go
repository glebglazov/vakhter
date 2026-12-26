package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/glebglazov/vakhter/internal/control"
)

// pair puts this gateway on the roster of the owner. The app shows the digits,
// and this command never does: an agent that reads the terminal would then
// have them too.
func (c *cli) pair(ctx context.Context, args []string) error {
	fs, f := newFlags("pair")
	replace := fs.Bool("replace", false, "throw away the roster of this gateway: for when every iPhone and iPad on it is lost")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) > 0 {
		return errors.New("vakhter pair takes no names")
	}
	_, err := control.Call[control.PairOffer](ctx, *f.socket, "pair.start", control.PairArgs{Replace: *replace}, func(ch control.Challenge) error {
		if ch.Invite == nil {
			return errors.New("the gateway sent no invite")
		}
		fmt.Fprintln(c.errOut, "In the vakhter app on your iPhone or iPad, add a computer and scan this code:")
		if code, err := terminalQR(ch.Invite.Code); err == nil {
			fmt.Fprint(c.errOut, code)
		}
		fmt.Fprintf(c.errOut, "With no camera, type this in the app:\n  computer  %s\n  code      %s\n", ch.Invite.Host, inGroups(ch.Invite.Secret))
		fmt.Fprintf(c.errOut, "Waiting for the app until %s ...\n", ch.Expires.Local().Format("15:04:05"))
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Fprint(c.errOut, "Type the 6 digits that the app shows. If it shows none, press Return: somebody else answered.\n> ")
	line, _ := bufio.NewReader(c.in).ReadString('\n')
	digits := strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, strings.TrimSpace(line))
	r, err := control.Call[control.RosterStatus](ctx, *f.socket, "pair.confirm", control.PairConfirmArgs{Digits: digits}, nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "paired. roster: %s\n", rosterLine(&r))
	return nil
}

// inGroups writes a code in groups of 4, as a person reads it.
func inGroups(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// rosterLine is the roster on one line, for pair, status and doctor.
func rosterLine(r *control.RosterStatus) string {
	if r == nil {
		return "none: no vakhter app can approve here (sudo vakhter pair adds one)"
	}
	var names []string
	for _, a := range r.Approvers {
		names = append(names, a.Name)
	}
	return fmt.Sprintf("version %d (%s), approvers: %s, gateways: %s", r.Version, r.Hash, strings.Join(names, ", "), strings.Join(r.Gateways, ", "))
}
