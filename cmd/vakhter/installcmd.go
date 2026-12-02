package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"

	"github.com/glebglazov/vakhter/internal/install"
)

// system is the machine the install changes. A test puts a fake here.
var system install.System = install.MacOS{}

// owner is the account that ran sudo. Only root's own environment says it, and
// install is root's command, so SUDO_UID is as trusted as the sudo that set it.
func owner() (uid int, home string, err error) {
	uid, err = strconv.Atoi(os.Getenv("SUDO_UID"))
	if err != nil || uid <= 0 {
		return 0, "", errors.New("run it with sudo from the owner's account: SUDO_UID is not set")
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return 0, "", err
	}
	return uid, u.HomeDir, nil
}

func (c *cli) install(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	name := fs.String("approve-name", "", "tailnet name of the approval page")
	addr := fs.String("approve-addr", "", "tailnet ip:port the approval page listens on")
	from := fs.String("approve-from", "", "tailnet IPs that may post to the approval page, comma separated")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("install needs root: run it with sudo")
	}
	uid, home, err := owner()
	if err != nil {
		return err
	}
	self, err := selfPath()
	if err != nil {
		return err
	}
	opts := install.Options{Owner: uid, OwnerHome: home, SelfBinary: self, ApproveName: *name, ApproveAddr: *addr}
	if *from != "" {
		opts.ApproveFrom = strings.Split(*from, ",")
	}
	next, err := install.Install(system, install.DefaultLayout(), opts)
	if err != nil {
		return err
	}
	for _, line := range next {
		fmt.Fprintln(c.out, line)
	}
	return nil
}

func (c *cli) uninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "also delete the state, the system user and its data")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("uninstall needs root: run it with sudo")
	}
	if err := install.Uninstall(system, install.DefaultLayout(), *purge); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "uninstalled")
	return nil
}
