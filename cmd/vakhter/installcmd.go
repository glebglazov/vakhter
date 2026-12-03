package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"strconv"

	"github.com/glebglazov/vakhter/internal/install"
)

// What the root commands change and ask. A test puts fakes and a temp layout here.
var (
	system    install.System    = install.MacOS{}
	tailscale install.Tailscale = install.TailscaleCLI{}
	layout                      = install.DefaultLayout()
	isRoot                      = func() bool { return os.Geteuid() == 0 }
)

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
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !isRoot() {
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
	next, err := install.Install(system, layout, opts)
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
	if !isRoot() {
		return errors.New("uninstall needs root: run it with sudo")
	}
	if err := install.Uninstall(system, layout, *purge); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "uninstalled")
	return nil
}

// renewCert gets the certificate of the approval page again. The daily job of
// the renewal plist runs it as root, and the owner may run it with sudo.
func (c *cli) renewCert(args []string) error {
	fs := flag.NewFlagSet("cert renew", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !isRoot() {
		return errors.New("cert renew needs root: run it with sudo")
	}
	tn, err := install.RenewCert(system, tailscale, layout)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "the certificate of %s is current\n", tn.Name)
	return nil
}
