package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"

	"github.com/glebglazov/vakhter/internal/install"
)

// What the root commands change and ask. A test puts fakes and a temp layout here.
var (
	system, agents                   = install.Real(runtime.GOOS) // agents is nil where the system has no LaunchAgents
	tailscale      install.Tailscale = install.TailscaleCLI{}
	layout                           = install.DefaultLayout()
	isRoot                           = func() bool { return os.Geteuid() == 0 }
	// proxyAddr is where serve listens and where run, aws and ssh-agent send
	// the calls, unless a flag names another address.
	proxyAddr = install.ProxyAddr
)

func (c *cli) uninstall(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "also delete the state, the system user and its data")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !isRoot() {
		return errors.New("uninstall needs root: run it with sudo")
	}
	_, done, err := c.takeOver(ctx, true)
	if err != nil {
		return err
	}
	defer done()
	if err := install.Uninstall(system, agents, layout, *purge); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "uninstalled")
	return nil
}

// renewCert gets the certificate of the approval page again. The daily job of
// the renewal job runs it as root, and the owner may run it with sudo.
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
