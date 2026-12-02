package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/glebglazov/vakhter/internal/gatewayca"
)

// keychain is where the gateway CA is trusted. Go programs on macOS read
// trust only from the keychain, not from SSL_CERT_FILE.
type keychain interface {
	Trust(certPath string) error
	Remove(sha1 string) error
}

// loginKeychain runs security(1) on the login keychain. macOS asks the user
// for a password or Touch ID before it trusts a root.
type loginKeychain struct{}

func (loginKeychain) path() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Keychains", "login.keychain-db")
}

func (k loginKeychain) Trust(certPath string) error {
	return runSecurity("add-trusted-cert", "-r", "trustRoot", "-k", k.path(), certPath)
}

func (k loginKeychain) Remove(sha1 string) error {
	return runSecurity("delete-certificate", "-Z", sha1, k.path())
}

func runSecurity(args ...string) error {
	cmd := exec.Command("security", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("security %s: %w", args[0], err)
	}
	return nil
}

var userKeychain keychain = loginKeychain{}

// renewCA makes a new gateway CA for the hosts of the policy, trusts it, and
// removes the old one from the keychain. A running serve uses the new CA from
// its next reload, so no restart is needed.
func renewCA(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("ca renew", flag.ContinueOnError)
	home := homeFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *home == "" {
		return errors.New("no home: pass --home")
	}
	pol, err := loadPolicy(*home)
	if err != nil {
		return err
	}
	old, renewed, err := gatewayca.Renew(*home, *home, pol.Hosts())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "new gateway CA (SHA-1 %s): %s\n", renewed.SHA1(), renewed.CertPath())
	if err := userKeychain.Trust(renewed.CertPath()); err != nil {
		return fmt.Errorf("%w; trust %s by hand", err, renewed.CertPath())
	}
	fmt.Fprintln(stdout, "trusted in the login keychain")
	if old == nil {
		return nil
	}
	fmt.Fprintf(stdout, "old CA kept in %s\n", filepath.Join(*home, "old-ca", old.SHA1()))
	if err := userKeychain.Remove(old.SHA1()); err != nil {
		fmt.Fprintf(stdout, "the old CA is not removed from the keychain (%v); remove it with: security delete-certificate -Z %s\n", err, old.SHA1())
		return nil
	}
	fmt.Fprintln(stdout, "old CA removed from the keychain")
	return nil
}
