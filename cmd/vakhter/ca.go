package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

// keychain is where the gateway CA is trusted for this user. Go programs on
// macOS read trust only from the keychain, not from SSL_CERT_FILE. Go on Linux
// reads SSL_CERT_FILE, which vakhter run sets to a bundle that holds the CA,
// so there the trust is the bundle.
type keychain interface {
	// Where names the place of the trust, for a line that says it was set.
	Where() string
	// Fix is the command that makes the user trust the certificate by hand.
	Fix(certPath string) string
	Trust(certPath string) error
	Remove(sha1 string) error
	// Verify says whether the user's keychain trusts the certificate. The
	// trust lives in the user's login keychain, so root checks it as the owner.
	Verify(certPath string) error
}

// loginKeychain runs security(1) on the login keychain. macOS asks the user
// for a password or Touch ID before it trusts a root.
type loginKeychain struct{}

func (loginKeychain) Where() string { return "the login keychain" }

func (k loginKeychain) Fix(certPath string) string {
	return "security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db '" + certPath + "'"
}

func (k loginKeychain) Trust(certPath string) error {
	return runSecurity(func(keychain string) []string {
		return []string{"add-trusted-cert", "-r", "trustRoot", "-k", keychain, certPath}
	})
}

func (k loginKeychain) Remove(sha1 string) error {
	return runSecurity(func(keychain string) []string { return []string{"delete-certificate", "-Z", sha1, keychain} })
}

func (k loginKeychain) Verify(certPath string) error {
	cmd, err := securityCmd(func(string) []string { return []string{"verify-cert", "-c", certPath} })
	if err != nil {
		return err
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("security verify-cert: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runSecurity runs security(1) where the user sees its prompt.
func runSecurity(args func(keychain string) []string) error {
	cmd, err := securityCmd(args)
	if err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("security %s: %w", cmd.Args[1], err)
	}
	return nil
}

// securityCmd is security(1) as the user whose login keychain holds the
// trust, with the arguments that args gives for that keychain. Under sudo it
// is the account that ran sudo: root's keychain and search list never hold
// the user's trust, so setup trusts the CA for the user that it sets up.
func securityCmd(args func(keychain string) []string) (*exec.Cmd, error) {
	home, _ := os.UserHomeDir()
	cmd := exec.Command("security")
	if os.Geteuid() == 0 {
		owner, err := sudoOwner()
		if err != nil {
			return nil, err
		}
		home = owner.home
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(owner.uid), Gid: uint32(owner.gid)}}
		cmd.Env = append(withoutSudoEnv(os.Environ()), "HOME="+home)
	}
	cmd.Args = append(cmd.Args, args(filepath.Join(home, "Library", "Keychains", "login.keychain-db"))...)
	return cmd, nil
}

var userKeychain = newKeychain(runtime.GOOS)

func newKeychain(goos string) keychain {
	if goos == "linux" {
		return runBundle{}
	}
	return loginKeychain{}
}
