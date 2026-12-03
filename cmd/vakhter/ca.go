package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// keychain is where the gateway CA is trusted. Go programs on macOS read
// trust only from the keychain, not from SSL_CERT_FILE.
type keychain interface {
	Trust(certPath string) error
	Remove(sha1 string) error
	// Verify says whether the user's keychain trusts the certificate. The
	// trust lives in the user's login keychain, so root checks it as the owner.
	Verify(certPath string) error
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

func (k loginKeychain) Verify(certPath string) error {
	cmd := exec.Command("security", "verify-cert", "-c", certPath)
	if os.Geteuid() == 0 {
		// Under sudo the search list is root's, which never holds the user's trust.
		owner, err := sudoOwner()
		if err != nil {
			return err
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(owner.uid), Gid: uint32(owner.gid)}}
		cmd.Env = append(os.Environ(), "HOME="+owner.home)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("security verify-cert: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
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
