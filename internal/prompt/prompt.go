// Package prompt is the Touch ID prompt program and its protocol. The program
// is Swift (main.swift), because only a program in the owner's graphical
// session can show a Touch ID dialog, and only the Secure Enclave API of
// Apple can make its key. The gateway embeds the source, setup builds it with
// the Command Line Tools, signs it ad hoc with the hardened runtime, and pins
// its code hash. The gateway accepts it only when its code is that code.
package prompt

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed main.swift
var source []byte

// BuildOptions says how Build makes the program.
type BuildOptions struct {
	// Socket is the control socket that the program connects to. It is part of
	// the program's code, and so of its hash: nothing at run time can change it.
	Socket string
	// Test makes the test build: a software key, no dialog, and arguments that
	// the production build does not read. It never goes to a root-owned place.
	Test bool
}

// Build compiles the program into out and signs it ad hoc with the hardened
// runtime. It needs swiftc and codesign, which the Command Line Tools have.
func Build(ctx context.Context, out string, o BuildOptions) error {
	if strings.ContainsAny(o.Socket, "\"\\\n\r\x00") || o.Socket == "" || !filepath.IsAbs(o.Socket) {
		return fmt.Errorf("the socket path %q cannot go into the program", o.Socket)
	}
	dir, err := os.MkdirTemp("", "vakhter-prompt-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	config := fmt.Sprintf("let gatewaySocketPath = \"%s\"\n", o.Socket)
	if err := os.WriteFile(filepath.Join(dir, "main.swift"), source, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "config.swift"), []byte(config), 0o600); err != nil {
		return err
	}
	// The language mode is fixed, so that a newer compiler does not turn
	// the same source into another program.
	args := []string{"-swift-version", "5", "-O"}
	if o.Test {
		args = append(args, "-D", "VK_TEST")
	}
	args = append(args, "main.swift", "config.swift", "-o", out)
	swiftc := exec.CommandContext(ctx, "swiftc", args...)
	swiftc.Dir = dir
	if msg, err := swiftc.CombinedOutput(); err != nil {
		return fmt.Errorf("swiftc: %w: %s", err, strings.TrimSpace(string(msg)))
	}
	sign := exec.CommandContext(ctx, "codesign", "-s", "-", "--options", "runtime", "-f", out)
	if msg, err := sign.CombinedOutput(); err != nil {
		return errors.Join(fmt.Errorf("codesign: %w: %s", err, strings.TrimSpace(string(msg))), os.Remove(out))
	}
	return nil
}
