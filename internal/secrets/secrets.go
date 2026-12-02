// Package secrets owns the secrets of the tools, in memory.
package secrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Reference points at a secret in a 1Password account: op://vault/item/field.
// It has no account, so it needs its Source to name one place.
type Reference string

// Source is one secret source: one 1Password account, by the sign-in address,
// email or ID that `op --account` takes. The zero Source is op's default
// account; a policy that declares no source reads from it.
type Source struct{ Name, Account string }

// Location is where one secret is: a reference in a secret source.
type Location struct {
	Source    Source
	Reference Reference
}

// String is the reference, and the source's name when there is one. Both are
// pointers, not secrets, so an error may print them.
func (l Location) String() string {
	if l.Source.Name == "" {
		return string(l.Reference)
	}
	return string(l.Reference) + " in " + l.Source.Name
}

// Secret is the real token of a tool. It prints as [secret] so that a log
// line or an error cannot leak it.
type Secret struct{ value string }

func (s Secret) Value() string                 { return s.value }
func (s Secret) String() string                { return "[secret]" }
func (s Secret) GoString() string              { return "[secret]" }
func (s Secret) Format(f fmt.State, verb rune) { fmt.Fprint(f, "[secret]") }

// Resolver turns a location into the secret value.
type Resolver func(ctx context.Context, at Location) (string, error)

// OpCLI resolves a location with `op read`, and with `--account` when the
// source names an account. op uses OP_SERVICE_ACCOUNT_TOKEN from the
// environment when it is set. A failed read has op's stderr in its error: op
// prints the value only to stdout, and only when the read works.
func OpCLI(ctx context.Context, at Location) (string, error) {
	args := []string{"read", "--no-newline"}
	if at.Source.Account != "" {
		args = append(args, "--account", at.Source.Account)
	}
	cmd := exec.CommandContext(ctx, "op", append(args, string(at.Reference))...)
	cmd.Env = os.Environ()
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return "", fmt.Errorf("op read: %s", msg)
		}
		return "", fmt.Errorf("op read: %w", err)
	}
	return out.String(), nil
}

// zeroName is the pattern of a source name. It is the policy's entry-name
// pattern: the policy package imports this one, so the pattern is copied here.
// It also keeps a name from leaving the folder of the zeros.
var zeroName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// ServiceAccounts is the resolver of a gateway that has no 1Password session.
// It reads each location with `op read` and the secret zero of its source: the
// file dir/<source name>, given to op as OP_SERVICE_ACCOUNT_TOKEN. The child
// env is only PATH, HOME=opHome (op writes its config there) and that
// variable. --account is not passed: the token already names the account.
// A source with no zero fails with the command that makes it. The zero's
// value never goes into an error.
func ServiceAccounts(dir, opHome string) Resolver {
	return func(ctx context.Context, at Location) (string, error) {
		name := at.Source.Name
		if !zeroName.MatchString(name) {
			return "", fmt.Errorf("source name %q is not valid, and a zero is kept for a named source only", name)
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("source %s has no secret zero: run sudo vakhter source set %s", name, name)
		}
		if err != nil {
			return "", fmt.Errorf("source %s: its secret zero cannot be read: %w", name, errors.Unwrap(err))
		}
		zero := strings.TrimSpace(string(raw))
		if zero == "" {
			return "", fmt.Errorf("source %s has an empty secret zero: run sudo vakhter source set %s", name, name)
		}
		cmd := exec.CommandContext(ctx, "op", "read", "--no-newline", string(at.Reference))
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + opHome, "OP_SERVICE_ACCOUNT_TOKEN=" + zero}
		var out, stderr bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			// op may echo its token in a message, so the zero is cut out.
			msg := strings.ReplaceAll(strings.TrimSpace(stderr.String()), zero, "[secret]")
			if msg != "" {
				return "", fmt.Errorf("op read: %s", msg)
			}
			return "", errors.New("op read failed")
		}
		return out.String(), nil
	}
}

// WriteZero keeps the secret zero of the source name as dir/<name>, mode 0600.
// The file appears in one rename, so a reader sees the old zero or the new
// one, never half of one.
func WriteZero(dir, name string, value []byte) error {
	if !zeroName.MatchString(name) {
		return fmt.Errorf("source name %q is not valid", name)
	}
	if len(bytes.TrimSpace(value)) == 0 {
		return errors.New("the secret zero is empty")
	}
	tmp, err := os.CreateTemp(dir, ".zero-*") // CreateTemp makes mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no file is left after a failure; after the rename it is a no-op
	if _, err := tmp.Write(value); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}

// ID names one secret of one tool. It prints as "github/agent".
type ID struct{ Tool, Name string }

func (id ID) String() string { return id.Tool + "/" + id.Name }

// Vault holds each secret, by its ID.
type Vault map[ID]Secret

// Load resolves every location. It fails with each secret that did not
// resolve and the resolver's reason, never with a value.
func Load(ctx context.Context, locs map[ID]Location, resolve Resolver) (Vault, error) {
	v := Vault{}
	var failed []string
	for id, ref := range locs {
		val, err := resolve(ctx, ref)
		switch {
		case err != nil:
			failed = append(failed, fmt.Sprintf("%s (%s): %v", id, ref, err))
			continue
		case val == "":
			failed = append(failed, fmt.Sprintf("%s (%s): the value is empty", id, ref))
			continue
		}
		v[id] = Secret{value: val}
	}
	if len(failed) > 0 {
		sort.Strings(failed)
		return nil, fmt.Errorf("secrets did not resolve:\n  %s", strings.Join(failed, "\n  "))
	}
	return v, nil
}
