// Package secrets owns the secrets of the tools, in memory.
package secrets

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
)

// Reference points at a secret in the Gateway vault: op://vault/item/field.
type Reference string

// Secret is the real token of a tool. It prints as [secret] so that a log
// line or an error cannot leak it.
type Secret struct{ value string }

func (s Secret) Value() string                 { return s.value }
func (s Secret) String() string                { return "[secret]" }
func (s Secret) GoString() string              { return "[secret]" }
func (s Secret) Format(f fmt.State, verb rune) { fmt.Fprint(f, "[secret]") }

// Resolver turns a reference into the secret value.
type Resolver func(ctx context.Context, ref Reference) (string, error)

// OpCLI resolves a reference with `op read`. op uses OP_SERVICE_ACCOUNT_TOKEN
// from the environment when it is set. A failed read has op's stderr in its
// error: op prints the value only to stdout, and only when the read works.
func OpCLI(ctx context.Context, ref Reference) (string, error) {
	cmd := exec.CommandContext(ctx, "op", "read", "--no-newline", string(ref))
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

// ID names one secret of one tool. It prints as "github/agent".
type ID struct{ Tool, Name string }

func (id ID) String() string { return id.Tool + "/" + id.Name }

// Vault holds each secret, by its ID.
type Vault map[ID]Secret

// Load resolves every reference. It fails with each secret that did not
// resolve and the resolver's reason, never with a value.
func Load(ctx context.Context, refs map[ID]Reference, resolve Resolver) (Vault, error) {
	v := Vault{}
	var failed []string
	for id, ref := range refs {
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
