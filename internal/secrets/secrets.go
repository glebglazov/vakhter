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
// from the environment when it is set. Its stderr is dropped from the error:
// vakhter must not repeat what op prints about a value.
func OpCLI(ctx context.Context, ref Reference) (string, error) {
	cmd := exec.CommandContext(ctx, "op", "read", "--no-newline", string(ref))
	cmd.Env = os.Environ()
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("op read failed: %w", err)
	}
	return out.String(), nil
}

// Vault holds the secret of each tool, by tool name.
type Vault map[string]Secret

// Load resolves every reference, keyed by tool name. It fails with the names
// of the tools that did not resolve, never with a value.
func Load(ctx context.Context, refs map[string]Reference, resolve Resolver) (Vault, error) {
	v := Vault{}
	var failed []string
	for name, ref := range refs {
		val, err := resolve(ctx, ref)
		if err != nil || val == "" {
			failed = append(failed, name)
			continue
		}
		v[name] = Secret{value: val}
	}
	if len(failed) > 0 {
		sort.Strings(failed)
		return nil, fmt.Errorf("secrets did not resolve for tools: %s", strings.Join(failed, ", "))
	}
	return v, nil
}
