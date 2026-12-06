// Package secrets owns the secrets of the tools, in memory.
package secrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Reference points at a secret in a 1Password account: op://vault/item/field.
// It has no account, so it needs its Source to name one place.
type Reference string

// ReadBy says who reads a secret source.
type ReadBy string

const (
	// ByGateway: the gateway reads the store itself, with the secret zero of
	// the source, so its secrets load again after each restart.
	ByGateway ReadBy = "gateway"
	// ByOwner: only the owner reads the store, with the owner's own session,
	// and sends the values to the gateway. The gateway holds no secret zero.
	ByOwner ReadBy = "owner"
)

// Source is one secret source: one account of one kind of store. Kind picks
// the Store that reads it. Account is how that store names the account; for
// 1Password it is the sign-in address, email or ID that `op --account` takes.
// The zero Source is op's default account; a policy that declares no source
// reads from it. ReadBy says who reads the store.
type Source struct {
	Name, Kind, Account string
	ReadBy              ReadBy
}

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

// NewSecret wraps a value that the gateway holds in memory.
func NewSecret(value string) Secret { return Secret{value: value} }

func (s Secret) Value() string                 { return s.value }
func (s Secret) String() string                { return "[secret]" }
func (s Secret) GoString() string              { return "[secret]" }
func (s Secret) Format(f fmt.State, verb rune) { fmt.Fprint(f, "[secret]") }

// Resolver turns a location into the secret value.
type Resolver func(ctx context.Context, at Location) (string, error)

// zeroName is the pattern of a source name. It is the policy's entry-name
// pattern: the policy package imports this one, so the pattern is copied here.
// It also keeps a name from leaving the folder of the zeros.
var zeroName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// ServiceAccounts is the resolver of a gateway that has no session of the
// owner. It reads each location with the Store of its source and the secret
// zero of that source: the file dir/<source name>. opHome is a folder for the
// store's own config. A source with no zero fails with the command that makes
// it. The zero's value never goes into an error.
func ServiceAccounts(dir, opHome string) Resolver {
	return func(ctx context.Context, at Location) (string, error) {
		name := at.Source.Name
		if !zeroName.MatchString(name) {
			return "", fmt.Errorf("source name %q is not valid, and a zero is kept for a named source only", name)
		}
		store, ok := StoreOf(at.Source.Kind)
		if !ok {
			return "", fmt.Errorf("source %s: no store reads the kind %q", name, at.Source.Kind)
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
		return store.ReadWithZero(ctx, at.Source, zero, opHome, at.Reference)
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

// ID names one secret of one tool. It prints as "github/agent". With a Part,
// it names another value that the gateway keeps for that secret, loaded and
// held as the secret is, and prints as "aws/tds/mfa" or "google/you/client_id".
type ID struct {
	Tool, Name string
	Part       Part
}

// Part names a value of a secret other than its main one. The empty Part is
// the main value: the one that a grant gives. Besides MFASeed, the `with:`
// values of a secret of an http tool are parts, named in the policy.
type Part string

// partName is the shape of a part name, as the policy checks it; it holds no '/'.
var partName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

// ValidPart says whether name can name a part of a secret.
func ValidPart(name string) bool { return partName.MatchString(name) }

// MFASeed is the TOTP seed of the virtual MFA device of an aws secret.
const MFASeed Part = "mfa"

func (id ID) String() string {
	if id.Part != "" {
		return id.Tool + "/" + id.Name + "/" + string(id.Part)
	}
	return id.Tool + "/" + id.Name
}

// With names the value p of the same secret.
func (id ID) With(p Part) ID {
	id.Part = p
	return id
}

// ParseID reads "tool/secret" or "tool/secret/part", the forms that String
// prints.
func ParseID(s string) (ID, error) {
	parts := strings.Split(s, "/")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" || len(parts) == 3 && !ValidPart(parts[2]) {
		return ID{}, fmt.Errorf("%q is not a secret: write tool/secret, for example github/work", s)
	}
	id := ID{Tool: parts[0], Name: parts[1]}
	if len(parts) == 3 {
		id.Part = Part(parts[2])
	}
	return id, nil
}

// MarshalText and UnmarshalText let an ID be a JSON map key, as in the policy
// that the control socket shows.
func (id ID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

func (id *ID) UnmarshalText(b []byte) (err error) {
	*id, err = ParseID(string(b))
	return err
}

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
