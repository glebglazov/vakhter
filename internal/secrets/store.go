package secrets

import (
	"context"
	"slices"
	"sort"
)

// Store is the adapter for one kind of secret source, for example 1Password.
// It knows the store's own reference format and how to read from it, so that
// the policy and the gateway deal in references and sources and never in a
// store's commands.
type Store interface {
	// CheckSource refuses a source that lacks what this store needs to find
	// its account, for example the account of a 1Password source.
	CheckSource(Source) error
	// CheckReference refuses a reference that is not in this store's format.
	CheckReference(Reference) error
	// ReadWithZero reads one reference in the gateway, with the secret zero
	// of the source and nothing else. home is a folder that the store may
	// write its own config to. An error never holds the secret zero.
	ReadWithZero(ctx context.Context, src Source, zero, home string, ref Reference) (string, error)
	// ReadAsOwner reads one reference in the owner's own program, with the
	// owner's own session of the store and no secret zero. Where the store's
	// app cannot sign the owner in, for example over SSH, the store signs in
	// with the owner's password and keeps the session in memory.
	ReadAsOwner(ctx context.Context, src Source, ref Reference) (string, error)
	// EndOwnerSessions ends each session that ReadAsOwner opened in this
	// process, so a session that the owner typed a password for does not
	// outlive the load on a machine that the owner trusts less.
	EndOwnerSessions(ctx context.Context)
}

// stores holds one Store for each kind that the policy may name.
var stores = map[string]Store{"1password": &onePassword{}}

// EndOwnerSessions ends the owner's sessions of every store.
func EndOwnerSessions(ctx context.Context) {
	for _, s := range stores {
		s.EndOwnerSessions(ctx)
	}
}

// StoreOf finds the store of a kind of secret source.
func StoreOf(kind string) (Store, bool) {
	s, ok := stores[kind]
	return s, ok
}

// MustStoreOf is StoreOf for a kind that the caller has checked.
func MustStoreOf(kind string) Store {
	s, ok := StoreOf(kind)
	if !ok {
		panic("secrets: no store for kind " + kind)
	}
	return s
}

// Kinds lists the kinds of secret source that have a store, sorted.
func Kinds() []string {
	kinds := make([]string, 0, len(stores))
	for k := range stores {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return kinds
}

// withoutEnv is env with each variable of the given names removed.
func withoutEnv(env []string, names ...string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		for _, n := range names {
			if len(kv) > len(n) && kv[:len(n)] == n && kv[len(n)] == '=' {
				return true
			}
		}
		return false
	})
}
