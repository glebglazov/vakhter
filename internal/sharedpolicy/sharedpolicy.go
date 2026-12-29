// Package sharedpolicy is the chain of policy versions that an app signed for
// every gateway of the owner. Each version names the one before it, so a
// gateway sees when it missed one, and it checks each version by itself.
package sharedpolicy

import (
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/chain"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/roster"
)

// Body is what an app signs: the files, by their hash, and where they go in the
// chain.
type Body struct {
	Version uint64 `json:"version"`
	// Prev names the version before; none for the first one, two after a split.
	Prev  []approval.Hash  `json:"prev,omitempty"`
	Files policy.FilesHash `json:"files"`
}

// Version is one signed version whose body is well formed. That says nothing
// about its signer.
type Version struct {
	Body
	Signed approval.Signed
	Hash   approval.Hash
}

// Link puts the version in its chain.
func (v Version) Link() chain.Link {
	return chain.Link{Number: v.Version, Prev: v.Prev, Signed: v.Signed, Hash: v.Hash}
}

// Read opens the body of a policy approval.
func Read(s approval.Signed) (Version, error) {
	v := Version{Signed: s, Hash: s.Hash()}
	if err := s.Read(approval.KindPolicy, &v.Body); err != nil {
		return Version{}, err
	}
	if err := v.Link().Check(v.Body); err != nil {
		return Version{}, err
	}
	return v, nil
}

// Counts says whether the signature of v is one that a gateway with r trusts:
// an approver on r made it, or r names v.
func (v Version) Counts(r roster.Roster) error {
	if v.Hash == r.Policy {
		return nil
	}
	who, ok := r.Approver(v.Signed.By)
	if !ok {
		return fmt.Errorf("policy version %d: its signer is not an approver on the roster", v.Version)
	}
	if err := v.Signed.Check(who.Approve); err != nil {
		return fmt.Errorf("policy version %d: %w", v.Version, err)
	}
	return nil
}

// Chain is the newest version, which is the last one, and the versions that led
// to it, each one after those that it names. All that a version names is there.
type Chain []Version

// Open reads a chain that was taken before, for example from disk.
func Open(signed []approval.Signed) (Chain, error) {
	c := make(Chain, len(signed))
	for i, s := range signed {
		v, err := Read(s)
		if err != nil {
			return nil, err
		}
		c[i] = v
	}
	return c, nil
}

func (c Chain) links() chain.Chain[Version] { return chain.Chain[Version](c) }

// Newest is the version that counts; false when there is none yet.
func (c Chain) Newest() (Version, bool) { return c.links().Newest() }

// Signed is what goes to another gateway or an app.
func (c Chain) Signed() []approval.Signed { return c.links().Signed() }

// Knows says whether the chain has the version h.
func (c Chain) Knows(h approval.Hash) bool { return c.links().Knows(h) }

// ErrSplit is a newest version that does not come after the one that is here.
var ErrSplit = chain.ErrSplit

// Take gives the chain with the last of offered as its newest version, as
// chain.Take does. The newest one counts when an approver on r signed it, or
// when r names it: r then says that it is good, though its signer has left.
func (c Chain) Take(offered []approval.Signed, r roster.Roster) (next Chain, took bool, err error) {
	if len(offered) == 0 {
		return nil, false, errors.New("a policy with no version")
	}
	all, err := Open(offered)
	if err != nil {
		return nil, false, err
	}
	links, took, err := c.links().Take(all, func(v Version) error { return v.Counts(r) })
	if err != nil {
		return nil, false, err
	}
	next = Chain(links)
	// With no version here, the chain must hold the version that the roster
	// names: an older one could come from somebody who hides the newest.
	if len(c) == 0 && r.Policy != (approval.Hash{}) && !next.Knows(r.Policy) {
		newest, _ := next.Newest()
		return nil, false, fmt.Errorf("policy version %d came without the version that the roster names", newest.Version)
	}
	return next, took, nil
}

// Limits of the files of one version. They travel in messages between gateways
// and to the apps, and an app must show every byte of them.
const (
	maxFiles = 1 << 20 // bytes, all files together
	maxPath  = 200
)

// CheckFiles refuses files that an app cannot show as they are: a name with
// anything but plain ASCII, or text that is not UTF-8.
func CheckFiles(files map[string][]byte) error {
	if len(files) == 0 {
		return errors.New("the policy has no file")
	}
	total := 0
	for path, data := range files {
		total += len(data)
		if path == "" || len(path) > maxPath {
			return fmt.Errorf("the name of the policy file %.40q is empty or too long", path)
		}
		for _, c := range []byte(path) {
			if c < ' ' || c > '~' {
				return fmt.Errorf("the name of the policy file %q may have only plain letters, digits, spaces and signs", path)
			}
		}
		if !utf8.Valid(data) {
			return fmt.Errorf("the policy file %s is not UTF-8 text", path)
		}
	}
	if total > maxFiles {
		return fmt.Errorf("the policy files have %d bytes together, and the limit is %d", total, maxFiles)
	}
	return nil
}
