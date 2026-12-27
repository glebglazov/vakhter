// Package sharedpolicy is the chain of policy versions that an app signed for
// every gateway of the owner. Each version names the one before it, so a
// gateway sees when it missed one, and it checks each version by itself.
package sharedpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/glebglazov/vakhter/internal/approval"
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

// Nobody can use up the numbers: a first version starts below maxFirst, and each
// later one is one higher than those that it names, which must be there.
const (
	maxFirst = 1_000_000_000
	maxSig   = 80 // bytes: a P-256 signature in DER has 72 at most
)

// Read opens the body of a policy approval.
func Read(s approval.Signed) (Version, error) {
	v := Version{Signed: s, Hash: s.Hash()}
	if err := s.Read(approval.KindPolicy, &v.Body); err != nil {
		return Version{}, err
	}
	// A body has only a number and hashes, so an app writes it in one way but
	// for the order of the fields. Go and Swift both refuse all others, for
	// what one of them takes and the other refuses would stop each later version.
	again, err := json.Marshal(v.Body)
	if err != nil {
		return Version{}, err
	}
	if !sameBytes(s.Body, again) {
		return Version{}, errors.New("the body of a policy approval is not in the form that the app writes")
	}
	switch {
	case v.Version == 0:
		return Version{}, errors.New("policy versions start at 1")
	case len(v.Prev) == 0 && v.Version > maxFirst:
		return Version{}, fmt.Errorf("the number %d is too high for a first policy version", v.Version)
	case len(s.Sig) > maxSig:
		return Version{}, fmt.Errorf("the signature of policy version %d is too long", v.Version)
	case len(v.Prev) > 2:
		return Version{}, fmt.Errorf("policy version %d names more than two versions before it", v.Version)
	case len(v.Prev) == 2 && v.Prev[0] == v.Prev[1]:
		return Version{}, fmt.Errorf("policy version %d names the same version before it twice", v.Version)
	}
	return v, nil
}

func sameBytes(a, b []byte) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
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

// Newest is the version that counts; false when there is none yet.
func (c Chain) Newest() (Version, bool) {
	if len(c) == 0 {
		return Version{}, false
	}
	return c[len(c)-1], true
}

// Signed is what goes to another gateway or an app.
func (c Chain) Signed() []approval.Signed {
	out := make([]approval.Signed, len(c))
	for i, v := range c {
		out[i] = v.Signed
	}
	return out
}

// Knows says whether the chain has the version h.
func (c Chain) Knows(h approval.Hash) bool {
	return slices.ContainsFunc(c, func(v Version) bool { return v.Hash == h })
}

// ErrSplit is a newest version that does not come after the one that is here.
var ErrSplit = errors.New("it does not come after the version here")

// Take gives the chain with the last of offered as its newest version. The
// versions before it in offered are those that the receiver may have missed.
//
// Only the newest one needs a signer that counts, for it names the ones before
// it by their hashes, and its signer had them. It counts when an approver on r
// signed it, or when r names it: r then says that it is good, though its
// signer has left. took is false when the chain has the version already.
func (c Chain) Take(offered []approval.Signed, r roster.Roster) (next Chain, took bool, err error) {
	if len(offered) == 0 {
		return nil, false, errors.New("a policy with no version")
	}
	all, err := Open(offered)
	if err != nil {
		return nil, false, err
	}
	newest := all[len(all)-1]
	if c.Knows(newest.Hash) {
		return c, false, nil
	}
	if err := newest.Counts(r); err != nil {
		return nil, false, err
	}

	byHash := map[approval.Hash]Version{}
	for _, v := range append(slices.Clone(c), all...) {
		byHash[v.Hash] = v
	}
	here, have := c.Newest()
	// With no version here, a chain counts from its first version on, and it
	// must hold the version that the roster names: an older one could come from
	// somebody who hides the newest.
	comesAfter, named, whole := false, have || r.Policy == (approval.Hash{}), true
	next = slices.Clone(c)
	seen := map[approval.Hash]bool{newest.Hash: true}
	for walk := []Version{newest}; len(walk) > 0; walk = walk[1:] {
		v := walk[0]
		next = append(next, v)
		named = named || v.Hash == r.Policy
		if len(v.Prev) == 0 && !have {
			comesAfter = true
		}
		highest := uint64(0)
		for _, p := range v.Prev {
			before, ok := byHash[p]
			if !ok {
				whole = false
				continue
			}
			highest = max(highest, before.Version)
			if have && p == here.Hash {
				comesAfter = true
			}
			if !seen[p] && !c.Knows(p) {
				seen[p] = true
				walk = append(walk, before)
			}
		}
		if whole && len(v.Prev) > 0 && v.Version != highest+1 {
			return nil, false, fmt.Errorf("policy version %d has the wrong number after version %d", v.Version, highest)
		}
	}
	switch {
	case !comesAfter && have:
		return nil, false, fmt.Errorf("policy version %d, and version %d is here: %w", newest.Version, here.Version, ErrSplit)
	case !comesAfter || !whole:
		return nil, false, fmt.Errorf("policy version %d came without the versions before it", newest.Version)
	case !named:
		return nil, false, fmt.Errorf("policy version %d came without the version that the roster names", newest.Version)
	}
	// A version has a higher number than those that it names.
	added := next[len(c):]
	slices.SortStableFunc(added, func(a, b Version) int {
		switch {
		case a.Hash == newest.Hash:
			return 1
		case b.Hash == newest.Hash:
			return -1
		case a.Version < b.Version:
			return -1
		case a.Version > b.Version:
			return 1
		}
		return 0
	})
	return next, true, nil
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
