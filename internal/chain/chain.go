// Package chain is a list of signed versions that an app made for every gateway
// of the owner. Each version names the one before it, so a receiver sees when it
// missed one, and it checks each version by itself.
package chain

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/glebglazov/vakhter/internal/approval"
)

// Link is the part of a signed version that puts it in its chain.
type Link struct {
	Number uint64
	// Prev names the version before; none for the first one, two after a split.
	Prev   []approval.Hash
	Signed approval.Signed
	Hash   approval.Hash
}

func (l Link) String() string { return fmt.Sprintf("%s version %d", l.Signed.Kind, l.Number) }

// Nobody can use up the numbers: a first version starts below maxFirst, and each
// later one is one higher than those that it names, which must be there.
const (
	maxFirst = 1_000_000_000
	maxSig   = 80 // bytes: a P-256 signature in DER has 72 at most
)

// Check says whether the body that l was read from is well formed. That says
// nothing about its signer.
func (l Link) Check(body any) error {
	// A body has only a number and hashes, so an app writes it in one way but
	// for the order of the fields. Go and Swift both refuse all others, for
	// what one of them takes and the other refuses would stop each later version.
	again, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if !sameBytes(l.Signed.Body, again) {
		return fmt.Errorf("the body of a %s approval is not in the form that the app writes", l.Signed.Kind)
	}
	switch {
	case l.Number == 0:
		return fmt.Errorf("%s versions start at 1", l.Signed.Kind)
	case len(l.Prev) == 0 && l.Number > maxFirst:
		return fmt.Errorf("the number %d is too high for a first %s version", l.Number, l.Signed.Kind)
	case len(l.Signed.Sig) > maxSig:
		return fmt.Errorf("the signature of %v is too long", l)
	case len(l.Prev) > 2:
		return fmt.Errorf("%v names more than two versions before it", l)
	case len(l.Prev) == 2 && l.Prev[0] == l.Prev[1]:
		return fmt.Errorf("%v names the same version before it twice", l)
	}
	return nil
}

func sameBytes(a, b []byte) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// Linked is a version of one kind, such as a policy version.
type Linked interface{ Link() Link }

// Chain is the newest version, which is the last one, and the versions that led
// to it, each one after those that it names. All that a version names is there.
type Chain[V Linked] []V

// Newest is the version that counts; false when there is none yet.
func (c Chain[V]) Newest() (newest V, ok bool) {
	if len(c) == 0 {
		return newest, false
	}
	return c[len(c)-1], true
}

// Signed is what goes to another gateway or an app.
func (c Chain[V]) Signed() []approval.Signed {
	out := make([]approval.Signed, len(c))
	for i, v := range c {
		out[i] = v.Link().Signed
	}
	return out
}

// Knows says whether the chain has the version h.
func (c Chain[V]) Knows(h approval.Hash) bool {
	return slices.ContainsFunc(c, func(v V) bool { return v.Link().Hash == h })
}

// ErrSplit is a newest version that does not come after the one that is here.
var ErrSplit = errors.New("it does not come after the version here")

// Take gives the chain with the last of offered as its newest version. The
// versions before it in offered are those that the receiver may have missed.
//
// Only the newest one needs a signer that counts, for it names the ones before
// it by their hashes, and its signer had them. counts says whose signature is
// good. took is false when the chain has the version already.
func (c Chain[V]) Take(offered []V, counts func(V) error) (next Chain[V], took bool, err error) {
	if len(offered) == 0 {
		return nil, false, errors.New("no version was offered")
	}
	last := offered[len(offered)-1]
	newest := last.Link()
	if c.Knows(newest.Hash) {
		return c, false, nil
	}
	if err := counts(last); err != nil {
		return nil, false, err
	}

	byHash := map[approval.Hash]V{}
	for _, v := range append(slices.Clone(c), offered...) {
		byHash[v.Link().Hash] = v
	}
	var here Link
	have := len(c) > 0
	if have {
		here = c[len(c)-1].Link()
	}
	// With no version here, a chain counts from its first version on.
	comesAfter, whole := false, true
	next = slices.Clone(c)
	seen := map[approval.Hash]bool{newest.Hash: true}
	for walk := []V{last}; len(walk) > 0; walk = walk[1:] {
		v := walk[0].Link()
		next = append(next, walk[0])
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
			highest = max(highest, before.Link().Number)
			if have && p == here.Hash {
				comesAfter = true
			}
			if !seen[p] && !c.Knows(p) {
				seen[p] = true
				walk = append(walk, before)
			}
		}
		if whole && len(v.Prev) > 0 && v.Number != highest+1 {
			return nil, false, fmt.Errorf("%v has the wrong number after version %d", v, highest)
		}
	}
	switch {
	case !comesAfter && have:
		return nil, false, fmt.Errorf("%v, and version %d is here: %w", newest, here.Number, ErrSplit)
	case !comesAfter || !whole:
		return nil, false, fmt.Errorf("%v came without the versions before it", newest)
	}
	// A version has a higher number than those that it names.
	added := next[len(c):]
	slices.SortStableFunc(added, func(a, b V) int {
		x, y := a.Link(), b.Link()
		switch {
		case x.Hash == newest.Hash:
			return 1
		case y.Hash == newest.Hash:
			return -1
		case x.Number < y.Number:
			return -1
		case x.Number > y.Number:
			return 1
		}
		return 0
	})
	return next, true, nil
}
