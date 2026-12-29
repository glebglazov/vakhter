// Package roster is the signed list of the approvers and the gateways of one
// owner. Every gateway keeps a full copy and checks each new version by
// itself, so no gateway has to trust the one that sent it.
package roster

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
)

// ApproverKind says what an approver may sign. The owner chooses it when the
// phone scans the new app.
type ApproverKind string

const (
	Phone ApproverKind = "phone" // an iPhone or iPad: also changes the roster
	Mac   ApproverKind = "mac"   // approves requests and the policy only
)

// Approver is one vakhter app on one device.
type Approver struct {
	Name    string             `json:"name"`
	Kind    ApproverKind       `json:"kind"`
	Approve approval.PublicKey `json:"approve"` // needs a face or a finger each time
	Read    approval.PublicKey `json:"read"`    // needs none: it only proves which app asks to read
}

// Gateway is one tool gateway of the owner.
type Gateway struct {
	Name string               `json:"name"`
	Key  gatewaykey.PublicKey `json:"key"`
}

// Roster is one version of the list. First and Accept are the only ways to a
// Roster that a gateway may trust.
type Roster struct {
	Version uint64 `json:"version"`
	// Prev names the version before, so a gateway sees when it missed one. It
	// has two after a split, when two phones signed at the same time.
	Prev []approval.Hash `json:"prev,omitempty"`
	// Policy is the newest policy that the signer knew. It stays good after
	// its own signer leaves the roster. Zero when there was none.
	Policy    approval.Hash `json:"policy,omitzero"`
	Approvers []Approver    `json:"approvers"`
	Gateways  []Gateway     `json:"gateways"`

	hash approval.Hash
}

// Hash names this version. The Prev of the next one holds it.
func (r Roster) Hash() approval.Hash { return r.hash }

// Approver gives the approver with this approve key.
func (r Roster) Approver(id approval.KeyID) (Approver, bool) {
	i := slices.IndexFunc(r.Approvers, func(a Approver) bool { return a.Approve.ID() == id })
	if i < 0 {
		return Approver{}, false
	}
	return r.Approvers[i], true
}

// Reader gives the approver with this read key.
func (r Roster) Reader(id approval.KeyID) (Approver, bool) {
	i := slices.IndexFunc(r.Approvers, func(a Approver) bool { return a.Read.ID() == id })
	if i < 0 {
		return Approver{}, false
	}
	return r.Approvers[i], true
}

// Lists says whether the roster has a gateway with this name and this key.
func (r Roster) Lists(name string, key gatewaykey.PublicKey) bool {
	return slices.ContainsFunc(r.Gateways, func(g Gateway) bool { return g.Name == name && g.Key.Equal(key) })
}

// File is how a gateway, and the upgrader of its computer, keep every version.
type File struct {
	Versions []approval.Signed `json:"versions"`
}

// Open reads all versions of a roster, the first one first, and gives the
// newest. As with First, the signatures do not say whose roster it is.
func Open(versions []approval.Signed) (Roster, error) {
	if len(versions) == 0 {
		return Roster{}, errors.New("a roster with no version")
	}
	r, err := First(versions[0])
	for _, s := range versions[1:] {
		if err != nil {
			break
		}
		r, err = r.Accept(s)
	}
	if err != nil {
		return Roster{}, err
	}
	return r, nil
}

// First reads version 1, which a phone on it signed. The signature proves only
// that this phone made it, and not that it is the phone of the owner: anybody
// can make a version 1. So the caller must have the owner confirm its hash.
func First(s approval.Signed) (Roster, error) {
	r, err := read(s)
	if err != nil {
		return Roster{}, err
	}
	if r.Version != 1 {
		return Roster{}, fmt.Errorf("roster version %d cannot be the first one", r.Version)
	}
	if err := r.signedByPhone(s); err != nil {
		return Roster{}, err
	}
	return r, nil
}

// Accept gives the version after r. A phone of r must have signed it: a phone
// that only the new version lists cannot let itself in.
func (r Roster) Accept(s approval.Signed) (Roster, error) {
	if r.Version == 0 {
		return Roster{}, errors.New("there is no roster yet")
	}
	if err := r.signedByPhone(s); err != nil {
		return Roster{}, err
	}
	next, err := read(s)
	if err != nil {
		return Roster{}, err
	}
	if !slices.Contains(next.Prev, r.hash) {
		return Roster{}, fmt.Errorf("roster version %d does not come after version %d of this gateway", next.Version, r.Version)
	}
	// After a split, the other side can be further on, so a gap is right there.
	if next.Version <= r.Version || len(next.Prev) == 1 && next.Version != r.Version+1 {
		return Roster{}, fmt.Errorf("roster version %d has the wrong number after version %d", next.Version, r.Version)
	}
	return next, nil
}

func (r Roster) signedByPhone(s approval.Signed) error {
	a, ok := r.Approver(s.By)
	switch {
	case !ok:
		return errors.New("the signer of the roster is not an approver")
	case a.Kind != Phone:
		return fmt.Errorf("%s may not change the roster: only an iPhone or iPad may", a.Name)
	}
	return s.Check(a.Approve)
}

func read(s approval.Signed) (Roster, error) {
	var r Roster
	if err := s.Read(approval.KindRoster, &r); err != nil {
		return Roster{}, err
	}
	if err := r.valid(); err != nil {
		return Roster{}, fmt.Errorf("roster version %d: %w", r.Version, err)
	}
	r.hash = s.Hash()
	return r, nil
}

// gatewayName is one label of a DNS name: the name goes into the address that
// other gateways call.
var gatewayName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

const approverNameLimit = 64 // bytes

func (r Roster) valid() error {
	switch {
	case r.Version == 0:
		return errors.New("versions start at 1")
	case r.Version == 1 && len(r.Prev) != 0:
		return errors.New("version 1 has no version before it")
	case r.Version > 1 && len(r.Prev) != 1 && len(r.Prev) != 2:
		return errors.New("it must name one version before it, or two after a split")
	case len(r.Prev) == 2 && r.Prev[0] == r.Prev[1]:
		return errors.New("it names the same version before it twice")
	}
	names, keys := map[string]bool{}, map[approval.PublicKey]bool{}
	phones := 0
	for _, a := range r.Approvers {
		switch {
		case !shownName(a.Name):
			return fmt.Errorf("%q is not a name for an approver", a.Name)
		case names[a.Name]:
			return fmt.Errorf("two approvers have the name %q", a.Name)
		case a.Kind != Phone && a.Kind != Mac:
			return fmt.Errorf("%s has the unknown kind %q", a.Name, a.Kind)
		case a.Approve.IsZero() || a.Read.IsZero():
			return fmt.Errorf("%s has no approve key or no read key", a.Name)
		// The read key works with no face or finger, so it must never be an
		// approve key too.
		case a.Approve == a.Read || keys[a.Approve] || keys[a.Read]:
			return fmt.Errorf("a key of %s is on the roster twice", a.Name)
		}
		names[a.Name], keys[a.Approve], keys[a.Read] = true, true, true
		if a.Kind == Phone {
			phones++
		}
	}
	if phones == 0 {
		return errors.New("it has no iPhone or iPad, so nobody could change it again")
	}
	for i, g := range r.Gateways {
		if !gatewayName.MatchString(g.Name) {
			return fmt.Errorf("%q is not a gateway name", g.Name)
		}
		if g.Key.String() == "" {
			return fmt.Errorf("gateway %s has no key", g.Name)
		}
		for _, o := range r.Gateways[:i] {
			if o.Name == g.Name || o.Key.Equal(g.Key) {
				return fmt.Errorf("gateways %s and %s have the same name or key", o.Name, g.Name)
			}
		}
	}
	return nil
}

// shownName is a name that a person can read as it is: no control character,
// and none that hides or turns the text around it.
func shownName(s string) bool {
	if s == "" || len(s) > approverNameLimit || !utf8.ValidString(s) || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	for _, c := range s {
		if !unicode.IsPrint(c) {
			return false
		}
	}
	return true
}
