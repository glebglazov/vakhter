// Package release is the chain of vakhter releases that the owner signed on an
// iPhone or iPad for every computer. A release names its files by their hash, so
// it does not matter who brings the files or the signature.
package release

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/chain"
	"github.com/glebglazov/vakhter/internal/roster"
)

// Target is what a file is for: "darwin/arm64" or "linux/amd64" for the vakhter
// program of such a computer, or MacApp.
type Target string

// MacApp is the app for each Mac, as a zip with Vakhter.app in it.
const MacApp Target = "macapp"

type File struct {
	Hash approval.Hash `json:"hash"`
	Size int64         `json:"size"` // so a receiver knows when to stop
}

// Content is what a release brings. The app shows all of it.
type Content struct {
	Commit  string          `json:"commit"`
	Time    int64           `json:"time"`              // of the commit, in Unix seconds
	Changes []string        `json:"changes,omitempty"` // the subjects of the commits, the newest first
	Files   map[Target]File `json:"files"`
}

// MaxSize is the most bytes of one file; a vakhter program has about 20 MB.
const MaxSize = 64 << 20

// Limits of one release. A gateway keeps the files of two releases at most.
const (
	maxFiles   = 8
	maxChanges = 200
	maxChange  = 300 // bytes
)

var (
	commitForm = regexp.MustCompile(`^[0-9a-f]{40}$`)
	targetForm = regexp.MustCompile(`^[a-z0-9]{1,20}(/[a-z0-9]{1,20})?$`)
)

// Check refuses a content that an app cannot show whole, or that is too large.
func (c Content) Check() error {
	switch {
	case !commitForm.MatchString(c.Commit):
		return errors.New("the commit of a release is 40 hex digits")
	case c.Time <= 0:
		return errors.New("the release has no time")
	case len(c.Changes) > maxChanges:
		return fmt.Errorf("the release names %d changes, and the limit is %d", len(c.Changes), maxChanges)
	case len(c.Files) == 0 || len(c.Files) > maxFiles:
		return fmt.Errorf("a release has 1 to %d files, and this one has %d", maxFiles, len(c.Files))
	}
	for _, s := range c.Changes {
		if len(s) > maxChange || !utf8.ValidString(s) {
			return fmt.Errorf("the change %.40q is too long or not UTF-8 text", s)
		}
	}
	for t, f := range c.Files {
		if !targetForm.MatchString(string(t)) {
			return fmt.Errorf("%.40q is not a target of a release", string(t))
		}
		if f.Size <= 0 || f.Size > MaxSize {
			return fmt.Errorf("the file for %s has %d bytes, and the limit is %d", t, f.Size, MaxSize)
		}
	}
	return nil
}

// ShortChanges cuts a list of subjects to what Check takes. The last line then
// says how many are not there.
func ShortChanges(all []string) []string {
	out := make([]string, 0, min(len(all), maxChanges))
	for i, s := range all {
		if i == maxChanges-1 && len(all) > maxChanges {
			return append(out, fmt.Sprintf("and %d older changes", len(all)-i))
		}
		s = strings.ToValidUTF8(s, "?")
		if len(s) > maxChange {
			s = strings.ToValidUTF8(s[:maxChange-len("…")], "") + "…"
		}
		out = append(out, s)
	}
	return out
}

// Targets are the targets with a file, in their order in the hash.
func (c Content) Targets() []Target { return slices.Sorted(maps.Keys(c.Files)) }

// Hash is over each value with its length before it, in a fixed order, so Go and
// Swift need not write the same JSON.
func (c Content) Hash() approval.Hash {
	h := sha256.New()
	add := func(s string) {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(s))))
		h.Write([]byte(s))
	}
	number := func(n int64) { add(strconv.FormatInt(n, 10)) }
	add("vakhter release 1")
	add(c.Commit)
	number(c.Time)
	number(int64(len(c.Changes)))
	for _, s := range c.Changes {
		add(s)
	}
	number(int64(len(c.Files)))
	for _, t := range c.Targets() {
		add(string(t))
		add(c.Files[t].Hash.String())
		number(c.Files[t].Size)
	}
	return approval.Hash(h.Sum(nil))
}

// Code is what a person compares between the terminal and the iPhone: 16 hex
// digits, for somebody who tries 4 billion builds finds a false one with 8.
func (c Content) Code() string {
	h := c.Hash()
	return hex.EncodeToString(h[:8])
}

// Body is what the iPhone signs: the content, by its hash, and where it goes in
// the chain.
type Body struct {
	Number uint64 `json:"number"`
	// Prev names the release before; none for the first one, two after a split.
	Prev    []approval.Hash `json:"prev,omitempty"`
	Content approval.Hash   `json:"content"`
}

// Release is one signed release whose body is well formed. That says nothing
// about its signer.
type Release struct {
	Body
	Signed approval.Signed
	Hash   approval.Hash
}

// Link puts the release in its chain.
func (r Release) Link() chain.Link {
	return chain.Link{Number: r.Number, Prev: r.Prev, Signed: r.Signed, Hash: r.Hash}
}

// Read opens the body of a release approval.
func Read(s approval.Signed) (Release, error) {
	r := Release{Signed: s, Hash: s.Hash()}
	if err := s.Read(approval.KindRelease, &r.Body); err != nil {
		return Release{}, err
	}
	if err := r.Link().Check(r.Body); err != nil {
		return Release{}, err
	}
	return r, nil
}

// counts says whether an iPhone or iPad on the roster signed r. A Mac may not:
// an agent that runs there could then give each computer a program for root.
func (r Release) counts(on roster.Roster) error {
	who, ok := on.Approver(r.Signed.By)
	if !ok {
		return fmt.Errorf("release %d: its signer is not an approver on the roster", r.Number)
	}
	if who.Kind != roster.Phone {
		return fmt.Errorf("release %d: %s may not sign a release: only an iPhone or iPad may", r.Number, who.Name)
	}
	if err := r.Signed.Check(who.Approve); err != nil {
		return fmt.Errorf("release %d: %w", r.Number, err)
	}
	return nil
}

// Chain is the newest release, which is the last one, and those that led to it.
type Chain = chain.Chain[Release]

// Open reads a chain that was taken before, for example from disk.
func Open(signed []approval.Signed) (Chain, error) {
	c := make(Chain, len(signed))
	for i, s := range signed {
		r, err := Read(s)
		if err != nil {
			return nil, err
		}
		c[i] = r
	}
	return c, nil
}

// Bundle is what a gateway keeps and sends: every release, and the content of the
// newest one.
type Bundle struct {
	Releases []approval.Signed `json:"releases"`
	Content  Content           `json:"content"`
}

// Fits says whether content is what the newest release of c names.
func Fits(c Chain, content Content) error {
	if err := content.Check(); err != nil {
		return err
	}
	if r, _ := c.Newest(); r.Content != content.Hash() {
		return fmt.Errorf("the content is not that of release %d", r.Number)
	}
	return nil
}

// Take gives c with the last of offered as its newest release, as chain.Take
// does, when an iPhone or iPad on the roster signed it.
func Take(c Chain, offered []approval.Signed, on roster.Roster) (next Chain, took bool, err error) {
	all, err := Open(offered)
	if err != nil {
		return nil, false, err
	}
	return c.Take(all, func(r Release) error { return r.counts(on) })
}

// CodeGroups writes a code in groups of 4, as the app shows it.
func CodeGroups(code string) string {
	var groups []string
	for g := range slices.Chunk([]byte(code), 4) {
		groups = append(groups, string(g))
	}
	return strings.Join(groups, " ")
}
