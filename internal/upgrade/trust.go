package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/roster"
)

// The gateway is not trusted: somebody who took it over could otherwise get a
// program that runs as root. The upgrader has its own roster and its own chain of
// releases, and takes from the gateway only what an iPhone or iPad on that
// roster signed.

const maxState = 16 << 20 // bytes of one JSON file of the gateway

// readGateway reads a JSON file of the gateway; ok is false when it is not there.
func (u Upgrader) readGateway(name string, v any) (ok bool, err error) {
	data, err := install.ReadState(u.Layout, name, maxState)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err == nil {
		err = json.Unmarshal(data, v)
	}
	if err != nil {
		return false, fmt.Errorf("%s of the gateway: %w", name, err)
	}
	return true, nil
}

func (u Upgrader) ownRoster() (roster.File, roster.Roster, error) {
	var f roster.File
	ok, err := read(u.path(rosterFile), &f)
	if err != nil || !ok {
		return f, roster.Roster{}, err
	}
	r, err := roster.Open(f.Versions)
	return f, r, err
}

// followRoster takes the versions of the gateway that come after the one here.
// With no roster here it takes none: only setup gives the first one.
func (u Upgrader) followRoster() (roster.Roster, error) {
	own, now, err := u.ownRoster()
	if err != nil || now.Version == 0 {
		return now, err
	}
	var offered roster.File
	if _, err := u.readGateway("roster.json", &offered); err != nil {
		return now, err
	}
	have := len(own.Versions)
	for _, v := range offered.Versions {
		if next, err := now.Accept(v); err == nil { // else it is known, or not signed right
			now = next
			own.Versions = append(own.Versions, v)
		}
	}
	if len(own.Versions) == have {
		return now, nil
	}
	return now, u.write(rosterFile, own)
}

// Trust is the roster of the upgrader, and what the gateway has in its place.
type Trust struct {
	Own roster.Roster // Version 0: none
	// Offered is the roster of the gateway when it is not the one here, and does
	// not follow it by signature.
	Offered roster.Roster
	// Newest is the hash of Offered. The app shows it too, so the owner can see
	// that the gateway did not make this roster itself.
	Newest approval.Hash
	file   roster.File
}

func (u Upgrader) Trust() (t Trust, err error) {
	if t.Own, err = u.followRoster(); err != nil {
		return t, err
	}
	ok, err := u.readGateway("roster.json", &t.file)
	if err != nil || !ok || len(t.file.Versions) == 0 {
		return t, err
	}
	own, _, err := u.ownRoster()
	if err != nil {
		return t, err
	}
	newest := t.file.Versions[len(t.file.Versions)-1].Hash()
	if slices.ContainsFunc(own.Versions, func(v approval.Signed) bool { return v.Hash() == newest }) {
		return t, nil
	}
	t.Newest = newest
	t.Offered, err = roster.Open(t.file.Versions)
	return t, err
}

// Adopt makes the offered roster the first one of the upgrader. Only root calls
// it, after the owner said that it is theirs.
func (u Upgrader) Adopt(t Trust) error { return u.write(rosterFile, t.file) }

// ForgetRoster is for a lost phone, which may sign no release from now on.
func (u Upgrader) ForgetRoster() error { return u.remove(rosterFile) }

// waiting is a release that this computer has not seen, and that counts.
type waiting struct {
	release.Release
	chain   release.Chain
	content release.Content
}

// next gives the release that waits, or nil. A refusal is an error with the
// number of the release, if it has one.
func (u Upgrader) next(on roster.Roster, s Settings) (*waiting, uint64, error) {
	var offered release.Bundle
	if ok, err := u.readGateway("release/release.json", &offered); err != nil || !ok || len(offered.Releases) == 0 {
		return nil, 0, err
	}
	var own release.Bundle
	if _, err := read(u.path(chainFile), &own); err != nil {
		return nil, 0, err
	}
	have, err := release.Open(own.Releases)
	if err != nil {
		return nil, 0, err
	}
	newest, err := release.Read(offered.Releases[len(offered.Releases)-1])
	if err != nil {
		return nil, 0, err
	}
	if have.Knows(newest.Hash) {
		return nil, 0, nil
	}
	if on.Version == 0 {
		return nil, newest.Number, errors.New("the upgrader has no roster: run sudo vakhter setup")
	}
	c, _, err := release.Take(have, offered.Releases, on)
	if err == nil {
		err = release.Fits(c, offered.Content)
	}
	if err != nil {
		return nil, newest.Number, err
	}
	if at := time.Unix(offered.Content.Time, 0); at.Before(s.Built) {
		return nil, newest.Number, fmt.Errorf("its commit is of %s, and setup installed a newer one, of %s",
			at.UTC().Format(time.DateTime), s.Built.UTC().Format(time.DateTime))
	}
	return &waiting{newest, c, offered.Content}, newest.Number, nil
}
