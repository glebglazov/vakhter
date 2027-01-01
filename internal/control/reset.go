package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// A gateway approves with the vakhter app or with passkeys, never with both.
// With two ways, each one that the owner forgets is a way in, and a lost phone
// is on two lists. Pairing takes the passkeys away, and reset takes away both.

var errPaired = errors.New("this gateway approves with the vakhter app, so it takes no passkey: sudo vakhter reset changes that")

func (r ResetResult) empty() bool { return len(r.Apps)+len(r.Passkeys)+len(r.Devices) == 0 }

func (r ResetResult) String() string {
	var out []string
	for _, l := range []struct {
		what  string
		names []string
	}{{"apps", r.Apps}, {"passkeys", r.Passkeys}, {"approver devices", r.Devices}} {
		if len(l.names) > 0 {
			out = append(out, l.what+" "+strings.Join(l.names, ", "))
		}
	}
	return strings.Join(out, "; ")
}

// dropPasskeys removes the passkeys, their approver devices, and the
// registrations that wait for a confirmation.
func (s *Server) dropPasskeys() (gone ResetResult, err error) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	clear(s.waiting)
	keys, err := s.keys.RemoveAll()
	if err != nil {
		return gone, err
	}
	for _, k := range keys {
		gone.Passkeys = append(gone.Passkeys, k.Name)
	}
	devices, err := s.approvers.RemoveAll()
	for _, d := range devices {
		gone.Devices = append(gone.Devices, d.Name)
	}
	return gone, err
}

// dropRoster forgets the roster and an open invite. The other gateways keep
// this one on theirs, and the version that they send does not come back here:
// only a pairing gives a gateway its first roster.
func (s *Server) dropRoster() ([]string, error) {
	s.rosters.mu.Lock()
	defer s.rosters.mu.Unlock()
	s.rosters.pair = nil
	var names []string
	for _, a := range s.rosterNow().Approvers {
		names = append(names, a.Name)
	}
	if err := os.Remove(s.rosterPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	s.rosters.held.Store(nil)
	s.wakeRoots()
	return names, nil
}

// prepareReset is the way back from a lost phone, which cannot prove its own
// replacement: root is the proof, and the audit entry names who went. The
// policy and the secrets stay. What the lost phone approved for a while ends,
// and its browser gets no more notices.
func prepareReset(s *Server, _ Peer, _ json.RawMessage) (prepared, error) {
	return immediate(func(c *call) (any, error) {
		gone, err := s.dropPasskeys()
		if err != nil {
			return nil, err
		}
		if gone.Apps, err = s.dropRoster(); err != nil {
			return nil, fmt.Errorf("remove the roster: %w", err)
		}
		s.uses.forget()
		if s.notices.subs != nil {
			if err := s.notices.subs.RemoveAll(); err != nil {
				return nil, fmt.Errorf("remove the addresses for notices: %w", err)
			}
		}
		c.entry.Reason = "nobody could approve"
		if !gone.empty() {
			c.entry.Reason = "removed " + gone.String()
		}
		return gone, nil
	})
}
