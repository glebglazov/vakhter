package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/roster"
)

// The gateway keeps every version of the roster and checks each new one by
// itself, so it does not matter who brings one: an app, or another gateway. It
// trusts the first version only because the owner typed its digits (pair.go).

// heldRoster is all versions of the roster, and the newest one, opened.
type heldRoster struct {
	versions []approval.Signed
	now      roster.Roster
	// listed are the names of the gateways in any version. One that is not in
	// now is a gateway that the owner removed.
	listed map[string]bool
}

func holdRoster(versions []approval.Signed, now roster.Roster) (*heldRoster, error) {
	h := &heldRoster{versions, now, map[string]bool{}}
	for _, v := range versions {
		var r roster.Roster
		if err := v.Read(approval.KindRoster, &r); err != nil {
			return nil, err
		}
		for _, g := range r.Gateways {
			h.listed[g.Name] = true
		}
	}
	return h, nil
}

type rosters struct {
	mu   sync.Mutex // one change of held, and of pair, at a time
	held atomic.Pointer[heldRoster]
	pair *pairing // the open invite; nil: none
	// carry wakes carryRoster when there is a new version to send.
	carry chan struct{}
}

// rosterFile is what state/roster.json holds.
type rosterFile struct {
	Versions []approval.Signed `json:"versions"`
}

func (s *Server) rosterPath() string { return filepath.Join(s.cfg.State, "roster.json") }

// loadRoster checks all versions again. A file that does not check stops the
// start: without the roster, an approver that the owner removed could not be
// told from one that was never there.
func (s *Server) loadRoster() error {
	s.rosters.carry = make(chan struct{}, 1)
	data, err := os.ReadFile(s.rosterPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var f rosterFile
	if err := json.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("%s: %w", s.rosterPath(), err)
	}
	r, err := roster.Open(f.Versions)
	if err != nil {
		return fmt.Errorf("%s: %w", s.rosterPath(), err)
	}
	h, err := holdRoster(f.Versions, r)
	if err != nil {
		return err
	}
	s.rosters.held.Store(h)
	return nil
}

// rosterNow is the newest version of the roster; version 0 when the gateway is
// not paired.
func (s *Server) rosterNow() roster.Roster {
	if h := s.rosters.held.Load(); h != nil {
		return h.now
	}
	return roster.Roster{}
}

// paired says whether this gateway has a roster. Then it approves with the
// vakhter app and takes no passkey, until reset takes the roster away.
func (s *Server) paired() bool { return s.rosters.held.Load() != nil }

// appsReady says whether an app can approve here. A gateway that the owner took
// off the roster hears of no later change, so no app counts there any more.
func (s *Server) appsReady() bool {
	return s.rosterNow().Lists(s.cfg.Name, s.key.Public())
}

// keepRoster writes h to disk and makes it the roster. The caller holds
// rosters.mu.
func (s *Server) keepRoster(h *heldRoster) error {
	data, err := json.Marshal(rosterFile{h.versions})
	if err != nil {
		return err
	}
	tmp := s.rosterPath() + ".new"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.rosterPath()); err != nil {
		return err
	}
	s.rosters.held.Store(h)
	select {
	case s.rosters.carry <- struct{}{}:
	default:
	}
	s.wakeRelease() // for a gateway that is new on the roster
	s.apps.wake()
	return nil
}

// TakeRoster takes the versions that this gateway missed. versions are all
// versions of the sender, or only the newest. After a split the sender can have
// some that do not fit here, so each version that fits is taken in turn, and
// the newest one must be among them.
func (s *Server) TakeRoster(versions []approval.Signed) error {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "roster.take"}
	took, err := s.takeRoster(versions)
	switch {
	case err != nil:
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("roster: %v", err)
	case !took: // sent again, as after each start of a gateway
		return nil
	default:
		entry.Outcome, entry.Reason = audit.Done, describeRoster(s.rosterNow())
	}
	s.cfg.Audit.Write(entry)
	return err
}

func (s *Server) takeRoster(versions []approval.Signed) (bool, error) {
	if len(versions) == 0 {
		return false, errors.New("a roster with no version")
	}
	s.rosters.mu.Lock()
	defer s.rosters.mu.Unlock()
	held := s.rosters.held.Load()
	if held == nil {
		return false, errors.New("this gateway is not paired, so it takes no roster")
	}
	newest := versions[len(versions)-1]
	if slices.ContainsFunc(held.versions, func(v approval.Signed) bool { return v.Hash() == newest.Hash() }) {
		return false, nil
	}
	all, now := slices.Clone(held.versions), held.now
	var refused error
	type step struct {
		signed        approval.Signed
		before, after roster.Roster
	}
	var steps []step
	for _, v := range versions {
		r, err := now.Accept(v)
		if refused = err; err == nil {
			steps = append(steps, step{v, now, r})
			all, now = append(all, v), r
		}
	}
	// refused is about the newest version, which came last.
	if refused != nil {
		return false, refused
	}
	next, err := holdRoster(all, now)
	if err != nil {
		return false, err
	}
	if err := s.keepRoster(next); err != nil {
		return true, err
	}
	for _, st := range steps {
		s.rememberRoster(st.signed, st.before, st.after)
	}
	return true, nil
}

// rosterStatus is the roster for a person: its version, its short hash to
// compare gateways, and the names on it. nil: not paired.
func (s *Server) rosterStatus() *RosterStatus {
	r := s.rosterNow()
	if r.Version == 0 {
		return nil
	}
	out := &RosterStatus{Version: r.Version, Hash: r.Hash().String()[:12], Listed: s.appsReady()}
	for _, a := range r.Approvers {
		out.Approvers = append(out.Approvers, ApproverStatus{Name: a.Name, Ends: s.apps.endOf(a.Read.ID())})
	}
	for _, g := range r.Gateways {
		out.Gateways = append(out.Gateways, g.Name)
	}
	return out
}

func describeRoster(r roster.Roster) string {
	return fmt.Sprintf("version %d: %d approvers, %d gateways", r.Version, len(r.Approvers), len(r.Gateways))
}

// carryRoster sends the roster to each other gateway on it until each one takes
// it, so that a change reaches a gateway that the phone cannot.
func (s *Server) carryRoster(ctx context.Context) {
	took := map[string]approval.Hash{} // by gateway: the version that it took
	s.carryLoop(ctx, s.rosters.carry, func() bool {
		held := s.rosters.held.Load()
		if held == nil || s.cfg.Party.Origin == "" {
			return true
		}
		all := true
		for _, g := range held.now.Gateways {
			if g.Name == s.cfg.Name || took[g.Name] == held.now.Hash() {
				continue
			}
			ctx, cancel := context.WithTimeout(ctx, relayTimeout)
			err := s.postRelay(ctx, g.Name, "/relay/roster", held.versions)
			cancel()
			if err != nil {
				s.logf("roster: send version %d to %s: %v", held.now.Version, g.Name, err)
				all = false
				continue
			}
			took[g.Name] = held.now.Hash()
		}
		return all
	})
}
