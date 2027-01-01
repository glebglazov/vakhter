package control

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/roster"
	"github.com/glebglazov/vakhter/internal/textdiff"
)

// The history is what the owner was asked on this gateway and how it ended, for
// the vakhter apps. The audit log has a line for each API call, so finding the
// few approvals in it would take a read of all of it.

const (
	maxHistory     = 500
	maxHistoryText = 4000 // of an entry with no ask, whose command has its own limit
	// maxHistorySize keeps the answer to an app below about 2 MB. With many long
	// commands the history then has fewer entries.
	maxHistorySize = 2_000_000
)

type history struct {
	mu   sync.Mutex
	past []approve.Past // the oldest first
}

func (s *Server) historyPath() string { return filepath.Join(s.cfg.State, "history.json") }

// loadHistory reads the history. No decision depends on it, so a file that does
// not read starts an empty one and does not stop the gateway.
func (s *Server) loadHistory() {
	if err := readJSON(s.historyPath(), &s.history.past); err != nil {
		s.logf("the history of approvals starts again: %v", err)
		s.history.past = nil
	}
}

// remember adds p, once for each ID: an app and another gateway can bring the
// same signed version.
func (s *Server) remember(p approve.Past) {
	if p.Ended == 0 {
		p.Ended = s.cfg.Now().Unix()
	}
	if len(p.Text) > maxHistoryText {
		p.Text = strings.ToValidUTF8(p.Text[:maxHistoryText], "") + "\n(cut here)"
	}
	h := &s.history
	h.mu.Lock()
	defer h.mu.Unlock()
	if slices.ContainsFunc(h.past, func(q approve.Past) bool { return q.ID == p.ID }) {
		return
	}
	h.past = append(h.past, p)
	if n := tooOld(h.past); n > 0 {
		h.past = slices.Clone(h.past[n:])
	}
	if err := writeJSON(s.historyPath(), h.past); err != nil {
		s.logf("the history of approvals: %v", err)
	}
}

// tooOld is how many of the oldest entries must go.
func tooOld(past []approve.Past) int {
	size := 0
	for i, p := range slices.Backward(past) {
		size += len(p.Text)
		if p.Ask != nil {
			size += 2 * len(p.Ask.Text()) // the answer has the facts and the words
		}
		if len(past)-i > maxHistory || size > maxHistorySize {
			return i + 1
		}
	}
	return 0
}

// pastAnswer is the whole history, the newest first.
func (s *Server) pastAnswer() approve.HistoryAnswer {
	s.history.mu.Lock()
	defer s.history.mu.Unlock()
	out := approve.HistoryAnswer{Past: append([]approve.Past{}, s.history.past...)}
	slices.Reverse(out.Past)
	for i, p := range out.Past {
		if p.Ask != nil {
			out.Past[i].Text = p.Ask.Text()
		}
	}
	return out
}

// rememberPending keeps how the operation p ended. An approved policy change or
// release has the ID of its version, which the other gateways also keep.
func (s *Server) rememberPending(p *pendingOp, given given, proven bool) {
	if p.batch != nil && proven {
		s.rememberBatch(p, given)
		return
	}
	past := approve.Past{ID: p.nonce, Kind: approve.PastRequest, Text: p.text, Asked: p.asked.Unix()}
	if p.ask != nil {
		past.Ask, past.Text = p.ask, "" // pastAnswer writes the words again
	}
	if p.offer != nil {
		past.Kind = approve.PastPolicy
	}
	if p.release != nil {
		past.Kind = approve.PastRelease
	}
	if p.send != nil {
		past.Kind = approve.PastSend
	}
	switch {
	case proven:
		past.Outcome, past.By, past.Ended = approve.PastApproved, given.by, given.at.Unix()
		if n := len(given.versions); n > 0 {
			past.ID = given.versions[n-1].Hash().String()
		}
	case s.cfg.Now().Before(p.expires):
		past.Outcome = approve.PastCancelled
	default:
		past.Outcome = approve.PastExpired
	}
	s.remember(past)
}

// rememberVersion keeps a policy version that came here with its approval.
func (s *Server) rememberVersion(v approval.Signed, number uint64, changes []string) {
	text := fmt.Sprintf("Policy version %d", number)
	if len(changes) > 0 {
		text += "\n\n" + strings.Join(changes, "\n")
	}
	s.remember(approve.Past{
		ID: v.Hash().String(), Kind: approve.PastPolicy, Text: text, Outcome: approve.PastApproved, By: s.signerName(v.By),
	})
}

// rememberRoster keeps a roster version that this gateway took after before.
func (s *Server) rememberRoster(v approval.Signed, before, after roster.Roster) {
	by, ok := before.Approver(v.By)
	if !ok { // the first version, which its own device signed
		by, _ = after.Approver(v.By)
	}
	s.remember(approve.Past{
		ID: v.Hash().String(), Kind: approve.PastRoster, Text: rosterChange(before, after), Outcome: approve.PastApproved, By: by.Name,
	})
}

// signerName is the name of the approver with this key, on the newest version
// of the roster that has it; "" when none has.
func (s *Server) signerName(by approval.KeyID) string {
	h := s.rosters.held.Load()
	if h == nil {
		return ""
	}
	for _, v := range slices.Backward(h.versions) {
		var r roster.Roster
		if v.Read(approval.KindRoster, &r) == nil {
			if a, ok := r.Approver(by); ok {
				return a.Name
			}
		}
	}
	return ""
}

// rosterChange tells what differs between two versions, a line for each device
// and computer. One with a new key was taken off and added; one with only a new
// name was renamed.
func rosterChange(before, after roster.Roster) string {
	lines := []string{fmt.Sprintf("List version %d", after.Version), ""}
	add := func(what string, names []string) {
		for _, n := range names {
			lines = append(lines, what+" "+textdiff.Escape(n))
		}
	}
	for _, d := range after.Approvers {
		if o, ok := before.Approver(d.Approve.ID()); ok && o.Read == d.Read && o.Kind == d.Kind && o.Name != d.Name {
			lines = append(lines, "Renamed the device "+textdiff.Escape(o.Name)+" to "+textdiff.Escape(d.Name))
		}
	}
	sameDevice := func(d roster.Approver, list []roster.Approver) bool {
		return slices.ContainsFunc(list, func(o roster.Approver) bool {
			return o.Approve == d.Approve && o.Read == d.Read && o.Kind == d.Kind
		})
	}
	devices := func(a, b roster.Roster) (out []string) {
		for _, d := range a.Approvers {
			if !sameDevice(d, b.Approvers) {
				out = append(out, d.Name)
			}
		}
		return out
	}
	computers := func(a, b roster.Roster) (out []string) {
		for _, g := range a.Gateways {
			if !slices.ContainsFunc(b.Gateways, func(o roster.Gateway) bool { return o.Name == g.Name && o.Key.Equal(g.Key) }) {
				out = append(out, g.Name)
			}
		}
		return out
	}
	add("Took off the device", devices(before, after))
	add("Took off the computer", computers(before, after))
	add("Added the device", devices(after, before))
	add("Added the computer", computers(after, before))
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// rememberPairing keeps the newest version of the roster that a pairing brought.
// The gateway never saw the older ones wait, so it does not claim them.
func (s *Server) rememberPairing(h *heldRoster) {
	var before roster.Roster
	n := len(h.versions)
	if n > 1 {
		if h.versions[n-2].Read(approval.KindRoster, &before) != nil {
			before = roster.Roster{}
		}
	}
	s.rememberRoster(h.versions[n-1], before, h.now)
}
