package control

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/roster"
)

// An access is an approval on use that the owner gave and that may let more
// calls through. The apps list the open ones, so the owner sees what they gave
// away and can end it before its time.
type access struct {
	id      string // the nonce of the request
	request proxy.UseRequest
	intent  intent
	ask     approval.Ask
	at      time.Time // when the owner approved
	uses    int
}

// commandOver says that the command of an approval with the mark command is
// gone.
func (a *access) commandOver(now time.Time) bool {
	return !now.Before(a.intent.ends) || a.intent.over()
}

// count adds one call that the approval for the key let through.
func (u *useApprovals) count(key useKey) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if a, ok := u.given[key]; ok {
		a.uses++
	}
}

// openAccesses are the approvals that would let a call through now, the newest
// first. A token that ended or was revoked makes no call, and neither does a
// caller that lost its grant.
func (s *Server) openAccesses() (approve.OpenAnswer, error) {
	tokens, err := s.cfg.Gateway.Callers.List()
	if err != nil {
		return approve.OpenAnswer{}, err
	}
	now := s.cfg.Now()
	ends := map[string]time.Time{} // by token ID; zero: the token does not end
	for _, t := range tokens {
		switch {
		case t.Expires == nil:
			ends[t.ID] = time.Time{}
		case now.Before(*t.Expires):
			ends[t.ID] = *t.Expires
		}
	}
	running := s.view.Load().approved
	out := approve.OpenAnswer{Open: []approve.Access{}}
	s.uses.mu.Lock()
	defer s.uses.mu.Unlock()
	for key, a := range s.uses.given {
		tokenEnds, isLive := ends[a.request.TokenID]
		mark := markOf(running, a.request)
		if !isLive || !mark.Needed() || !now.Before(mark.Until(a.at, tokenEnds)) || key.intent != "" && a.commandOver(now) {
			continue
		}
		open := approve.Access{ID: a.id, Text: a.ask.Text(), Ask: a.ask, Since: a.at.Unix(), Uses: a.uses}
		if mark.Hold() > 0 {
			open.Ends = mark.Until(a.at, tokenEnds).Unix()
		}
		out.Open = append(out.Open, open)
	}
	slices.SortFunc(out.Open, func(a, b approve.Access) int {
		if a.Since != b.Since {
			return int(b.Since - a.Since)
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// markOf is the mark that a call like r has in the policy p now.
func markOf(p policy.Policy, r proxy.UseRequest) policy.Approval {
	caller, _ := p.Caller(r.Caller)
	grant := caller.Grants[r.Secret]
	if r.Rule == "" {
		return grant.Approval
	}
	for _, rule := range grant.AskRules {
		if rule.Rule.String() == r.Rule {
			return rule.Approval
		}
	}
	return policy.Approval{}
}

// closeAccess ends one access for the app from. The next call asks again. It
// cannot take back AWS keys or an SSH login that a command has already.
func (s *Server) closeAccess(from roster.Approver, body json.RawMessage) (approve.OpenAnswer, error) {
	var c approve.CloseRequest
	if err := approval.Decode(body, &c); err != nil {
		return approve.OpenAnswer{}, err
	}
	u := s.uses
	u.mu.Lock()
	var closed *access
	for key, a := range u.given {
		if a.id == c.ID {
			closed = a
			delete(u.given, key)
		}
	}
	u.mu.Unlock()
	if closed != nil {
		s.auditUse(audit.Closed, closed.request, closed.intent, "closed by "+from.Name+forRule(closed.request))
	}
	return s.openAccesses()
}
