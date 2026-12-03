package control

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/proxy"
)

// Approval on use: a grant that the policy marks needs a passkey approval
// each time a token without a live one uses it. The proxy asks Require, which
// holds the call, puts a pending proof on the approval page and sends a notice
// to the phone. The approval belongs to the token and the grant, not to the
// call, so the calls that wait on one approval share one request, and a call
// that comes after the answer finds the approval without asking again.

// useKey is one token's use of one grant.
type useKey struct {
	token  string // callers.Identity.Key
	secret policy.SecretID
}

// useAsk is the request for one useKey. done closes when the request ends, and
// approved is set before that.
type useAsk struct {
	approved bool
	done     chan struct{}
}

type useApprovals struct {
	mu     sync.Mutex
	given  map[useKey]time.Time // when the owner approved
	asking map[useKey]*useAsk
}

func newUseApprovals() *useApprovals {
	return &useApprovals{given: map[useKey]time.Time{}, asking: map[useKey]*useAsk{}}
}

// Require implements proxy.Approver. It holds the call for UseWait. The
// request outlives that wait, for the pending proof's own time, so an approval
// that comes late still serves the retry.
func (s *Server) Require(ctx context.Context, r proxy.UseRequest) error {
	key := useKey{token: r.Token, secret: r.Secret}
	ask, err := s.askFor(key, r)
	if err != nil || ask == nil {
		return err
	}
	timer := time.NewTimer(s.cfg.UseWait)
	defer timer.Stop()
	select {
	case <-ask.done:
		if ask.approved {
			return nil
		}
		return proxy.ErrExpired
	case <-timer.C:
		return proxy.ErrWaiting
	case <-ctx.Done():
		return ctx.Err()
	}
}

// askFor finds what a call must wait on: nothing (nil, nil) when the token
// holds a live approval, else the open request for the key, which it starts
// when there is none.
func (s *Server) askFor(key useKey, r proxy.UseRequest) (*useAsk, error) {
	u := s.uses
	u.mu.Lock()
	defer u.mu.Unlock()
	now := s.cfg.Now()
	if at, ok := u.given[key]; ok {
		if now.Before(r.Approval.Until(at, r.TokenEnds)) {
			return nil, nil
		}
		delete(u.given, key)
	}
	if ask, ok := u.asking[key]; ok {
		return ask, nil
	}
	if !slices.Contains(s.accepts(), policy.Passkey) {
		return nil, fmt.Errorf("%w: the policy accepts no passkey or the approval page does not run", proxy.ErrCannotAsk)
	}
	if keys, err := s.keys.Load(); err != nil || len(proof.Approvers(keys)) == 0 {
		return nil, fmt.Errorf("%w: no passkey is enrolled (vakhter proof enroll)", proxy.ErrCannotAsk)
	}
	kinds := []policy.ProofKind{policy.Passkey}
	if slices.Contains(s.accepts(), policy.TouchID) {
		kinds = append(kinds, policy.TouchID)
	}
	p, err := s.newPending(useText(r), kinds, s.cfg.ProofWait)
	if err != nil {
		return nil, err
	}
	ask := &useAsk{done: make(chan struct{})}
	u.asking[key] = ask
	s.dispatch(p)
	s.auditUse(audit.Asked, r, "approval on use asked: "+r.Approval.String())
	go s.finishAsk(key, r, p, ask)
	return ask, nil
}

// finishAsk waits for the proof or the end of the pending operation, and then
// records the approval and ends the request.
func (s *Server) finishAsk(key useKey, r proxy.UseRequest, p *pendingOp, ask *useAsk) {
	timer := time.NewTimer(s.cfg.ProofWait)
	defer timer.Stop()
	approved := false
	select {
	case <-p.proven:
		approved = true
	case <-timer.C:
	}
	s.dropPending(p)
	u := s.uses
	u.mu.Lock()
	if approved {
		u.given[key] = s.cfg.Now()
	}
	delete(u.asking, key)
	ask.approved = approved
	u.mu.Unlock()
	close(ask.done)
	if approved {
		s.auditUse(audit.Approved, r, "approved for "+r.Approval.String())
	} else {
		s.auditUse(audit.Expired, r, "approval on use: no answer from the phone")
	}
}

func (s *Server) auditUse(outcome audit.Outcome, r proxy.UseRequest, reason string) {
	s.cfg.Audit.Write(audit.Entry{
		Time: s.cfg.Now(), Caller: r.Caller, Session: r.Session, Token: r.TokenID, Tool: r.Secret.Tool, Secret: r.Secret.Name,
		Host: r.Host, Method: r.Method, Path: r.Path, Outcome: outcome, Reason: reason,
	})
}

// useText is what the phone shows. Its first line goes into the notice, so it
// names who, the secret, and the call.
func useText(r proxy.UseRequest) string {
	who := "Caller " + r.Caller
	if r.Session != "" {
		who = "Agent session " + r.Session + " of " + r.Caller
	}
	hold := "for " + r.Approval.String()
	if r.Approval == policy.ApprovalSession {
		hold = "until it ends"
	}
	return fmt.Sprintf("%s wants %s: %s %s%s\n\nApprove, and this token may use %s %s.",
		who, r.Secret, r.Method, r.Host, printable(r.Path, 60), r.Secret, hold)
}

// printable keeps the visible ASCII of s and cuts it to n bytes. A path comes
// from the agent, so it must not pass for more text of the request.
func printable(s string, n int) string {
	s = strings.Map(func(c rune) rune {
		if c < '!' || c > '~' {
			return '?'
		}
		return c
	}, s)
	if len(s) > n {
		s = s[:n-3] + "..."
	}
	return s
}
