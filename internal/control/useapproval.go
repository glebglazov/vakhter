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
	"github.com/glebglazov/vakhter/internal/proxy"
)

// Approval on use: a grant that the policy marks needs a passkey approval
// each time a token without a live one uses it. The proxy asks Require, which
// holds the call, puts a pending proof on the approval page and sends a notice
// to the phone. The approval belongs to the token and the grant, not to the
// call, so the calls that wait on one approval share one request, and a call
// that comes after the answer finds the approval without asking again.

// useKey is one token's use of one grant. For a grant with the mark command it
// is also one intent, so the approval of one command lets no other through.
// For a grant with the mark reason it is also one reason, so the commands that
// give the reason the owner approved go through, and a new reason asks again.
// For an ask rule it is also the rule: the approval of one rule lets no call
// of another rule through, and no call that only the whole grant's ask covers.
type useKey struct {
	token  string // callers.Identity.Key
	secret policy.SecretID
	rule   string // the ask rule, or empty for the ask of the whole grant
	intent string // the intent ID, for the mark command only
	reason string // the reason as reasonKey gives it, for the mark reason only
}

// lasts says whether the approval for the key may serve later calls. A command
// or reason approval whose call named no command or no reason cannot tell the
// next call from this one, so only the calls that wait on its request get
// through.
func (k useKey) lasts(a policy.Approval) bool {
	switch a.Scope() {
	case policy.ScopeCommand:
		return k.intent != ""
	case policy.ScopeReason:
		return k.reason != ""
	}
	return true
}

// reasonKey is the form of a reason that the mark reason compares: the case
// and the spaces of the agent's words do not count, every other change does.
// A loose match would let an agent stretch one approval over other work.
func reasonKey(reason string) string {
	return strings.ToLower(strings.Join(strings.Fields(reason), " "))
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

// forget ends each approval that the owner gave.
func (u *useApprovals) forget() {
	u.mu.Lock()
	defer u.mu.Unlock()
	clear(u.given)
}

// Require implements proxy.Approver. It holds the call for UseWait. The
// request outlives that wait, for the pending proof's own time, so an approval
// that comes late still serves the retry.
func (s *Server) Require(ctx context.Context, r proxy.UseRequest) error {
	key := useKey{token: r.Token, secret: r.Secret, rule: r.Rule}
	in, ok := s.intents.get(r.Intent, r.Token, s.cfg.Now())
	switch r.Approval.Scope() {
	case policy.ScopeCommand:
		if ok {
			key.intent = r.Intent
		}
	case policy.ScopeReason:
		key.reason = reasonKey(in.reason)
	}
	ask, err := s.askFor(key, r, in)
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
// when there is none. An agent must give a reason for a new request: without
// one, the owner could not tell why to approve, so no request goes out.
func (s *Server) askFor(key useKey, r proxy.UseRequest, in intent) (*useAsk, error) {
	u := s.uses
	u.mu.Lock()
	defer u.mu.Unlock()
	now := s.cfg.Now()
	if at, ok := u.given[key]; ok {
		if now.Before(r.Approval.Until(at, r.TokenEnds)) && (key.intent == "" || now.Before(in.ends)) {
			return nil, nil
		}
		delete(u.given, key)
	}
	if ask, ok := u.asking[key]; ok {
		return ask, nil
	}
	if r.CallerKind == policy.Agent && in.reason == "" {
		return nil, proxy.ErrNoReason
	}
	kinds := s.accepts()
	switch {
	case slices.Contains(kinds, policy.App):
	case !slices.Contains(kinds, policy.Passkey):
		return nil, fmt.Errorf("%w: the policy accepts no passkey or the approval page does not run", proxy.ErrCannotAsk)
	case !s.passkeyReady():
		return nil, fmt.Errorf("%w: nobody can approve here yet (sudo vakhter setup)", proxy.ErrCannotAsk)
	}
	p, err := s.newPending(useText(r, in), kinds, s.cfg.ProofWait)
	if err != nil {
		return nil, err
	}
	ask := &useAsk{done: make(chan struct{})}
	u.asking[key] = ask
	s.dispatch(p)
	s.auditUse(audit.Asked, r, in, "approval on use asked: "+r.Approval.String()+forRule(r))
	go s.finishAsk(key, r, in, p, ask)
	return ask, nil
}

// finishAsk waits for the proof or the end of the pending operation, and then
// records the approval and ends the request.
func (s *Server) finishAsk(key useKey, r proxy.UseRequest, in intent, p *pendingOp, ask *useAsk) {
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
	if approved && key.lasts(r.Approval) {
		u.given[key] = s.cfg.Now()
	}
	delete(u.asking, key)
	ask.approved = approved
	u.mu.Unlock()
	close(ask.done)
	if approved {
		s.auditUse(audit.Approved, r, in, "approved for "+r.Approval.String()+forRule(r))
	} else {
		s.auditUse(audit.Expired, r, in, "approval on use: no answer from the phone"+forRule(r))
	}
}

// forRule names the ask rule of a request in its audit reason.
func forRule(r proxy.UseRequest) string {
	if r.Rule == "" {
		return ""
	}
	return " for ask rule " + r.Rule
}

func (s *Server) auditUse(outcome audit.Outcome, r proxy.UseRequest, in intent, reason string) {
	s.cfg.Audit.Write(audit.Entry{
		Time: s.cfg.Now(), Caller: r.Caller, CallerKind: r.CallerKind, Session: r.Session, Token: r.TokenID, Tool: r.Secret.Tool, Secret: r.Secret.Name,
		Host: r.Host, Method: r.Method, Path: r.Path, Command: in.command, Because: in.reason, Outcome: outcome, Reason: reason,
	})
}

// useText is what the phone and the vakhter apps show. Its first line goes
// into the notice, so it names who asks and for which secret, and holds no
// text that the caller chose freely. Then come the facts of the call, and last
// the reason, under a heading that says nobody checked it.
func useText(r proxy.UseRequest, in intent) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s asks for %s\n\n", asker(r), r.Secret)
	if in.command != "" {
		source := "the vakhter client says"
		if in.seen {
			source = "seen by the gateway"
		}
		fmt.Fprintf(&b, "Command (%s): %s\n", source, in.command)
	}
	if in.folder != "" {
		fmt.Fprintf(&b, "Folder: %s\n", in.folder)
	}
	if r.Session != "" {
		fmt.Fprintf(&b, "Session: %s\n", r.Session)
	}
	fmt.Fprintf(&b, "Call: %s %s%s\n", r.Method, r.Host, printable(r.Path, 60))
	if r.Rule != "" {
		fmt.Fprintf(&b, "Ask rule: %s\n", r.Rule)
	}
	if in.reason != "" {
		fmt.Fprintf(&b, "\nThe agent says (not checked): %s\n", in.reason)
	} else if r.CallerKind != policy.Agent {
		b.WriteString("\nNo reason given.\n")
	}
	who, hold := "this token", "until it ends"
	if r.Session != "" {
		who = "this session"
	}
	if r.Approval.Hold() > 0 {
		hold = "for " + r.Approval.HoldText()
	}
	switch r.Approval.Scope() {
	case policy.ScopeCommand:
		who, hold = "this command", "until it ends"
	case policy.ScopeReason:
		who = "each command of " + who + " that gives this reason"
	}
	what := r.Secret.String()
	if r.Rule != "" {
		what += " for the calls of this rule"
	}
	fmt.Fprintf(&b, "\nApprove, and %s may use %s %s.", who, what, hold)
	return b.String()
}

// asker names who asks: the harness of an agent session and the label that
// the session gave itself, or the caller. A launcher names a session
// <harness>-<uuid>, such as claude-1f0c…; a bare UUID names no harness.
func asker(r proxy.UseRequest) string {
	who := r.Caller
	if h, _, ok := strings.Cut(r.Session, "-"); ok && h != "" && strings.Trim(h, "abcdefghijklmnopqrstuvwxyz") == "" {
		who = h
	}
	if r.Label != "" {
		who += " · " + r.Label
	}
	return who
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
