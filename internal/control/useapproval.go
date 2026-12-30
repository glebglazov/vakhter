package control

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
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
// approved is set before that. op is what the phone shows.
type useAsk struct {
	op       *pendingOp
	approved bool
	done     chan struct{}
}

type useApprovals struct {
	mu     sync.Mutex
	given  map[useKey]*access
	asking map[useKey]*useAsk
}

func newUseApprovals() *useApprovals {
	return &useApprovals{given: map[useKey]*access{}, asking: map[useKey]*useAsk{}}
}

// forget ends each approval that the owner gave.
func (u *useApprovals) forget() {
	u.mu.Lock()
	defer u.mu.Unlock()
	clear(u.given)
}

// Require implements proxy.Approver. It holds the call for UseWait. The
// request outlives that wait, for AskWait, so an approval that comes late still
// serves the retry. With the mark command it ends with its command, for then no
// retry can use it. The use names the command of this call, which can be another
// one than the command that the owner approved.
func (s *Server) Require(ctx context.Context, r proxy.UseRequest) (proxy.Use, error) {
	in, ok := s.intents.get(r.Intent, r.Token, s.cfg.Now())
	if err := s.require(ctx, r, in, ok); err != nil {
		return proxy.Use{}, err
	}
	return proxy.Use{Command: in.command, Reason: in.reason}, nil
}

func (s *Server) require(ctx context.Context, r proxy.UseRequest, in intent, ok bool) error {
	key := useKey{token: r.Token, secret: r.Secret, rule: r.Rule}
	switch r.Approval.Scope() {
	case policy.ScopeCommand:
		// A process that the command left behind is not the command. Its call
		// asks each time, like a call that names no command.
		if ok && !in.over() {
			key.intent = r.Intent
		}
	case policy.ScopeReason:
		key.reason = reasonKey(in.reason)
	}
	ask, err := s.askFor(key, r, in)
	if err != nil || ask == nil {
		return err
	}
	defer s.stopWaiting(ask.op)
	timer := time.NewTimer(s.cfg.UseWait)
	defer timer.Stop()
	select {
	case <-ask.done:
		if ask.approved {
			s.uses.count(key)
			return nil
		}
		return proxy.ErrExpired
	case <-timer.C:
		return proxy.WaitingError{Left: ask.op.expires.Sub(s.cfg.Now())}
	case <-ctx.Done():
		return ctx.Err()
	}
}

// askFor finds what a call must wait on: nothing (nil, nil) when the token
// holds a live approval, else the open request for the key, which it starts
// when there is none. The call counts as one that waits on the request, until
// stopWaiting. An agent must give a reason for a new request: without
// one, the owner could not tell why to approve, so no request goes out.
func (s *Server) askFor(key useKey, r proxy.UseRequest, in intent) (*useAsk, error) {
	u := s.uses
	u.mu.Lock()
	defer u.mu.Unlock()
	now := s.cfg.Now()
	if a, ok := u.given[key]; ok {
		if now.Before(r.Approval.Until(a.at, r.TokenEnds)) && (key.intent == "" || now.Before(in.ends)) {
			a.uses++
			return nil, nil
		}
		delete(u.given, key)
	}
	if ask, ok := u.asking[key]; ok {
		s.startWaiting(ask.op, now)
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
	facts := askOf(r, in)
	p, err := s.addPending(&pendingOp{text: facts.Text(), ask: &facts, accepts: kinds, calls: 1, tried: now}, s.cfg.AskWait)
	if err != nil {
		return nil, err
	}
	ask := &useAsk{op: p, done: make(chan struct{})}
	u.asking[key] = ask
	s.dispatch(p)
	s.auditUse(audit.Asked, r, in, "approval on use asked: "+r.Approval.String()+forRule(r))
	go s.finishAsk(key, r, in, ask)
	return ask, nil
}

// startWaiting and stopWaiting count the calls that wait on an open request. They
// wake the pulls of the apps only when the first one comes or the last one leaves,
// because the owner sees no other change. They send no notice: each retry would
// light up the phone. The caller may hold uses.mu, and must not hold pmu.
func (s *Server) startWaiting(p *pendingOp, now time.Time) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	p.calls++
	p.tried = now
	if p.calls == 1 {
		s.apps.wake()
	}
}

func (s *Server) stopWaiting(p *pendingOp) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	p.calls--
	if p.calls == 0 {
		s.apps.wake()
	}
}

// finishAsk waits for the proof or the end of the request, and then records the
// approval and ends the request.
func (s *Server) finishAsk(key useKey, r proxy.UseRequest, in intent, ask *useAsk) {
	p := ask.op
	noAnswer := s.waitAsk(key, r, in, p)
	s.dropPending(p)
	// A proof can come at the moment of the end. After dropPending none can.
	approved := false
	select {
	case <-p.proven:
		approved = true
	default:
	}
	u := s.uses
	u.mu.Lock()
	if approved && key.lasts(r.Approval) {
		now := s.cfg.Now()
		maps.DeleteFunc(u.given, func(k useKey, a *access) bool { return k.intent != "" && a.commandOver(now) })
		u.given[key] = &access{id: p.nonce, request: r, intent: in, ask: *p.ask, at: now}
	}
	delete(u.asking, key)
	ask.approved = approved
	u.mu.Unlock()
	close(ask.done)
	if approved {
		s.auditUse(audit.Approved, r, in, "approved for "+r.Approval.String()+forRule(r))
	} else {
		s.auditUse(audit.Expired, r, in, "approval on use: "+noAnswer+forRule(r))
	}
}

// commandLook is how often an open request with the mark command looks if its
// command still runs.
const commandLook = time.Second

// waitAsk returns when the request has its proof or can serve no call any more,
// and says why no answer came.
func (s *Server) waitAsk(key useKey, r proxy.UseRequest, in intent, p *pendingOp) string {
	timer := time.NewTimer(s.cfg.AskWait)
	defer timer.Stop()
	var look <-chan time.Time
	if r.Approval.Scope() == policy.ScopeCommand {
		ticker := time.NewTicker(commandLook)
		defer ticker.Stop()
		look = ticker.C
	}
	for {
		select {
		case <-p.proven:
			return ""
		case <-timer.C:
			return "no answer from the phone"
		case <-look:
			if s.commandGone(key, in, p) {
				return "the command ended before an answer from the phone"
			}
		}
	}
}

// commandGone says that no call can use an approval of the request p, which has
// the mark command. When the gateway cannot see the command, or the call names
// none, that is so when its last call left.
func (s *Server) commandGone(key useKey, in intent, p *pendingOp) bool {
	if key.intent != "" && in.process.Known() {
		return in.over()
	}
	s.pmu.Lock()
	defer s.pmu.Unlock()
	return p.calls == 0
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

// askOf puts the facts of a call and of its command in one value.
func askOf(r proxy.UseRequest, in intent) approval.Ask {
	a := approval.Ask{
		Harness: harness(r.Session), Caller: r.Caller, Label: r.Label, Session: r.Session,
		Tool: r.Secret.Tool, Secret: r.Secret.Name, Kind: string(r.Kind), Title: r.Title,
		Method: r.Method, Host: r.Host, Path: printable(r.Path, pathLen), Rule: r.Rule,
		Command: in.command, CommandCut: in.cut, CommandSeen: in.seen, Folder: in.folder, Reason: in.reason,
		Scope: approval.AskSession, Hold: int64(r.Approval.Hold() / time.Second),
	}
	if a.Harness == "" {
		a.Harness = in.harness
	}
	if in.label != "" {
		a.Label = in.label
	}
	switch r.Approval.Scope() {
	case policy.ScopeCommand:
		a.Scope = approval.AskCommand
	case policy.ScopeReason:
		a.Scope = approval.AskReason
	}
	return a
}

// harness is the agent program of a session, or empty. A launcher names a
// session <harness>-<uuid>, such as claude-1f0c…; a bare UUID names none.
func harness(session string) string {
	h, _, ok := strings.Cut(session, "-")
	if !ok || strings.Trim(h, "abcdefghijklmnopqrstuvwxyz") != "" {
		return ""
	}
	return h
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
