package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/roster"
)

// An app on the roster signs each call with its read key. That key says only
// which app reads: what the app approves carries a second signature, of its
// approve key.

const (
	// callSkew is how far the time of a call may be from this gateway's
	// clock. With the nonce, it keeps an old call from working again.
	callSkew = 5 * time.Minute
	// pullWait is how long a pull stays open with nothing new. It is below
	// the time that the approval page gives one answer.
	pullWait = 25 * time.Second
	// waitsPause is how long a pull stays open at least, when only who waits
	// changes. Without it, a command that calls and leaves again and again would
	// make each app pull as fast as the network lets it.
	waitsPause = time.Second
)

// appCalls is what the calls of apps share.
type appCalls struct {
	mu      sync.Mutex
	seen    map[string]time.Time         // used nonces, until when a call with them is too old
	changed chan struct{}                // closed at the next change that a pull shows
	ends    map[approval.KeyID]time.Time // by read key: when the app said that it stops
	// welcomes are by the read key of the Mac app that has not taken its own yet.
	welcomes map[approval.KeyID]approval.MacWelcome
}

func newAppCalls() appCalls {
	return appCalls{seen: map[string]time.Time{}, changed: make(chan struct{}), ends: map[approval.KeyID]time.Time{}, welcomes: map[approval.KeyID]approval.MacWelcome{}}
}

// wake ends the wait of each open pull, which then looks for what is new.
func (a *appCalls) wake() {
	a.mu.Lock()
	defer a.mu.Unlock()
	close(a.changed)
	a.changed = make(chan struct{})
}

func (a *appCalls) next() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.changed
}

// endOf is when the app with this read key stops; zero: it did not say.
func (a *appCalls) endOf(by approval.KeyID) time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ends[by]
}

// firstUse refuses a nonce that the app used before.
func (a *appCalls) firstUse(by approval.KeyID, nonce string, now, until time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for n, end := range a.seen {
		if !now.Before(end) {
			delete(a.seen, n)
		}
	}
	key := by.String() + " " + nonce
	if _, ok := a.seen[key]; ok || nonce == "" {
		return errors.New("a call with a nonce that was used already")
	}
	a.seen[key] = until
	return nil
}

// AppCall answers one call of an app on the roster. An error means that no such
// app signed it, and the caller learns nothing more. What goes wrong after that
// is in the signed answer.
func (s *Server) AppCall(ctx context.Context, route string, signed approval.SignedCall) (gatewaykey.Signed, error) {
	return s.appCall(ctx, route, signed, false)
}

// appCall answers a call. here: it came through the control socket, so the app
// runs on this computer.
func (s *Server) appCall(ctx context.Context, route string, signed approval.SignedCall, here bool) (gatewaykey.Signed, error) {
	call, app, err := s.openCall(route, signed)
	if err != nil {
		// A Mac app that waits for its phone calls here each second.
		if !here || !errors.Is(err, errNotOnRoster) {
			s.logf("app: %v", err)
		}
		return gatewaykey.Signed{}, err
	}
	var body any
	switch route {
	case approve.AppPull:
		body, err = s.pull(ctx, signed.By, call.Body)
	case approve.AppApprove:
		err = s.takeApproval(app, call.Body)
	case approve.AppApproveBatch:
		err = s.takeBatch(app, call.Body)
	case approve.AppCAs:
		err = s.takeAppCAs(app, call.Body)
	case approve.AppPush:
		err = s.takePushAddress(app, signed.By, call.Body)
	case approve.AppNoticeKey:
		err = s.takeNoticeKey(app, signed.By, call.Body)
	case approve.AppWelcome:
		err = s.takeMacWelcome(app, call.Body)
	case approve.AppHistory:
		body = s.pastAnswer()
	case approve.AppOpen:
		body, err = s.openAccesses()
	case approve.AppClose:
		body, err = s.closeAccess(app, call.Body)
	case approve.AppState:
		body, err = s.appState(ctx, call.Body)
	default:
		err = fmt.Errorf("no route %s", route)
	}
	if errors.Is(err, errNotOnRoster) || ctx.Err() != nil {
		return gatewaykey.Signed{}, errNotOnRoster
	}
	answer := approval.Answer{Nonce: call.Nonce}
	if err != nil {
		answer.Error = err.Error()
	} else if body != nil {
		if answer.Body, err = json.Marshal(body); err != nil {
			return gatewaykey.Signed{}, err
		}
	}
	return s.signAnswer(answer)
}

var errNotOnRoster = errors.New("a call from an app that is not on the roster")

func (s *Server) openCall(route string, signed approval.SignedCall) (approval.Call, roster.Approver, error) {
	app, ok := s.rosterNow().Reader(signed.By)
	if !ok {
		return approval.Call{}, app, errNotOnRoster
	}
	call, err := signed.Open(app.Read)
	if err != nil {
		return approval.Call{}, app, err
	}
	now, at := s.cfg.Now(), time.Unix(call.Time, 0)
	switch {
	case !call.Gateway.Equal(s.key.Public()):
		return approval.Call{}, app, fmt.Errorf("a call of %s for another gateway", app.Name)
	case call.Route != route:
		return approval.Call{}, app, fmt.Errorf("a call of %s for %q on the route %s", app.Name, call.Route, route)
	case at.Before(now.Add(-callSkew)) || at.After(now.Add(callSkew)):
		return approval.Call{}, app, fmt.Errorf("a call of %s with the time %s, too far from now", app.Name, at.UTC().Format(time.RFC3339))
	}
	return call, app, s.apps.firstUse(signed.By, call.Nonce, now, at.Add(callSkew))
}

// pull answers when the gateway has something that the app does not show yet,
// or after pullWait.
func (s *Server) pull(ctx context.Context, by approval.KeyID, body json.RawMessage) (approve.PullAnswer, error) {
	var has approve.PullRequest
	if err := approval.Decode(body, &has); err != nil {
		return approve.PullAnswer{}, err
	}
	slices.Sort(has.Requests)
	var welcome *approval.MacWelcome
	s.apps.mu.Lock()
	if has.Ends > 0 {
		s.apps.ends[by] = time.Unix(has.Ends, 0)
	}
	if has.Roster != (approval.Hash{}) {
		delete(s.apps.welcomes, by) // the app has a roster now
	} else if w, ok := s.apps.welcomes[by]; ok {
		welcome = &w
	}
	s.apps.mu.Unlock()
	timer := time.NewTimer(s.cfg.PullWait)
	defer timer.Stop()
	pause := time.NewTimer(waitsPause)
	defer pause.Stop()
	for waited, paused := false, false; ; {
		// Taken before the look, so that a change after the look ends the wait.
		changed := s.apps.next()
		held := s.rosters.held.Load()
		if _, ok := held.now.Reader(by); !ok { // removed while the pull was open
			return approve.PullAnswer{}, errNotOnRoster
		}
		out := approve.PullAnswer{Roster: held.after(has.Roster), Requests: s.appRequests(), Notices: s.apple.ready(), NoticeKey: s.wantsNoticeKey(), Welcome: welcome, Program: s.programState()}
		out.Waits = waitsTag(out.Requests)
		p, err := s.appPolicy()
		if err != nil {
			s.logf("app: the policy: %v", err)
		} else if p.Tag != has.Policy {
			out.Policy = p
		}
		cas := s.appCAs()
		if cas != nil && cas.Tag != has.CAs {
			out.CAs = cas
		}
		var nonces []string
		for _, r := range out.Requests {
			nonces = append(nonces, r.Nonce)
		}
		slices.Sort(nonces)
		// An old app gives no tag for the policy or for who waits, and would ask
		// again at once if that ended the wait.
		newPolicy := has.Policy != "" && out.Policy != nil
		newWaits := has.Waits != "" && out.Waits != has.Waits && paused
		newCAs := has.CAs != "" && out.CAs != nil
		if waited || newPolicy || newCAs || newWaits || len(out.Roster) > 0 || !slices.Equal(nonces, has.Requests) {
			return out, nil
		}
		select {
		case <-changed:
		case <-pause.C:
			paused = true
		case <-timer.C:
			waited = true
		case <-ctx.Done():
			return approve.PullAnswer{}, ctx.Err()
		}
	}
}

// waitsTag gives the PullAnswer.Waits of these requests. It needs no nonces,
// because a pull compares those too. With a call that waits, the owner sees
// neither the number nor the last try, so these do not count.
func waitsTag(requests []approve.AppRequest) string {
	var tag []string
	for _, r := range requests {
		switch {
		case r.Wait == nil:
		case r.Wait.Calls > 0:
			tag = append(tag, "now")
		default:
			tag = append(tag, strconv.FormatInt(r.Wait.Tried, 10))
		}
	}
	return strings.Join(tag, " ")
}

// after gives the versions that come after the one with this hash: all of them
// when the gateway does not know it.
func (h *heldRoster) after(have approval.Hash) []approval.Signed {
	i := slices.IndexFunc(h.versions, func(v approval.Signed) bool { return v.Hash() == have })
	return h.versions[i+1:]
}

// appRequests are the operations that wait for an app, the oldest first.
func (s *Server) appRequests() []approve.AppRequest {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	now := s.cfg.Now()
	out := []approve.AppRequest{}
	for _, p := range s.pending {
		if !p.isProven && now.Before(p.expires) && slices.Contains(p.accepts, policy.App) {
			out = append(out, approve.AppRequest{Nonce: p.nonce, Text: p.text, Expires: p.expires.Unix(), Policy: p.offer, Release: p.release, Send: p.send, Batch: p.batch, Ask: p.ask, Wait: p.wait()})
		}
	}
	slices.SortFunc(out, func(a, b approve.AppRequest) int {
		if a.Expires != b.Expires {
			return int(a.Expires - b.Expires)
		}
		return strings.Compare(a.Nonce, b.Nonce)
	})
	return out
}

// takeApproval takes what an approver signed. from is the app that brought it,
// which need not be the one that signed it.
func (s *Server) takeApproval(from roster.Approver, body json.RawMessage) error {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "app.approve", Outcome: audit.Done}
	var a approve.Approval
	err := approval.Decode(body, &a)
	if err == nil {
		switch signed := a.Signed; signed.Kind {
		case approval.KindRoster:
			return s.TakeRoster([]approval.Signed{signed}) // it writes its own audit entry
		case approval.KindRequest:
			entry.Reason, err = s.approveRequest(signed)
		case approval.KindSend:
			entry.Reason, err = s.approveSend(a.Nonce, signed)
		case approval.KindRelease:
			entry.Reason, err = s.approveRelease(a.Nonce, append(slices.Clone(a.Before), signed))
		case approval.KindPolicy:
			versions := append(slices.Clone(a.Before), signed)
			if a.Nonce != "" {
				entry.Reason, err = s.approvePolicy(a.Nonce, versions)
			} else {
				err = s.bringShared(versions, a.Files, "from "+from.Name, &entry)
			}
		default:
			err = fmt.Errorf("an approval of the unknown kind %q", signed.Kind)
		}
	}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()+" (from "+from.Name+")"
	}
	s.cfg.Audit.Write(entry)
	return err
}

// approveRequest is the proof of an app for one pending operation. What the
// approver signed must be the facts or the words of the operation, so an app
// that showed something else approves nothing.
func (s *Server) approveRequest(signed approval.Signed) (string, error) {
	r, who, err := s.openRequest(signed)
	if err != nil {
		return "", err
	}
	return "approved by " + who.Name, s.markProven(r.Nonce, policy.App, func(p *pendingOp) error {
		if p.offer != nil {
			return errors.New("this vakhter app cannot approve a policy change: install its new version")
		}
		if p.release != nil {
			return errors.New("this vakhter app cannot approve a release: use the newest version on an iPhone or iPad")
		}
		if p.send != nil {
			return errors.New("this vakhter app cannot approve this send: install its new version")
		}
		if p.batch != nil {
			return errors.New("this vakhter app cannot approve a batch: install its new version")
		}
		switch {
		case r.Ask == nil:
		case r.Text != "":
			return errors.New("the app signed both the facts and the words")
		case p.ask == nil || *r.Ask != *p.ask:
			return errors.New("the app signed other facts than the facts of this operation")
		}
		if r.Ask == nil && r.Text != p.text {
			return errors.New("the app signed other words than the words of this operation")
		}
		if !s.appsReady() {
			return errors.New("this gateway is not on the roster any more")
		}
		p.given.by, p.given.signed = who.Name, &signed
		return nil
	})
}

// openRequest reads what an approver signed for one operation of this gateway.
func (s *Server) openRequest(signed approval.Signed) (r approval.Request, who roster.Approver, err error) {
	who, ok := s.rosterNow().Approver(signed.By)
	if !ok {
		return r, who, errors.New("the signer is not an approver on the roster")
	}
	if err := signed.Check(who.Approve); err != nil {
		return r, who, err
	}
	if err := signed.Read(approval.KindRequest, &r); err != nil {
		return r, who, err
	}
	if !r.Gateway.Equal(s.key.Public()) {
		return r, who, errors.New("the approval is for another gateway")
	}
	return r, who, nil
}

// approvePolicy is the proof of an app for the pending policy change: a policy
// version with the files of that change. The operation takes the version once
// more when it runs, for another one can come in between.
func (s *Server) approvePolicy(nonce string, versions []approval.Signed) (string, error) {
	reason := ""
	err := s.markProven(nonce, policy.App, func(p *pendingOp) error {
		if p.offer == nil {
			return errors.New("the operation is not a policy change")
		}
		var err error
		p.given, reason, err = s.policyProof(versions, p.offer)
		return err
	})
	return reason, err
}

// policyProof checks what an app signed for a policy change that waits, and says
// it in words.
func (s *Server) policyProof(versions []approval.Signed, offer *approve.PolicyOffer) (given, string, error) {
	if err := s.casSigned(offer.CAs); err != nil {
		return given{}, "", err
	}
	next, took, err := s.checkVersions(versions, offer.Files)
	if err == nil && !took {
		err = errors.New("this gateway has the policy version already")
	}
	if err != nil {
		return given{}, "", err
	}
	return given{versions: versions, by: s.signerName(versions[len(versions)-1].By)}, fmt.Sprintf("policy version %d", next.newest().Version), nil
}
