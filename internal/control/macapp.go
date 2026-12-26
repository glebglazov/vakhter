package control

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/roster"
)

// The Mac app calls the gateway of its own computer through the control socket,
// so it works with Tailscale off. The calls are the same as on the approval
// page: each one has the signature of the app, and the socket adds no right.

// prepareAppCall passes one call of an app on. It writes no audit entry of its
// own, for a pull comes every 25 seconds. What a call changes writes one.
func prepareAppCall(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[AppCallArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return immediate(func(c *call) (any, error) {
		ctx, cancel := context.WithCancel(c.ctx)
		defer cancel()
		go func() {
			select {
			case <-c.gone:
				cancel()
			case <-ctx.Done():
			}
		}()
		answer, err := s.appCall(ctx, a.Route, a.Call, true)
		if err != nil {
			return nil, errAppRefused // no detail, as on the approval page
		}
		return answer, nil
	})
}

var errAppRefused = errors.New("refused")

// takeMacWelcome takes the roster that adds a Mac app, and keeps the welcome
// until that app has it.
func (s *Server) takeMacWelcome(from roster.Approver, body json.RawMessage) error {
	var w approval.MacWelcome
	if err := approval.Decode(body, &w); err != nil {
		return err
	}
	if from.Kind != roster.Phone {
		return errors.New("only an iPhone or iPad adds a Mac")
	}
	// Kept first: the roster wakes the Mac app, which then asks for it.
	s.apps.mu.Lock()
	s.apps.welcomes[w.App] = w
	s.apps.mu.Unlock()
	err := s.TakeRoster(w.Roster)
	if app, ok := s.rosterNow().Reader(w.App); err == nil && (!ok || app.Kind != roster.Mac) {
		err = errors.New("the roster does not add this Mac")
	}
	if err != nil {
		s.apps.mu.Lock()
		delete(s.apps.welcomes, w.App)
		s.apps.mu.Unlock()
	}
	return err
}

// macPull notes that the Mac app of this computer listens. The caller calls
// done at the end of the pull; answered: the app got its answer and pulls again.
func (a *appCalls) macPull() (done func(now time.Time, answered bool)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.macPulls++
	return func(now time.Time, answered bool) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.macPulls--
		a.macUntil = time.Time{}
		if answered {
			a.macUntil = now.Add(macGap)
		}
	}
}

// macListens says whether the Mac app of this computer shows a new request. The
// Touch ID program then stays quiet, so one request does not ask twice.
func (a *appCalls) macListens(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.macPulls > 0 || now.Before(a.macUntil)
}
