package control

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
)

// compareKept is how long an app gets the answer of the last secrets compare
// again. Three apps that open their lists together then cost one code.
const compareKept = time.Minute

// keptCompare is the answer of one secrets compare for the apps.
type keptCompare struct {
	at   time.Time
	view *view // another one runs after a load, and then the answer is old
	from string
	same *bool
}

// appState tells an app what this gateway runs and what needs the owner here. It
// changes nothing and gives no value, so it writes no audit line.
func (s *Server) appState(ctx context.Context, body json.RawMessage) (AppState, error) {
	var ask approve.StateRequest
	if err := approval.Decode(body, &ask); err != nil {
		return AppState{}, err
	}
	out := AppState{State: s.gatewayState(), Release: s.programState().Release, NotLoaded: s.view.Load().notLoadedNames}
	switch ask.Compare {
	case approve.CompareNo:
	case approve.CompareRecent, approve.CompareNow:
		out.State.SecretsFrom, out.State.SecretsSame = s.compareForApp(ctx, ask.Compare == approve.CompareNow)
	default:
		return AppState{}, fmt.Errorf("an unknown compare %q", ask.Compare)
	}
	return out, nil
}

// compareForApp is compareWithSource. Without again, it gives the last answer
// for compareKept.
func (s *Server) compareForApp(ctx context.Context, again bool) (string, *bool) {
	s.comparing.Lock() // the apps that ask together wait for one compare
	defer s.comparing.Unlock()
	now, v := s.cfg.Now(), s.view.Load()
	if k := s.compared; !again && k != nil && k.view == v && now.Sub(k.at) < compareKept {
		return k.from, k.same
	}
	from, same := s.compareWithSource(ctx)
	if ctx.Err() == nil { // an app that left gives no answer to keep
		s.compared = &keptCompare{at: now, view: v, from: from, same: same}
	}
	return from, same
}
