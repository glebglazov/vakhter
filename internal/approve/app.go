package approve

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
)

// The routes of the vakhter apps. An app signs its route, so the same call does
// not work on another one.
const (
	AppPull    = "/app/pull"
	AppApprove = "/app/approve"
	// AppPush takes the apns.Address of the app, from the gateway that says
	// Notices in its PullAnswer.
	AppPush = "/app/push"
	// AppWelcome takes the approval.MacWelcome of a phone that adds a Mac app,
	// at the gateway of that Mac.
	AppWelcome = "/app/welcome"
)

// PullRequest is what an app has. The gateway holds the call open until it has
// something else.
type PullRequest struct {
	Roster   approval.Hash `json:"roster,omitzero"` // the newest version; zero: none
	Requests []string      `json:"requests"`        // the nonces of the requests that it shows
	// Ends is when Apple stops the app, in Unix seconds, so that vakhter doctor
	// can warn. Zero: the app does not know, as in a simulator.
	Ends int64 `json:"ends,omitempty"`
}

// PullAnswer is what the app must show now.
type PullAnswer struct {
	Roster   []approval.Signed `json:"roster,omitempty"` // the versions after the one that the app has
	Requests []AppRequest      `json:"requests"`         // all that wait, not only the new ones
	// Notices: this gateway sends notices through Apple, so it wants the push
	// address of the app.
	Notices bool `json:"notices,omitempty"`
	// Welcome is for a Mac app that has no roster yet.
	Welcome *approval.MacWelcome `json:"welcome,omitempty"`
}

// AppRequest is an operation that waits for an app. The app signs its nonce and
// its text in an approval.Request.
type AppRequest struct {
	Nonce   string `json:"nonce"`
	Text    string `json:"text"`
	Expires int64  `json:"expires"` // Unix seconds
}

// AppBackend is the gateway side of the app routes. The control server
// implements it.
type AppBackend interface {
	// AppCall answers a call that an app on the roster signed with its read
	// key.
	AppCall(ctx context.Context, route string, c approval.SignedCall) (gatewaykey.Signed, error)
	// OfferKey gives the gateway key while an invite is open.
	OfferKey() (approval.KeyOffer, error)
	// Welcome takes the answer of a phone to the open invite.
	Welcome(w approval.Welcome) (gatewaykey.Signed, error)
	// TakeRoster takes the versions of the roster that another gateway has.
	// Their own signatures prove them, so nobody signs the message.
	TakeRoster(versions []approval.Signed) error
}

// appRoutes serves the vakhter apps, and the roster between gateways. The
// tailnet address only keeps the rest of the internet out: each message proves
// itself by its signature. A refusal is a 403 with no detail.
func (s *server) appRoutes(mux *http.ServeMux) {
	b := s.b
	for _, route := range []string{AppPull, AppApprove, AppPush, AppWelcome} {
		mux.HandleFunc("POST "+route, s.gate(onTailnet, answer(func(ctx context.Context, c approval.SignedCall) (gatewaykey.Signed, error) {
			return b.AppCall(ctx, route, c)
		})))
	}
	mux.HandleFunc("POST /app/invite", s.gate(onTailnet, answer(func(_ context.Context, _ struct{}) (approval.KeyOffer, error) {
		return b.OfferKey()
	})))
	mux.HandleFunc("POST /app/pair", s.gate(onTailnet, answer(func(_ context.Context, w approval.Welcome) (gatewaykey.Signed, error) {
		return b.Welcome(w)
	})))
	mux.HandleFunc("POST /relay/roster", s.gate(onTailnet, func(w http.ResponseWriter, r *http.Request) {
		in, err := readBodyUpTo[[]approval.Signed](w, r, maxRelayBody)
		if err != nil {
			reply(w, http.StatusBadRequest, err.Error())
			return
		}
		if b.TakeRoster(in) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}

// answer passes the body to take, and sends back what it gives.
func answer[T, R any](take func(context.Context, T) (R, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, err := readBodyUpTo[T](w, r, maxRelayBody)
		if err != nil {
			reply(w, http.StatusBadRequest, err.Error())
			return
		}
		out, err := take(r.Context(), in)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	}
}
