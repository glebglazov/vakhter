package approve

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

// The routes of the vakhter apps. An app signs its route, so the same call does
// not work on another one.
const (
	AppPull    = "/app/pull"
	AppApprove = "/app/approve"
	// AppApproveBatch takes a BatchApproval.
	AppApproveBatch = "/app/approve-batch"
	// AppCAs takes a CABundle, before the AppApprove of a policy change that
	// needs it.
	AppCAs = "/app/cas"
	// AppPush takes the apns.Address of the app, from the gateway that says
	// Notices in its PullAnswer.
	AppPush = "/app/push"
	// AppNoticeKey takes the NoticeKey of the app, from the gateway that says
	// NoticeKey in its PullAnswer.
	AppNoticeKey = "/app/notice-key"
	// AppWelcome takes the approval.MacWelcome of a phone that adds a Mac app,
	// at the gateway of that Mac.
	AppWelcome = "/app/welcome"
	// AppHistory takes nothing, and gives a HistoryAnswer.
	AppHistory = "/app/history"
	// AppOpen takes nothing, and gives an OpenAnswer.
	AppOpen = "/app/open"
	// AppClose takes a CloseRequest, and gives an OpenAnswer: what is open after
	// it.
	AppClose = "/app/close"
	// AppState takes a StateRequest, and gives a control.AppState.
	AppState = "/app/state"
)

// PullRequest is what an app has. The gateway holds the call open until it has
// something else.
type PullRequest struct {
	Roster   approval.Hash `json:"roster,omitzero"` // the newest version; zero: none
	Requests []string      `json:"requests"`        // the nonces of the requests that it shows
	// Ends is when Apple stops the app, in Unix seconds, so that vakhter doctor
	// can warn. Zero: the app does not know, as in a simulator.
	Ends int64 `json:"ends,omitempty"`
	// Policy is the tag of the newest AppPolicy that the app got from this
	// gateway; empty: none yet.
	Policy string `json:"policy,omitempty"`
	// Waits is the Waits of the last PullAnswer from this gateway. Empty: that
	// answer had none, or the app is an old one.
	Waits string `json:"waits,omitempty"`
	// CAs is the tag of the newest AppCAs state that the app got from this
	// gateway; empty: none yet, or the gateway is an old one.
	CAs string `json:"cas,omitempty"`
}

// PullAnswer is what the app must show now.
type PullAnswer struct {
	Roster   []approval.Signed `json:"roster,omitempty"` // the versions after the one that the app has
	Requests []AppRequest      `json:"requests"`         // all that wait, not only the new ones
	// Waits is a tag that changes when a RequestWait in Requests says something
	// else to the owner. Empty: no request has one.
	Waits string `json:"waits,omitempty"`
	// Notices: this gateway sends notices through Apple, so it wants the push
	// address of the app.
	Notices bool `json:"notices,omitempty"`
	// NoticeKey: the notices of this gateway reach the apps, so it wants the
	// NoticeKey of the app.
	NoticeKey bool `json:"notice_key,omitempty"`
	// Welcome is for a Mac app that has no roster yet.
	Welcome *approval.MacWelcome `json:"welcome,omitempty"`
	// Policy is nil when the app has it already.
	Policy *AppPolicy `json:"policy,omitempty"`
	// CAs is nil when the app has it already, and from an old vakhter.
	CAs *CAState `json:"cas,omitempty"`
	// Program is nil only from an old vakhter.
	Program *ProgramState `json:"program,omitempty"`
}

// CAState is what an iPhone or iPad needs to sign the gateway CAs.
type CAState struct {
	Tag   string   `json:"tag"`             // changes with the rest
	Roots [][]byte `json:"roots,omitempty"` // DER; the app finds its own by its key
	Needs []CANeed `json:"needs,omitempty"` // for the policy that runs
}

// CANeed is a gateway with no CA for all of its hosts, or one that ends soon.
type CANeed struct {
	Gateway string `json:"gateway"`
	// Key is what the gateway said about its CA key, signed with its gateway key,
	// so that another gateway can ask for one that is off.
	Key   gatewaykey.Signed `json:"key"`
	Hosts []string          `json:"hosts"` // all that the CA must cover
}

// CABundle is what an iPhone or iPad signed.
type CABundle struct {
	Roots [][]byte `json:"roots,omitempty"` // DER
	CAs   [][]byte `json:"cas,omitempty"`   // DER
}

// ProgramState is what a gateway runs, as it says itself.
type ProgramState struct {
	Commit   string `json:"commit,omitempty"`
	Time     int64  `json:"time,omitempty"` // of the commit, in Unix seconds
	Modified bool   `json:"modified,omitempty"`
	// Release is the number of the newest release that the gateway has. The
	// upgrader may not have installed it.
	Release uint64 `json:"release,omitempty"`
	// Upgrade is how the last release ended. nil: the computer has no upgrader.
	Upgrade *upgrade.Result `json:"upgrade,omitempty"`
}

// NoticeKey is the public half of the key that opens the words of a notice. It
// opens nothing else and signs nothing.
type NoticeKey struct {
	Key approval.PublicKey `json:"key"`
}

// AppPolicy is the policy of one gateway. The app checks the versions by
// itself.
type AppPolicy struct {
	Tag string `json:"tag"` // changes with the rest
	// Runs is the number of the version that runs. The first version of an app
	// comes after it, for a passkey can have signed some before.
	Runs     uint64            `json:"runs"`
	Versions []approval.Signed `json:"versions,omitempty"`
	Files    map[string][]byte `json:"files,omitempty"` // of the newest version
	// Local is what runs on this gateway only, as lines of a diff.
	Local []string `json:"local,omitempty"`
}

// PolicyOffer is a policy change that waits.
type PolicyOffer struct {
	Files map[string][]byte `json:"files"`
	// Here is what the approval also does on this gateway, and who asked, in
	// the words of the gateway.
	Here []string `json:"here,omitempty"`
	// CAs are the gateways that need a new CA for this change, once an iPhone or
	// iPad has a root. A gateway then takes no approval before it has them.
	CAs []CANeed `json:"cas,omitempty"`
}

// ReleaseOffer is a vakhter release that waits.
type ReleaseOffer struct {
	Content release.Content `json:"content"`
	// Chain is the releases of the gateway, which the new one comes after.
	Chain []approval.Signed `json:"chain,omitempty"`
	// Stray is the releases of another gateway, when they split from Chain. The
	// new release comes after both, and so repairs the split.
	Stray []approval.Signed `json:"stray,omitempty"`
}

// Approval is the body of AppApprove: what an approver signed, and for a policy
// version or a release what a gateway needs to take it.
type Approval struct {
	approval.Signed
	// Nonce names the request that the approval is for: a policy change or a
	// release, whose files the gateway has, or a send. Empty: the app brings a
	// policy version with its Files.
	Nonce  string            `json:"nonce,omitempty"`
	Before []approval.Signed `json:"before,omitempty"` // versions that the gateway may have missed
	Files  map[string][]byte `json:"files,omitempty"`
}

// AppRequest is an operation that waits for an app. The app signs its nonce and
// its Ask in an approval.Request, or its Text when it has no Ask or the app does
// not know a field of it. With a Policy it signs a policy version with
// those files.
type AppRequest struct {
	Nonce   string `json:"nonce"`
	Text    string `json:"text"`
	Expires int64  `json:"expires"` // Unix seconds

	// Ask is the call of a command that waits. Text says the same.
	Ask *approval.Ask `json:"ask,omitempty"`

	Policy *PolicyOffer `json:"policy,omitempty"`

	// Release: an iPhone or iPad signs a release with this content. No other
	// approval counts.
	Release *ReleaseOffer `json:"release,omitempty"`

	// Send: the app signs these sends of secrets. No other approval counts.
	Send *approval.Send `json:"send,omitempty"`

	// Batch: the app signs each part of it with one touch, and posts them
	// together to AppApproveBatch. No other approval counts.
	Batch *BatchOffer `json:"batch,omitempty"`

	// Wait is nil for an operation that is no approval on use, and from an old
	// vakhter. The app does not sign it: it changes while the request is open.
	Wait *RequestWait `json:"wait,omitempty"`
}

// RequestWait says if the tap of the owner lets a command go on now, or only the
// next try. The request of an approval on use stays open after its call got
// the 403.
type RequestWait struct {
	Calls int   `json:"calls"` // the calls that wait now
	Tried int64 `json:"tried"` // when the last call came, in Unix seconds
}

// How a request ended.
const (
	PastApproved  = "approved"
	PastExpired   = "expired"   // nobody approved in time
	PastCancelled = "cancelled" // who asked left, or the gateway stopped
)

// What was asked.
const (
	PastRequest = "request"
	PastPolicy  = "policy" // Text ends with a diff
	PastRoster  = "roster"
	PastRelease = "release"
	PastSend    = "send"
)

// Past is one thing that the owner was asked or signed. It says that somebody
// approved, and not that the operation then worked.
type Past struct {
	// ID is the same on each gateway for a signed policy or roster version.
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Text string `json:"text"`
	// Ask is what the Text says, for the call of a command.
	Ask     *approval.Ask `json:"ask,omitempty"`
	Asked   int64         `json:"asked,omitempty"` // Unix seconds; zero: the approval came here ready
	Ended   int64         `json:"ended"`
	Outcome string        `json:"outcome"`
	By      string        `json:"by,omitempty"` // the device or passkey that approved
}

// HistoryAnswer is the newest first.
type HistoryAnswer struct {
	Past []Past `json:"past"`
}

// Access is an approval on use that still lets calls through.
type Access struct {
	ID   string `json:"id"`   // the nonce of the request that the owner approved
	Text string `json:"text"` // the request in words
	// Ask is what the Text says.
	Ask   approval.Ask `json:"ask"`
	Since int64        `json:"since"` // Unix seconds, as Ends
	// Ends is when it ends by itself; zero: with its command or its token.
	Ends int64 `json:"ends,omitempty"`
	Uses int   `json:"uses"` // the calls that it let through
}

// OpenAnswer is the newest first.
type OpenAnswer struct {
	Open []Access `json:"open"`
}

// CloseRequest names the Access that must end now. One that ended already is
// no error, for the owner has what they asked for.
type CloseRequest struct {
	ID string `json:"id"`
}

// When a gateway compares its secrets with its source for an app. While they
// differ, each compare is a wrong code there (ADR 0103), so only an act of the
// owner asks for one, and never a timer.
const (
	CompareNo     = ""       // the app asks again by itself
	CompareRecent = "recent" // the owner opened the list: an answer of the last minute will do
	CompareNow    = "now"    // the owner pulled the list down
)

// StateRequest asks what the gateway runs and what needs the owner there.
type StateRequest struct {
	Compare string `json:"compare,omitempty"`
}

// NotLoaded is a secret that the policy grants and the gateway does not hold.
type NotLoaded struct {
	Secret string `json:"secret"` // tool/secret
	Source string `json:"source"` // the name of its secret source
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
	for _, route := range []string{AppPull, AppApprove, AppApproveBatch, AppCAs, AppPush, AppNoticeKey, AppWelcome, AppHistory, AppOpen, AppClose, AppState} {
		limit := int64(maxRelayBody)
		if route == AppApprove || route == AppApproveBatch || route == AppCAs {
			limit = maxPolicyBody
		}
		mux.HandleFunc("POST "+route, s.gate(onTailnet, answer(limit, func(ctx context.Context, c approval.SignedCall) (gatewaykey.Signed, error) {
			return b.AppCall(ctx, route, c)
		})))
	}
	mux.HandleFunc("POST /app/invite", s.gate(onTailnet, answer(maxRelayBody, func(_ context.Context, _ struct{}) (approval.KeyOffer, error) {
		return b.OfferKey()
	})))
	mux.HandleFunc("POST /app/pair", s.gate(onTailnet, answer(maxRelayBody, func(_ context.Context, w approval.Welcome) (gatewaykey.Signed, error) {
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
func answer[T, R any](limit int64, take func(context.Context, T) (R, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, err := readBodyUpTo[T](w, r, limit)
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
