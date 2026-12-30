package proxy

import (
	"context"
	"errors"
	"time"

	"github.com/glebglazov/vakhter/internal/policy"
)

// UseRequest is one call that a grant's ask covers (a mark of the whole
// grant, or an ask rule), with
// what the owner must see to decide: who asks, which secret, which call.
type UseRequest struct {
	Caller     string
	CallerKind policy.Kind
	Session    string // the agent session, or empty
	Label      string // the name the agent session gave itself at issue, or empty
	Token      string // callers.Identity.Key: tells this token from the others
	TokenID    string // callers.TokenID, for the audit log
	TokenEnds  time.Time
	Secret     policy.SecretID
	Kind       policy.ToolKind // of the tool of the secret
	Title      string          // of the secret in the policy, or empty
	Approval   policy.Approval
	Method     string
	Host       string
	Path       string // without the query string; for an SSH signature, its sshsig namespace
	Intent     string // the ID of the intent that the call carries, or empty
	// Rule is the ask rule that the call matched, or empty for the ask of the
	// whole grant. An approval holds for one rule, or for the whole grant.
	Rule string
}

// IntentHeader carries the intent ID on a request that a vakhter client makes
// to the gateway itself: the AWS credentials and the SSH signatures. A tool's
// own call carries it in the token word instead.
const IntentHeader = "Vakhter-Intent"

// ReasonVar is the variable where a command says why it runs. vakhter run and
// vakhter aws credentials send it when they register the intent.
const ReasonVar = "VAKHTER_REASON"

// Use is what the command of an approved call said about itself, for the audit
// entry of the call. It is empty when the call carries no intent.
type Use struct{ Command, Reason string }

// Approver decides whether a token may use a marked grant now. It returns the
// use when the token holds a live approval or gets one while it waits, and one
// of the errors below otherwise. It never returns after ctx ends.
type Approver interface {
	Require(ctx context.Context, r UseRequest) (Use, error)
}

var (
	// ErrWaiting: the owner has not answered yet. A WaitingError says how long the
	// request stays open for a later call.
	ErrWaiting = errors.New("the approval waits on the owner's phone")
	// ErrExpired: the request ended with no approval.
	ErrExpired = errors.New("the approval request ended with no answer")
	// ErrNoReason: an agent asked with no reason, so no request went to the
	// phone. The body tells the agent how to give one.
	ErrNoReason = errors.New("an agent asked with no reason")
	// ErrCannotAsk: no request can be sent, for example no passkey is enrolled.
	ErrCannotAsk = errors.New("no approval can be asked")
)

// WaitingError is an ErrWaiting with what the caller must know for its next
// try.
type WaitingError struct {
	Left time.Duration // the request ends after this; with the mark command also when its command ends
}

func (e WaitingError) Error() string { return ErrWaiting.Error() }

func (e WaitingError) Unwrap() error { return ErrWaiting }
