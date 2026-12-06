package proxy

import (
	"context"
	"errors"
	"time"

	"github.com/glebglazov/vakhter/internal/policy"
)

// UseRequest is one call that uses a grant marked for approval on use, with
// what the owner must see to decide: who asks, which secret, which call.
type UseRequest struct {
	Caller    string
	Session   string // the agent session, or empty
	Token     string // callers.Identity.Key: tells this token from the others
	TokenID   string // callers.TokenID, for the audit log
	TokenEnds time.Time
	Secret    policy.SecretID
	Approval  policy.Approval
	Method    string
	Host      string
	Path      string // without the query string; for an SSH signature, its sshsig namespace
}

// Approver decides whether a token may use a marked grant now. It returns nil
// when the token holds a live approval or gets one while it waits, and one of
// the errors below otherwise. It never returns after ctx ends.
type Approver interface {
	Require(ctx context.Context, r UseRequest) error
}

var (
	// ErrWaiting: the owner has not answered yet. The request stays open, so a
	// call after the approval goes through.
	ErrWaiting = errors.New("the approval waits on the owner's phone")
	// ErrExpired: the request ended with no approval.
	ErrExpired = errors.New("the approval request ended with no answer")
	// ErrCannotAsk: no request can be sent, for example no passkey is enrolled.
	ErrCannotAsk = errors.New("no approval can be asked")
)
