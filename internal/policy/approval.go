package policy

import (
	"encoding/json"
	"fmt"
	"math"
	"time"
)

// Approval says what one approval on the phone lets a token do with a grant:
// which of its calls it covers (the scope), and for how long (the hold). The
// zero value means the grant needs none.
type Approval struct {
	scope Scope
	hold  time.Duration // 0: until the token ends; always 0 for ScopeCommand
}

// Scope is which calls of a token one approval covers. The scopes go from the
// strictest to the widest.
type Scope uint8

const (
	// ScopeNone: the grant needs no approval.
	ScopeNone Scope = iota
	// ScopeCommand: the calls of the one command that asked, as its intent
	// names it, until the intent ends.
	ScopeCommand
	// ScopeToken: every call of the token.
	ScopeToken
)

var (
	// ApprovalSession holds for every call of the token until the token ends.
	ApprovalSession = Approval{scope: ScopeToken}
	// ApprovalCommand holds for the one command that asked.
	ApprovalCommand = Approval{scope: ScopeCommand}
)

// ApprovalFor holds for every call of the token for d after the approval.
func ApprovalFor(d time.Duration) Approval { return Approval{scope: ScopeToken, hold: d} }

const (
	noneWord    = "none"
	sessionWord = "session"
	commandWord = "command"
)

// Needed says whether a use of the grant waits for an approval.
func (a Approval) Needed() bool { return a.scope != ScopeNone }

// Scope is which calls of the token the approval covers.
func (a Approval) Scope() Scope { return a.scope }

func (a Approval) String() string {
	switch {
	case a.scope == ScopeNone:
		return noneWord
	case a.scope == ScopeCommand:
		return commandWord
	case a.hold == 0:
		return sessionWord
	}
	return shortDuration(a.hold)
}

func parseApproval(s string) (Approval, error) {
	switch s {
	case sessionWord:
		return ApprovalSession, nil
	case commandWord:
		return ApprovalCommand, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return Approval{}, fmt.Errorf("%q must be %s, %s or a positive duration such as 15m", s, commandWord, sessionWord)
	}
	return ApprovalFor(d), nil
}

// MarshalJSON writes the approval as the policy files write it, so the
// control socket shows the words that the owner wrote.
func (a Approval) MarshalJSON() ([]byte, error) { return json.Marshal(a.String()) }

func (a *Approval) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if s == noneWord {
		*a = Approval{}
		return nil
	}
	got, err := parseApproval(s)
	if err != nil {
		return err
	}
	*a = got
	return nil
}

// stricterOf is the approval that lets through only what both a and b let
// through: the narrower scope and the shorter hold. No approval lets through
// the most, and a hold of 0 (until the token ends) is the longest.
func stricterOf(a, b Approval) Approval {
	if !a.Needed() {
		return b
	}
	if !b.Needed() {
		return a
	}
	m := Approval{scope: min(a.scope, b.scope), hold: shorterHold(a.hold, b.hold)}
	if m.scope == ScopeCommand {
		m.hold = 0
	}
	return m
}

func shorterHold(a, b time.Duration) time.Duration {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	}
	return min(a, b)
}

// Until is the moment an approval given at from stops holding, for a token
// that ends at tokenEnd (zero: it never ends). A command approval also ends
// with its intent, which the caller checks.
func (a Approval) Until(from, tokenEnd time.Time) time.Time {
	if a.hold > 0 {
		return from.Add(a.hold)
	}
	if tokenEnd.IsZero() {
		return time.Unix(0, math.MaxInt64)
	}
	return tokenEnd
}
