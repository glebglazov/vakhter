package policy

import (
	"fmt"
	"math"
	"time"
)

// Approval says how long one approval on the phone lets a token use a grant.
// The zero value means the grant needs none. A positive value is that many
// nanoseconds from the approval; ApprovalSession is the rest of the token's
// life; ApprovalCommand is the one command that asked, as its intent names
// it.
type Approval time.Duration

const (
	ApprovalSession Approval = -1
	ApprovalCommand Approval = -2
)

const (
	sessionWord = "session"
	commandWord = "command"
)

// Needed says whether a use of the grant waits for an approval.
func (a Approval) Needed() bool { return a != 0 }

func (a Approval) String() string {
	switch {
	case a == 0:
		return "none"
	case a == ApprovalSession:
		return sessionWord
	case a == ApprovalCommand:
		return commandWord
	}
	return shortDuration(time.Duration(a))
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
		return 0, fmt.Errorf("%q must be %s, %s or a positive duration such as 15m", s, commandWord, sessionWord)
	}
	return Approval(d), nil
}

// reach orders approvals by how much they let through, from none (the most)
// to command (the least): one command lets through less than any duration.
// A smaller reach is a stricter approval.
func (a Approval) reach() time.Duration {
	switch {
	case a == 0:
		return math.MaxInt64
	case a == ApprovalSession:
		return math.MaxInt64 - 1
	case a == ApprovalCommand:
		return 0
	}
	return time.Duration(a)
}

// stricterOf is whichever of a and b lets less through.
func stricterOf(a, b Approval) Approval {
	if b.reach() < a.reach() {
		return b
	}
	return a
}

// Until is the moment an approval given at from stops holding, for a token
// that ends at tokenEnd (zero: it never ends). A command approval also ends
// with its intent, which the caller checks.
func (a Approval) Until(from, tokenEnd time.Time) time.Time {
	if a == ApprovalSession || a == ApprovalCommand {
		if tokenEnd.IsZero() {
			return time.Unix(0, math.MaxInt64)
		}
		return tokenEnd
	}
	return from.Add(time.Duration(a))
}
