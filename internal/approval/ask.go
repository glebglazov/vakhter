package approval

import (
	"fmt"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/policy"
)

// Ask is the facts of one call that waits for an approval on use: who asks,
// for which secret, with which command, and what an approval gives. The
// command, the folder, the reason and the label are claims of the caller,
// which the gateway made safe to show.
type Ask struct {
	Harness string // the agent program, such as claude; empty: not known
	Caller  string
	Label   string // the name that the agent session gave itself, or empty
	Session string

	Tool   string
	Secret string
	Method string
	Host   string
	Path   string
	Rule   string // the ask rule that the call matched, or empty

	Command     string
	CommandSeen bool // the gateway read the command from the kernel
	Folder      string
	Reason      string

	Scope AskScope
	Hold  int64 // seconds; 0: until the command or the token ends
}

// AskScope is what the approval of an Ask covers.
type AskScope string

const (
	AskCommand AskScope = "command" // the one command that asks
	AskReason  AskScope = "reason"  // each command of the token that gives this reason
	AskSession AskScope = "session" // each command of the token
)

// Text is the ask in words. Its first line names who asks and for which secret.
// Then come the facts of the call, and last the reason, under a heading that
// says nobody checked it.
func (a Ask) Text() string {
	secret := a.Tool + "/" + a.Secret
	var b strings.Builder
	fmt.Fprintf(&b, "%s asks for %s\n\n", a.asker(), secret)
	if a.Command != "" {
		source := "the vakhter client says"
		if a.CommandSeen {
			source = "seen by the gateway"
		}
		fmt.Fprintf(&b, "Command (%s): %s\n", source, a.Command)
	}
	if a.Folder != "" {
		fmt.Fprintf(&b, "Folder: %s\n", a.Folder)
	}
	if a.Session != "" {
		fmt.Fprintf(&b, "Session: %s\n", a.Session)
	}
	fmt.Fprintf(&b, "Call: %s %s%s\n", a.Method, a.Host, a.Path)
	if a.Rule != "" {
		fmt.Fprintf(&b, "Ask rule: %s\n", a.Rule)
	}
	if a.Reason != "" {
		fmt.Fprintf(&b, "\nThe agent says (not checked): %s\n", a.Reason)
	} else { // a person: an agent with no reason never gets to ask
		b.WriteString("\nNo reason given.\n")
	}
	fmt.Fprintf(&b, "\nApprove, and %s.", a.gives())
	return b.String()
}

// asker is the harness of an agent session, or the caller, with the label.
func (a Ask) asker() string {
	who := a.Harness
	if who == "" {
		who = a.Caller
	}
	if a.Label != "" {
		who += " · " + a.Label
	}
	return who
}

// gives says what an approval lets through, and until when.
func (a Ask) gives() string {
	who, hold := "this token", "until it ends"
	if a.Session != "" {
		who = "this session"
	}
	if a.Hold > 0 {
		hold = "for " + policy.ApprovalFor(time.Duration(a.Hold)*time.Second).HoldText()
	}
	switch a.Scope {
	case AskCommand:
		who, hold = "this command", "until it ends"
	case AskReason:
		who = "each command of " + who + " that gives this reason"
	}
	what := a.Tool + "/" + a.Secret
	if a.Rule != "" {
		what += " for the calls of this rule"
	}
	return fmt.Sprintf("%s may use %s %s", who, what, hold)
}
