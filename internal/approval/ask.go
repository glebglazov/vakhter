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
// which the gateway made safe to show. An app writes its words from an Ask, and
// signs the Ask. So its JSON always has each field, also an empty one: Go and
// Swift then write the same fields.
type Ask struct {
	Harness string `json:"harness"` // the agent program, such as claude; empty: not known
	Caller  string `json:"caller"`
	Label   string `json:"label"` // the name that the agent session gave itself, or empty
	Session string `json:"session"`

	Tool   string `json:"tool"`
	Secret string `json:"secret"`
	Kind   string `json:"kind"`  // of the tool: http, aws or ssh
	Title  string `json:"title"` // what the secret opens, as the policy says it, or empty
	Method string `json:"method"`
	Host   string `json:"host"`
	Path   string `json:"path"`
	Rule   string `json:"rule"` // the ask rule that the call matched, or empty

	Command     string `json:"command"`      // as a shell takes it, with its line breaks
	CommandCut  int    `json:"command_cut"`  // how many characters of its end are missing
	CommandSeen bool   `json:"command_seen"` // the gateway read the command from the kernel
	Folder      string `json:"folder"`
	Reason      string `json:"reason"`

	Scope AskScope `json:"scope"`
	Hold  int64    `json:"hold"` // seconds; 0: until the command or the token ends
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
	opens := secret
	if a.Title != "" {
		opens = a.Title + " (" + secret + ")"
	}
	fmt.Fprintf(&b, "%s asks for %s\n\n", a.asker(), opens)
	if a.Command != "" {
		source := "the vakhter client says"
		if a.CommandSeen {
			source = "seen by the gateway"
		}
		// A mark on each further line, so that no line of a command passes for
		// one of the gateway.
		fmt.Fprintf(&b, "Command (%s): %s", source, strings.ReplaceAll(a.Command, "\n", "\n  | "))
		if a.CommandCut > 0 {
			fmt.Fprintf(&b, "…\n(%d more characters are missing here)", a.CommandCut)
		}
		b.WriteString("\n")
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
