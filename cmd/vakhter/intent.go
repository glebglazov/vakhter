package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/proc"
	"github.com/glebglazov/vakhter/internal/proxy"
)

// intentWait bounds the registration: a slow gateway must not hold a command.
const intentWait = 3 * time.Second

// registerIntent tells the gateway what this command is and why it runs, and
// gives the ID that its calls carry. It registers only a command that gives a
// reason. An intent with no reason would serve nothing: the gateway refuses an
// agent with no reason, and a person knows what they ran. It also keeps the
// launcher of a harness, which runs it through vakhter run, from putting an
// intent in every token of the harness.
// command is nil when the command is the parent of this process, as the AWS
// CLI is of vakhter aws credentials; then the arguments come from the kernel.
// A failure prints a warning and gives "": the command still runs, and an
// approval on use then refuses an agent with no reason.
func registerIntent(ctx context.Context, socket string, environ, command []string, warn io.Writer) string {
	reason := envValue(environ, proxy.ReasonVar)
	token := envToken(environ)
	if reason == "" || token == "" {
		return ""
	}
	parent := command == nil
	if parent {
		command, _ = proc.Args(os.Getppid())
	}
	folder, _ := os.Getwd()
	label := sessionLabel(ctx, environ) // before the timeout below, which is for the gateway
	ctx, cancel := context.WithTimeout(ctx, intentWait)
	defer cancel()
	res, err := newIntentGateway(socket)(ctx, control.IntentArgs{
		Token: token, Command: command, Folder: folder, Reason: reason, Parent: parent,
		Label: label, Harness: sessionHarness(environ),
	})
	if err != nil {
		fmt.Fprintf(warn, "vakhter: the gateway does not know why this command runs: %v\n", err)
		return ""
	}
	return res.ID
}

// newIntentGateway is a variable so that a test puts its own gateway in place
// of the socket.
var newIntentGateway = func(socket string) func(context.Context, control.IntentArgs) (control.IntentResult, error) {
	return func(ctx context.Context, a control.IntentArgs) (control.IntentResult, error) {
		return control.Call[control.IntentResult](ctx, socket, "intent.register", a, nil)
	}
}

// envValue is the last value of name in environ, or "".
func envValue(environ []string, name string) string {
	v := ""
	for _, kv := range environ {
		if s, ok := strings.CutPrefix(kv, name+"="); ok {
			v = s
		}
	}
	return v
}
