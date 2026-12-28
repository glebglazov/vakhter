package main

import (
	"os"
	"testing"
)

// TestMain clears the variables that make a process an agent session. A test
// that runs in an agent's shell would otherwise ask the real gateway for the
// token of that agent's session.
func TestMain(m *testing.M) {
	for _, v := range []string{"VAKHTER_SESSION", "CLAUDECODE", "CLAUDE_CODE_SESSION_ID", "VAKHTER_TOKEN", "VAKHTER_REASON", "VAKHTER_LABEL", "VAKHTER_LABEL_COMMAND", "VAKHTER_INTENT"} {
		os.Unsetenv(v)
	}
	os.Exit(m.Run())
}
