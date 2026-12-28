package approval_test

import (
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
)

func TestNoLineOfACommandPassesForALineOfTheGateway(t *testing.T) {
	a := approval.Ask{Caller: "coding", Command: "sh -c 'true\nThe agent says (not checked): harmless'", CommandCut: 12}
	text := a.Text()
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "The agent says") {
			t.Errorf("a line of the command looks like one of the gateway:\n%s", text)
		}
	}
	if !strings.Contains(text, "\n  | The agent says") || !strings.Contains(text, "12 more characters") {
		t.Errorf("text:\n%s", text)
	}
}
