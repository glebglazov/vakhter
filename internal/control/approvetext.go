package control

import (
	"fmt"
	"slices"
	"strings"

	"github.com/glebglazov/vakhter/internal/secrets"
	"github.com/glebglazov/vakhter/internal/textdiff"
)

// The approval text of a policy change is one header line and then a unified
// diff (ADR 0067). The diff has the policy files first, and then two files
// that are not in the policy folder: what the same proof loads, and the
// gateway CA that it makes. Every line of it is a line of a file, so the text
// has no sentence that a new kind of change could add to.
const (
	// loadsFile lists each secret that the approve loads from the values
	// that the owner sends, with its source: names only, never a value.
	loadsFile = "loads"
	// caFile is the gateway CA: its SHA-1 and the hosts that it covers.
	caFile = "gateway-ca"
	// madeAfterTheTap stands for the SHA-1 of a CA that the proof makes: it
	// does not exist before the proof, and each gateway makes its own.
	madeAfterTheTap = "(made after the tap)"
)

// approvalHeader is the first line of the text of a policy approve. The
// phone notice shows it. It names the gateway, for a tap on its approval page
// counts there only.
func approvalHeader(gateway, files string) string {
	if gateway == "" {
		return "policy approve: files " + files
	}
	return fmt.Sprintf("policy approve on %s: files %s", gateway, files)
}

// loadsText is the loads file for the secrets that covered names, by ID.
func loadsText(covered map[secrets.ID]string) string {
	lines := make([]string, 0, len(covered))
	for id, source := range covered {
		lines = append(lines, id.String()+": "+source)
	}
	slices.Sort(lines)
	return joinLines(lines)
}

// caText is the gateway-ca file of a CA with that SHA-1 for those hosts.
func caText(sha1 string, hosts []string) string {
	lines := []string{"sha1: " + sha1, "covers:"}
	for _, h := range hosts {
		lines = append(lines, "  - "+h)
	}
	return joinLines(lines)
}

func joinLines(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// fileDiff is the diff of one file that is not in the policy folder. An empty
// old is a file that comes from /dev/null.
func fileDiff(name, old, next string) []string {
	from := map[string]string{}
	if old != "" {
		from[name] = old
	}
	return textdiff.Unified(from, map[string]string{name: next})
}
