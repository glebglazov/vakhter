package control

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/glebglazov/vakhter/internal/secrets"
)

// sourcesPolicy has a source that the owner reads (personal, 2 secrets) and
// one that the gateway reads (work, 1 secret).
const sourcesPolicy = `
sources:
  personal: {kind: 1password, account: my.1password.com, read_by: owner}
  work: {kind: 1password, account: w.1password.eu, read_by: gateway}
tools:
  github:
    hosts: [api.github.com]
    header: Authorization
    secrets:
      agent: {source: personal, reference: op://Gateway/github-agent/token}
      you: {source: personal, reference: op://Private/github-you/token}
  pagerduty:
    hosts: [api.pagerduty.com]
    header: Authorization
    secrets:
      account: {source: work, reference: op://Backend/pd/password}
callers:
  gleb:
    kind: human
    grants: {github: [agent, you], pagerduty: account}
`

// readLog is a gateway resolver that records each location it is asked for.
type readLog struct {
	mu   sync.Mutex
	read []string
}

func (l *readLog) resolve(_ context.Context, at secrets.Location) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.read = append(l.read, string(at.Reference))
	return "gw-" + string(at.Reference), nil
}

func (l *readLog) reads() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.read...)
}

func TestTheGatewayNeverReadsASourceThatTheOwnerReadsAndSaysHowToLoadIt(t *testing.T) {
	reads := &readLog{}
	r := newRig(t, map[string]string{"all.yaml": sourcesPolicy}, func(c *Config) { c.Resolve = reads.resolve })

	if got := reads.reads(); len(got) != 1 || got[0] != "op://Backend/pd/password" {
		t.Fatalf("the gateway read %v, want only the reference of the source that it reads", got)
	}
	st := result[Status](t, r.open(r.owner, "status", nil))
	if len(st.NotLoaded) != 2 || len(st.NotLoadedSources["personal"]) != 2 || len(st.NotLoadedSources["work"]) != 0 {
		t.Fatalf("not loaded: %+v", st)
	}
	for _, line := range st.NotLoaded {
		if !strings.Contains(line, "read by the owner: run vakhter secrets load") {
			t.Errorf("line %q does not say who reads it and the command", line)
		}
	}
	if len(st.OwnerSources) != 1 || st.OwnerSources[0] != "personal" {
		t.Errorf("owner sources: %v", st.OwnerSources)
	}
}
