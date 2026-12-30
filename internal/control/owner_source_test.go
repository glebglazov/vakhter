package control

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
    grants: {github/agent: free, github/you: free, pagerduty/account: free}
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

// load asks secrets.load as the owner and, when a proof is asked, gives it.
func (r *rig) load(t *testing.T, args LoadArgs) (LoadResult, Challenge) {
	t.Helper()
	s := r.open(r.owner, "secrets.load", args)
	var ch Challenge
	if rep := s.next(); rep.Challenge != nil {
		ch = *rep.Challenge
		if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
			t.Fatal(err)
		}
		return result[LoadResult](t, s), ch
	} else if rep.Error != "" {
		t.Fatalf("secrets.load: %s", rep.Error)
	} else if err := json.Unmarshal(rep.Result, &LoadResult{}); err != nil {
		t.Fatal(err)
	}
	return LoadResult{}, ch
}

func (r *rig) needs(args NeedsArgs) NeedsResult {
	r.t.Helper()
	return result[NeedsResult](r.t, r.open(r.owner, "secrets.needs", args))
}

func (r *rig) held(id secrets.ID) (string, bool) {
	r.srv.mu.Lock()
	defer r.srv.mu.Unlock()
	v, ok := r.srv.cur.Vault[id]
	return v.Value(), ok
}

var ownerValues = []LoadValue{
	{Source: "personal", Reference: "op://Gateway/github-agent/token", Value: "owner-agent-token"},
	{Source: "personal", Reference: "op://Private/github-you/token", Value: "owner-you-token"},
}

func TestNeedsListsTheGrantedReferencesThatAreNotLoadedBySourceAndRefreshListsAll(t *testing.T) {
	r := newRig(t, map[string]string{"all.yaml": sourcesPolicy}, func(c *Config) { c.Resolve = (&readLog{}).resolve })
	got := r.needs(NeedsArgs{})
	if len(got.Sources) != 1 || got.Sources[0].Source.Name != "personal" || got.Sources[0].Source.ReadBy != secrets.ByOwner ||
		got.Sources[0].Source.Account != "my.1password.com" || len(got.Sources[0].Needs) != 2 ||
		got.Sources[0].Needs[0] != (Need{ID: "github/agent", Reference: "op://Gateway/github-agent/token"}) {
		t.Fatalf("needs: %+v", got)
	}
	all := r.needs(NeedsArgs{Refresh: true})
	if len(all.Sources) != 2 || all.Sources[1].Source.Name != "work" || all.Sources[1].Source.ReadBy != secrets.ByGateway || len(all.Sources[1].Needs) != 1 {
		t.Fatalf("needs with refresh: %+v", all)
	}
	if one := r.needs(NeedsArgs{Sources: []string{"work"}}); len(one.Sources) != 0 {
		t.Fatalf("work is loaded already: %+v", one)
	}
	if err := r.open(r.owner, "secrets.needs", NeedsArgs{Sources: []string{"nope"}}).errorText(); !strings.Contains(err, `no source "nope"`) {
		t.Fatalf("err = %q", err)
	}
	// Root may ask too, and no proof is asked of either.
	if got := result[NeedsResult](t, r.open(0, "secrets.needs", nil)); len(got.Sources) != 1 {
		t.Fatalf("root: %+v", got)
	}
}

func TestLoadNeedsAProofThenHoldsTheOwnersValuesInMemoryOnly(t *testing.T) {
	r := newRig(t, map[string]string{"all.yaml": sourcesPolicy}, func(c *Config) { c.Resolve = (&readLog{}).resolve })
	res, ch := r.load(t, LoadArgs{Values: ownerValues})
	if !strings.HasPrefix(ch.Text, "Load 2 secrets: personal 2.") {
		t.Errorf("challenge: %q", ch.Text)
	}
	if res.Loaded["personal"] != 2 || len(res.Failed) != 0 {
		t.Fatalf("result: %+v", res)
	}
	if v, ok := r.held(secrets.ID{Tool: "github", Name: "you"}); !ok || v != "owner-you-token" {
		t.Fatalf("held value: %q %v", v, ok)
	}
	if st := result[Status](t, r.open(r.owner, "status", nil)); len(st.NotLoaded) != 0 {
		t.Fatalf("still not loaded: %v", st.NotLoaded)
	}
	// A value is never in the audit log or on disk; the entry names sources and counts.
	var entry map[string]any
	for _, l := range auditLines(t, r.state) {
		if l["op"] == "secrets.load" && l["outcome"] == "done" {
			entry = l
		}
	}
	if entry == nil || entry["reason"] != "loaded 2 secrets: personal 2" {
		t.Fatalf("audit entry: %v", entry)
	}
	filepath.WalkDir(r.state, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if data, _ := os.ReadFile(path); strings.Contains(string(data), "owner-you-token") || strings.Contains(string(data), "owner-agent-token") {
				t.Errorf("a value is on disk in %s", path)
			}
		}
		return nil
	})
	// Nothing is left to load.
	if _, ch := r.load(t, LoadArgs{}); ch.Nonce != "" {
		t.Errorf("a load with nothing to load asked for a proof")
	}
}

func TestLoadDoesNothingWithoutTheProof(t *testing.T) {
	r := newRig(t, map[string]string{"all.yaml": sourcesPolicy}, func(c *Config) { c.Resolve = (&readLog{}).resolve })
	s := r.open(r.owner, "secrets.load", LoadArgs{Values: ownerValues})
	s.challenge() // an agent that runs as the owner cannot give the proof
	if err := s.errorText(); !strings.Contains(err, "no proof came in time") {
		t.Fatalf("err = %q", err)
	}
	if _, ok := r.held(secrets.ID{Tool: "github", Name: "you"}); ok {
		t.Fatal("a value was loaded with no proof")
	}
}

func TestLoadRefusesAValueForAReferenceThatTheGatewayDoesNotNeed(t *testing.T) {
	r := newRig(t, map[string]string{"all.yaml": sourcesPolicy}, func(c *Config) { c.Resolve = (&readLog{}).resolve })
	for name, val := range map[string]LoadValue{
		"a reference that no grant names":       {Source: "personal", Reference: "op://Private/other/token", Value: "x"},
		"a source that the gateway reads":       {Source: "work", Reference: "op://Backend/pd/password", Value: "x"},
		"a known reference of the wrong source": {Source: "work", Reference: "op://Private/github-you/token", Value: "x"},
	} {
		got := r.open(r.owner, "secrets.load", LoadArgs{Values: append([]LoadValue{ownerValues[0]}, val)}).errorText()
		if !strings.Contains(got, "refused: the gateway does not need a value") || strings.Contains(got, `"x"`) {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := r.open(r.owner, "secrets.load", LoadArgs{Values: []LoadValue{{Source: "personal", Reference: ownerValues[0].Reference}}}).errorText(); !strings.Contains(got, "is empty") {
		t.Errorf("an empty value: %q", got)
	}
	if _, ok := r.held(secrets.ID{Tool: "github", Name: "agent"}); ok {
		t.Fatal("a refused load left a value")
	}
}

func TestLoadHoldsAValueAcrossPolicyChangesAndRefreshReplacesIt(t *testing.T) {
	reads := &readLog{}
	r := newRig(t, map[string]string{"all.yaml": sourcesPolicy}, func(c *Config) { c.Resolve = reads.resolve })
	r.load(t, LoadArgs{Values: ownerValues})

	// A removal applies at once and builds the state again.
	narrow := strings.Replace(sourcesPolicy, "grants: {github/agent: free, github/you: free, pagerduty/account: free}", "grants: {github/you: free, pagerduty/account: free}", 1)
	if res := r.removeNow(map[string]string{"all.yaml": narrow}); !res.Applied {
		t.Fatalf("stage: %+v", res)
	}
	if v, ok := r.held(secrets.ID{Tool: "github", Name: "you"}); !ok || v != "owner-you-token" {
		t.Fatalf("a value was lost in a policy change: %q %v", v, ok)
	}
	if st := result[Status](t, r.open(r.owner, "status", nil)); len(st.NotLoaded) != 0 {
		t.Fatalf("not loaded after the change: %v", st.NotLoaded)
	}
	if n := len(reads.reads()); n != 1 {
		t.Fatalf("a policy change read %d times, want the 1 read of the start", n)
	}

	// Refresh: the owner's new value replaces the held one, and the gateway reads its own source again.
	res, ch := r.load(t, LoadArgs{Refresh: true, Values: []LoadValue{{Source: "personal", Reference: "op://Private/github-you/token", Value: "rotated"}}})
	if !strings.HasPrefix(ch.Text, "Reload 2 secrets: personal 1, work 1.") {
		t.Errorf("challenge: %q", ch.Text)
	}
	if res.Loaded["personal"] != 1 || res.Loaded["work"] != 1 || len(res.Failed) != 0 {
		t.Fatalf("result: %+v", res)
	}
	if v, _ := r.held(secrets.ID{Tool: "github", Name: "you"}); v != "rotated" {
		t.Fatalf("value after refresh: %q", v)
	}
	if n := len(reads.reads()); n != 2 {
		t.Fatalf("refresh made %d reads in all, want 2", n)
	}
}

func TestARefreshThatFailsToReadAGatewaySourceKeepsTheValueAndNamesTheFailure(t *testing.T) {
	var fail atomic.Bool
	r := newRig(t, map[string]string{"all.yaml": sourcesPolicy}, func(c *Config) {
		c.Resolve = func(_ context.Context, at secrets.Location) (string, error) {
			if fail.Load() {
				return "", errors.New("the secret zero was revoked")
			}
			return "gw", nil
		}
	})
	fail.Store(true)
	res, _ := r.load(t, LoadArgs{Refresh: true, Sources: []string{"work"}})
	if len(res.Failed) != 1 || !strings.Contains(res.Failed[0], "the secret zero was revoked") || res.Loaded["work"] != 1 {
		t.Fatalf("result: %+v", res)
	}
	if v, ok := r.held(secrets.ID{Tool: "pagerduty", Name: "account"}); !ok || v != "gw" {
		t.Fatalf("the working value was dropped: %q %v", v, ok)
	}
}

// agentOnlyPolicy grants github/agent only; sourcesPolicy adds github/you.
var agentOnlyPolicy = strings.Replace(sourcesPolicy, "grants: {github/agent: free, github/you: free, pagerduty/account: free}", "grants: {github/agent: free, pagerduty/account: free}", 1)

func (r *rig) approve(t *testing.T, args ApproveArgs) (StageResult, Challenge) {
	t.Helper()
	s := r.open(r.owner, "policy.approve", args)
	ch := s.challenge()
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	return result[StageResult](t, s), ch
}

func TestApproveLoadsTheOwnersNewSecretsUnderTheOneProof(t *testing.T) {
	r := newRig(t, map[string]string{"all.yaml": agentOnlyPolicy}, func(c *Config) { c.Resolve = (&readLog{}).resolve })
	r.load(t, LoadArgs{Values: ownerValues[:1]})
	if got := r.open(r.owner, "secrets.needs", NeedsArgs{Staged: true}).errorText(); !strings.Contains(got, "no policy change") {
		t.Fatalf("needs with nothing staged: %q", got)
	}
	r.stage(map[string]string{"all.yaml": sourcesPolicy})

	// It lists the owner's secrets that the staged policy adds, and no other.
	got := r.needs(NeedsArgs{Staged: true})
	if len(got.Sources) != 1 || got.Sources[0].Source.Name != "personal" || len(got.Sources[0].Needs) != 1 ||
		got.Sources[0].Needs[0] != (Need{ID: "github/you", Reference: "op://Private/github-you/token"}) {
		t.Fatalf("staged needs: %+v", got)
	}

	res, ch := r.approve(t, ApproveArgs{Values: ownerValues[1:]})
	if !strings.Contains(ch.Text, "+      github/you: free\n") || !strings.Contains(ch.Text, "\n--- /dev/null\n+++ b/loads\n@@ -0,0 +1,1 @@\n+github/you: personal\n") {
		t.Errorf("challenge: %q", ch.Text)
	}
	if !res.Applied || res.Loaded["personal"] != 1 {
		t.Fatalf("result: %+v", res)
	}
	if v, ok := r.held(secrets.ID{Tool: "github", Name: "you"}); !ok || v != "owner-you-token" {
		t.Fatalf("held value: %q %v", v, ok)
	}
	if st := result[Status](t, r.open(r.owner, "status", nil)); len(st.NotLoaded) != 0 {
		t.Fatalf("not loaded after the approval: %v", st.NotLoaded)
	}
	var reason any
	for _, l := range auditLines(t, r.state) {
		if l["op"] == "policy.approve" && l["outcome"] == "reloaded" {
			reason = l["reason"]
		}
	}
	if reason != "loaded 1 secret: personal 1" {
		t.Errorf("audit reason: %v", reason)
	}
}

func TestApproveRefusesValuesThatTheStagedPolicyDoesNotNeed(t *testing.T) {
	r := newRig(t, map[string]string{"all.yaml": agentOnlyPolicy}, func(c *Config) { c.Resolve = (&readLog{}).resolve })
	r.load(t, LoadArgs{Values: ownerValues[:1]})
	r.stage(map[string]string{"all.yaml": sourcesPolicy})
	for name, vals := range map[string][]LoadValue{
		"a secret that is held":      ownerValues[:1],
		"a reference nobody grants":  {{Source: "personal", Reference: "op://Private/other/token", Value: "x"}},
		"a source the gateway reads": {{Source: "work", Reference: "op://Backend/pd/password", Value: "x"}},
		"an empty value":             {{Source: "personal", Reference: ownerValues[1].Reference}},
	} {
		got := r.open(r.owner, "policy.approve", ApproveArgs{Values: vals}).errorText()
		if got == "" || strings.Contains(got, `"x"`) {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := r.open(r.owner, "policy.approve", ApproveArgs{Values: ownerValues[:1]}).errorText(); !strings.Contains(got, "run policy approve again") {
		t.Errorf("the refusal does not say to run again: %q", got)
	}
	if _, ok := r.held(secrets.ID{Tool: "github", Name: "you"}); ok {
		t.Fatal("a refused approval left a value")
	}
}
