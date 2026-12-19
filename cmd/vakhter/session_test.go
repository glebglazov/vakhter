package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/control"
)

// tokenGatewayDouble is the control socket as a session token sees it: it issues
// tokens and lists the ones it knows.
type tokenGatewayDouble struct {
	mu     sync.Mutex
	store  *callers.Store
	issued []string // the sessions it issued for
	life   time.Duration
	err    error
}

func newTokenGatewayDouble(t *testing.T) *tokenGatewayDouble {
	return &tokenGatewayDouble{store: callers.Open(filepath.Join(t.TempDir(), "tokens.json")), life: 8 * time.Hour}
}

func (g *tokenGatewayDouble) List(context.Context) ([]control.TokenInfo, error) {
	ts, err := g.store.List()
	var out []control.TokenInfo
	for _, t := range ts {
		out = append(out, control.TokenInfo{ID: t.ID, Name: t.Name, Session: t.Session, Expires: t.Expires})
	}
	return out, err
}

func (g *tokenGatewayDouble) Issue(_ context.Context, as, session string) (control.IssueResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.err != nil {
		return control.IssueResult{}, g.err
	}
	if as != "coding" {
		return control.IssueResult{}, errors.New("wrong caller " + as)
	}
	g.issued = append(g.issued, session)
	tok, err := g.store.Issue(as, session, "", g.life, time.Now())
	return control.IssueResult{Token: tok, Expires: time.Now().Add(g.life)}, err
}

func TestAgentSessionReadsClaudeCodesEnv(t *testing.T) {
	for name, c := range map[string]struct {
		env     []string
		session string
		agent   bool
		err     bool
	}{
		"agent":           {[]string{"CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=5f1c-b2"}, "5f1c-b2", true, false},
		"owner's shell":   {[]string{"HOME=/x"}, "", false, false},
		"no session id":   {[]string{"CLAUDECODE=1"}, "", false, false},
		"not claude code": {[]string{"CLAUDECODE=0", "CLAUDE_CODE_SESSION_ID=s"}, "", false, false},
		"bad session id":  {[]string{"CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=a b"}, "", false, true},
		"launcher":        {[]string{"VAKHTER_SESSION=codex-1"}, "codex-1", true, false},
		"launcher wins":   {[]string{"VAKHTER_SESSION=claude-1", "CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=5f1c"}, "claude-1", true, false},
		"bad launcher":    {[]string{"VAKHTER_SESSION=../x"}, "", false, true},
	} {
		session, agent, err := agentSession(c.env)
		if session != c.session || agent != c.agent || (err != nil) != c.err {
			t.Errorf("%s: %q %v %v", name, session, agent, err)
		}
	}
}

func TestASessionGetsOneCodingTokenAndReusesIt(t *testing.T) {
	gw, dir := newTokenGatewayDouble(t), t.TempDir()
	first, err := sessionToken(context.Background(), gw, dir, "s-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	again, err := sessionToken(context.Background(), gw, dir, "s-1", time.Now())
	if err != nil || again != first {
		t.Fatalf("second call: %v", err)
	}
	if !slices.Equal(gw.issued, []string{"s-1"}) {
		t.Fatalf("issued for %v", gw.issued)
	}
	other, _ := sessionToken(context.Background(), gw, dir, "s-2", time.Now())
	if other == first || len(gw.issued) != 2 {
		t.Fatal("two sessions share a token")
	}
	fi, err := os.Stat(filepath.Join(dir, "s-1.token"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v", fi, err)
	}
}

func TestASessionGetsANewTokenWhenTheOldOneEndedOrTheGatewayForgotIt(t *testing.T) {
	gw, dir := newTokenGatewayDouble(t), t.TempDir()
	first, _ := sessionToken(context.Background(), gw, dir, "s-1", time.Now())

	// Time passes beyond the token's end.
	later, err := sessionToken(context.Background(), gw, dir, "s-1", time.Now().Add(9*time.Hour))
	if err != nil || later == first || len(gw.issued) != 2 {
		t.Fatalf("after expiry: %v, issued %v", err, gw.issued)
	}
	// The gateway no longer knows it: revoked.
	if _, err := gw.store.Revoke(func(callers.Token) bool { return true }); err != nil {
		t.Fatal(err)
	}
	third, err := sessionToken(context.Background(), gw, dir, "s-1", time.Now())
	if err != nil || third == later || len(gw.issued) != 3 {
		t.Fatalf("after revoke: %v, issued %v", err, gw.issued)
	}
}

// A harness holds its token for its whole run, so the gateway's end of the
// token decides, not the end at issue.
func TestATokenInUseOutlivesItsFirstEnd(t *testing.T) {
	gw, dir := newTokenGatewayDouble(t), t.TempDir()
	now := time.Now()
	first, _ := sessionToken(context.Background(), gw, dir, "s-1", now)
	if _, err := gw.store.Identify(first, now.Add(7*time.Hour)); err != nil { // the harness calls its model
		t.Fatal(err)
	}
	gw.life = 20 * time.Hour // another session's token, so the folder is cleaned
	sessionToken(context.Background(), gw, dir, "s-2", now.Add(9*time.Hour))
	again, err := sessionToken(context.Background(), gw, dir, "s-1", now.Add(9*time.Hour))
	if err != nil || again != first || !slices.Equal(gw.issued, []string{"s-1", "s-2"}) {
		t.Fatalf("%v, issued %v", err, gw.issued)
	}
}

func TestCallsThatStartTogetherShareOneToken(t *testing.T) {
	gw, dir := newTokenGatewayDouble(t), t.TempDir()
	var wg sync.WaitGroup
	tokens := make(chan string, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := sessionToken(context.Background(), gw, dir, "s-1", time.Now())
			if err != nil {
				t.Error(err)
			}
			tokens <- tok
		}()
	}
	wg.Wait()
	close(tokens)
	seen := map[string]bool{}
	for tok := range tokens {
		seen[tok] = true
	}
	if len(seen) != 1 || len(gw.issued) != 1 {
		t.Fatalf("%d tokens, issued %v", len(seen), gw.issued)
	}
}

func TestExpiredSessionFilesAreRemoved(t *testing.T) {
	gw, dir := newTokenGatewayDouble(t), t.TempDir()
	sessionToken(context.Background(), gw, dir, "old", time.Now())
	gw.life = 20 * time.Hour // the new token outlives the old one
	sessionToken(context.Background(), gw, dir, "new", time.Now().Add(9*time.Hour))
	if _, err := os.Stat(filepath.Join(dir, "old.token")); !os.IsNotExist(err) {
		t.Fatalf("the file of the ended session stays: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "new.token")); err != nil {
		t.Fatal(err)
	}
}

func TestAGatewayFailureNamesNoToken(t *testing.T) {
	gw := newTokenGatewayDouble(t)
	gw.err = errors.New("--as: the policy has no caller \"coding\"")
	dir := t.TempDir()
	_, err := useSessionTokenWith(t, gw, dir)
	if err == nil || !strings.Contains(err.Error(), "agent session s-1") || !strings.Contains(err.Error(), "no caller") {
		t.Fatalf("err = %v", err)
	}
}

// useSessionTokenWith runs the session step with a fake gateway.
func useSessionTokenWith(t *testing.T, gw tokenGateway, dir string) ([]string, error) {
	t.Helper()
	old := newGateway
	newGateway = func(string) tokenGateway { return gw }
	t.Cleanup(func() { newGateway = old })
	return useSessionToken(context.Background(), []string{"CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=s-1", "VAKHTER_TOKEN=vkt_owner"}, "unused", dir)
}

func TestRunGivesAnAgentItsOwnTokenInPlaceOfTheOwners(t *testing.T) {
	gw, dir := newTokenGatewayDouble(t), t.TempDir()
	env, err := useSessionTokenWith(t, gw, dir)
	if err != nil {
		t.Fatal(err)
	}
	var tokens []string
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "VAKHTER_TOKEN="); ok {
			tokens = append(tokens, v)
		}
	}
	if len(tokens) != 1 || tokens[0] == "vkt_owner" || !strings.HasPrefix(tokens[0], "vkt_") {
		t.Fatalf("tokens in the env: %d", len(tokens))
	}
	if who, err := gw.store.Identify(tokens[0], time.Now()); err != nil || who.Name != "coding" || who.Session != "s-1" {
		t.Fatalf("%+v %v", who, err)
	}
	// Not an agent: the env is untouched and the gateway is not asked.
	gw.issued = nil
	plain := []string{"VAKHTER_TOKEN=vkt_owner"}
	if got, err := useSessionToken(context.Background(), plain, "unused", dir); err != nil || !slices.Equal(got, plain) || len(gw.issued) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}

// A launcher removes the owner's token and names the session. The harness and
// the commands it starts then all get the one coding token of that session.
func TestALauncherSessionNeedsNoOwnerToken(t *testing.T) {
	gw, dir := newTokenGatewayDouble(t), t.TempDir()
	old := newGateway
	newGateway = func(string) tokenGateway { return gw }
	t.Cleanup(func() { newGateway = old })
	var tokens []string
	for _, env := range [][]string{
		{"VAKHTER_SESSION=claude-1"},
		{"VAKHTER_SESSION=claude-1", "CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=5f1c"},
	} {
		got, err := useSessionToken(context.Background(), env, "unused", dir)
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, strings.TrimPrefix(got[len(got)-1], "VAKHTER_TOKEN="))
	}
	if tokens[0] != tokens[1] || !slices.Equal(gw.issued, []string{"claude-1"}) {
		t.Fatalf("issued %v", gw.issued)
	}
	if who, err := gw.store.Identify(tokens[0], time.Now()); err != nil || who.Name != "coding" || who.Session != "claude-1" {
		t.Fatalf("%+v %v", who, err)
	}
}
