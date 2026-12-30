package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/secrets"
)

const (
	driveRefresh = "rt-original-0123456789abcdef"
	driveID      = "client-id-0123456789"
	driveClient  = "client-secret-0123456789abcdef"
)

const drivePolicy = `
tools:
  drive:
    hosts: [api.drive.example]
    header: Authorization
    exchange:
      url: https://api.drive.example/oauth/token
      form:
        grant_type: refresh_token
        refresh_token: "{secret}"
        client_id: "{client_id}"
        client_secret: "{client_secret}"
    secrets:
      you:
        reference: op://Gateway/drive/refresh
        with: {client_id: op://Gateway/drive/id, client_secret: op://Gateway/drive/secret}
callers:
  gleb:
    kind: human
    grants: {drive/you: free}
`

// tokenServer is the fake token URL and API behind api.drive.example.
type tokenServer struct {
	mu        sync.Mutex
	forms     []url.Values
	expiresIn int    // seconds; 0 leaves the field out
	rotate    bool   // answers with a new refresh_token each time
	status    int    // 0: 200
	body      string // replaces the JSON answer when set
	delay     time.Duration
	apiAuths  []string
}

func (s *tokenServer) exchanges() []url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]url.Values(nil), s.forms...)
}

func (s *tokenServer) auths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.apiAuths...)
}

func shortTokenN(n int) string { return fmt.Sprintf("ya29.short-token-%d-0123456789", n) }

func (s *tokenServer) handle(w http.ResponseWriter, r *http.Request, _ *upstreamSeen) {
	if r.URL.Path == "/oauth/token" {
		r.ParseForm()
		time.Sleep(s.delay)
		s.mu.Lock()
		s.forms = append(s.forms, r.PostForm)
		n := len(s.forms)
		status, body := s.status, s.body
		answer := map[string]any{"access_token": shortTokenN(n), "token_type": "Bearer"}
		if s.expiresIn > 0 {
			answer["expires_in"] = s.expiresIn
		}
		if s.rotate {
			answer["refresh_token"] = fmt.Sprintf("rt-rotated-%d-0123456789abcdef", n)
		}
		s.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
		}
		if body != "" {
			io.WriteString(w, body)
			return
		}
		json.NewEncoder(w).Encode(answer)
		return
	}
	auth := r.Header.Get("Authorization")
	s.mu.Lock()
	s.apiAuths = append(s.apiAuths, auth)
	s.mu.Unlock()
	// The API echoes what it got, and a value that it should never have seen.
	io.WriteString(w, "auth="+auth+" leak="+driveClient+" rt="+driveRefresh)
}

func driveRig(t *testing.T, srv *tokenServer) *rig {
	t.Helper()
	resolver := func(_ context.Context, at secrets.Location) (string, error) {
		switch at.Reference {
		case "op://Gateway/drive/refresh":
			return driveRefresh, nil
		case "op://Gateway/drive/id":
			return driveID, nil
		case "op://Gateway/drive/secret":
			return driveClient, nil
		}
		t.Errorf("resolver asked for %s", at)
		return "", io.EOF
	}
	return newRigWith(t, drivePolicy, resolver, srv.handle)
}

// clock is a Now that a test moves.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newClock(r *rig) *clock {
	c := &clock{t: time.Now()}
	r.gw.Now = c.now
	return c
}

func (r *rig) drive(t *testing.T) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "https://api.drive.example/files", nil)
	req.Header.Set("Authorization", "Bearer "+r.token)
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestExchangeSendsTheFormAndPutsTheShortTokenInPlaceOfTheSecret(t *testing.T) {
	srv := &tokenServer{expiresIn: 3600}
	r := driveRig(t, srv)
	resp, body := r.drive(t)

	forms := srv.exchanges()
	if len(forms) != 1 {
		t.Fatalf("%d exchanges", len(forms))
	}
	want := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {driveRefresh}, "client_id": {driveID}, "client_secret": {driveClient}}
	if fmt.Sprint(forms[0]) != fmt.Sprint(want) {
		t.Fatalf("form %v, want %v", forms[0], want)
	}
	if got := srv.auths(); len(got) != 1 || got[0] != "Bearer "+shortTokenN(1) {
		t.Fatalf("API got %q", got)
	}
	// The short token, the refresh token and the client secret are all scrubbed.
	for _, leak := range []string{shortTokenN(1), driveRefresh, driveClient} {
		if strings.Contains(body, leak) {
			t.Fatalf("answer holds %q: %s", leak, body)
		}
	}
	if resp.StatusCode != 200 || !strings.Contains(body, "auth=Bearer "+Redacted) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	raw, _ := os.ReadFile(r.auditLog)
	for _, leak := range []string{shortTokenN(1), driveRefresh, driveClient, r.token} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("audit log holds a value: %s", raw)
		}
	}
}

func TestExchangeKeepsTheShortTokenUntilFiveMinutesBeforeItEnds(t *testing.T) {
	srv := &tokenServer{expiresIn: 3600}
	r := driveRig(t, srv)
	clk := newClock(r)

	r.drive(t)
	clk.advance(54*time.Minute + 59*time.Second) // 5m01s before the end
	r.drive(t)
	if n := len(srv.exchanges()); n != 1 {
		t.Fatalf("%d exchanges before the margin", n)
	}
	clk.advance(2 * time.Second) // 4m59s before the end
	r.drive(t)
	if n := len(srv.exchanges()); n != 2 {
		t.Fatalf("%d exchanges after the margin", n)
	}
	if got := srv.auths(); got[0] != "Bearer "+shortTokenN(1) || got[1] != "Bearer "+shortTokenN(1) || got[2] != "Bearer "+shortTokenN(2) {
		t.Fatalf("API got %q", got)
	}
}

func TestExchangeWithNoExpiryIsNotKept(t *testing.T) {
	srv := &tokenServer{}
	r := driveRig(t, srv)
	r.drive(t)
	r.drive(t)
	if n := len(srv.exchanges()); n != 2 {
		t.Fatalf("%d exchanges, want one for each call", n)
	}
}

func TestExchangeUsesTheRotatedRefreshTokenNext(t *testing.T) {
	srv := &tokenServer{expiresIn: 3600, rotate: true}
	r := driveRig(t, srv)
	clk := newClock(r)

	_, body := r.drive(t)
	if strings.Contains(body, "rt-rotated-1") {
		t.Fatalf("the rotated token is in an answer: %s", body)
	}
	clk.advance(56 * time.Minute) // the gateway token of the rig lasts 1 h
	r.drive(t)
	forms := srv.exchanges()
	if forms[0].Get("refresh_token") != driveRefresh || forms[1].Get("refresh_token") != "rt-rotated-1-0123456789abcdef" {
		t.Fatalf("refresh tokens %q then %q", forms[0].Get("refresh_token"), forms[1].Get("refresh_token"))
	}

	// A new value that the owner loads replaces the rotated one, and the old short token.
	state := r.gw.State()
	vault := secrets.Vault{}
	for id, v := range state.Vault {
		vault[id] = v
	}
	for id := range vault {
		if id.Part == "" {
			vault[id] = secrets.NewSecret("rt-loaded-again-0123456789abcdef")
		}
	}
	r.gw.Use(State{Policy: state.Policy, Vault: vault, CA: state.CA})
	r.drive(t)
	forms = srv.exchanges()
	if len(forms) != 3 || forms[2].Get("refresh_token") != "rt-loaded-again-0123456789abcdef" {
		t.Fatalf("after a reload: %v", forms)
	}
}

func TestExchangeOfManyCallsAtOnceRunsOnce(t *testing.T) {
	srv := &tokenServer{expiresIn: 3600, delay: 300 * time.Millisecond}
	r := driveRig(t, srv)

	var wg sync.WaitGroup
	var mu sync.Mutex
	var statuses []int
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, _ := r.drive(t)
			mu.Lock()
			statuses = append(statuses, resp.StatusCode)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if n := len(srv.exchanges()); n != 1 {
		t.Fatalf("%d exchanges for 12 concurrent calls", n)
	}
	for _, s := range statuses {
		if s != 200 {
			t.Fatalf("statuses %v", statuses)
		}
	}
	for _, a := range srv.auths() {
		if a != "Bearer "+shortTokenN(1) {
			t.Fatalf("API got %q", srv.auths())
		}
	}
}

func TestAFailedExchangeIs502WithNoDetailAndTheNextCallTriesAgain(t *testing.T) {
	srv := &tokenServer{expiresIn: 3600, status: 400, body: `{"error":"invalid_grant","hint":"` + driveRefresh + `"}`}
	r := driveRig(t, srv)

	resp, body := r.drive(t)
	if resp.StatusCode != 502 || strings.TrimSpace(body) != "vakhter: exchange failed" || len(srv.auths()) != 0 {
		t.Fatalf("%d %q, API calls %d", resp.StatusCode, body, len(srv.auths()))
	}
	srv.mu.Lock()
	srv.status, srv.body = 0, ""
	srv.mu.Unlock()
	if resp, _ := r.drive(t); resp.StatusCode != 200 || len(srv.exchanges()) != 2 {
		t.Fatalf("status %d after %d exchanges", resp.StatusCode, len(srv.exchanges()))
	}
	entries := readAudit(t, r.auditLog)
	if entries[0]["outcome"] != "error" || entries[0]["reason"] != "exchange failed: exchange answered 400" || entries[0]["status"] != float64(502) {
		t.Fatalf("audit %v", entries[0])
	}
	raw, _ := os.ReadFile(r.auditLog)
	if strings.Contains(string(raw), driveRefresh) {
		t.Fatal("audit log holds the refresh token")
	}
}

func TestAnExchangeAnswerWithNoTokenFieldIs502(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":       "<html>",
		"no field":       `{"token":"x"}`,
		"empty field":    `{"access_token":""}`,
		"field a number": `{"access_token":5}`,
	} {
		r := driveRig(t, &tokenServer{body: body})
		if resp, _ := r.drive(t); resp.StatusCode != 502 {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
}

func TestExchangeReadsTheNamedTokenFieldAndAStringExpiry(t *testing.T) {
	a, err := parseAnswer([]byte(`{"jwt":"abc","expires_in":"7200","refresh_token":"new"}`), "jwt")
	if err != nil || a.token != "abc" || a.expiresIn != 2*time.Hour || a.refreshToken != "new" {
		t.Fatalf("%+v %v", a, err)
	}
}
