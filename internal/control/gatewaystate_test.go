package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newStatePair is a paired pair whose gateways run other programs.
func newStatePair(t *testing.T) *pairedPair {
	return newPairedPair(t, func(c *Config) { c.Program = Program{Commit: "commit-of-" + c.Name, Time: time.Unix(1000, 0).UTC()} })
}

func gatewaysSeenFrom(t *testing.T, r *rig) map[string]GatewayState {
	t.Helper()
	out := map[string]GatewayState{}
	for _, g := range result[[]GatewayState](t, r.open(r.owner, "gateways", nil)) {
		out[g.Name] = g
	}
	return out
}

func TestAGatewayAsksTheOthersOfItsRosterWhatTheyRun(t *testing.T) {
	p := newStatePair(t)
	p.mustApprove(1, p.next)
	got := gatewaysSeenFrom(t, p.mac)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	for name, g := range got {
		if g.Error != "" || g.Program.Commit != "commit-of-"+name || g.Policy != 1 || g.PolicyFiles == "" || g.PolicyLocal || g.Roster != 2 {
			t.Errorf("%s: %+v", name, g)
		}
	}
	if mac, hz := got["macbook-tds-1"], got["hetzner-workbench"]; mac.PolicyFiles != hz.PolicyFiles || mac.RosterHash != hz.RosterHash {
		t.Errorf("one policy and one roster with two hashes: %+v %+v", mac, hz)
	}

	// Only the version goes out, and no line of the policy.
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "op://") || strings.Contains(string(b), "coding") {
		t.Errorf("the state tells the policy: %s", b)
	}
}

func TestAGatewayThatDoesNotAnswerGetsItsReasonAndNoState(t *testing.T) {
	for _, c := range []struct {
		name string
		h    http.HandlerFunc
		old  bool
		want string
	}{
		{"an old vakhter has no such page", http.NotFound, true, "too old"},
		{"a refusal", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }, false, "refused"},
		{"no answer of vakhter", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<html>")) }, false, "cannot read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newStatePair(t)
			p.answerInPlaceOfHetzner(t, c.h)
			g := gatewaysSeenFrom(t, p.mac)["hetzner-workbench"]
			if g.Old != c.old || !strings.Contains(g.Error, c.want) || g.Program.Commit != "" {
				t.Errorf("%+v", g)
			}
		})
	}
}

func (p *pairedPair) answerInPlaceOfHetzner(t *testing.T, h http.HandlerFunc) {
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.urls["hetzner-workbench"] = srv.URL
}

// A program that takes the address of a gateway cannot speak for it, and an old
// answer of the gateway itself does not count.
func TestOnlyAFreshAnswerOfTheGatewayItselfCounts(t *testing.T) {
	p := newStatePair(t)
	state := GatewayState{Program: Program{Commit: "false"}}
	answer := func(from string, nonce func(ask string) string, sign func([]byte) any) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Payload []byte `json:"payload"`
			}
			json.NewDecoder(r.Body).Decode(&in)
			var ask relayMessage
			json.Unmarshal(in.Payload, &ask)
			b, _ := json.Marshal(relayMessage{Kind: stateKind, From: from, To: "macbook-tds-1", Nonce: nonce(ask.Nonce), Time: time.Now(), State: &state})
			json.NewEncoder(w).Encode(sign(b))
		}
	}
	same := func(n string) string { return n }
	byHz := func(b []byte) any { return p.hzKey.Sign(b) }
	for name, h := range map[string]http.HandlerFunc{
		"signed with another key": answer("hetzner-workbench", same, func(b []byte) any { return p.macKey.Sign(b) }),
		"an old answer":           answer("hetzner-workbench", func(string) string { return "old" }, byHz),
		"from another gateway":    answer("macbook-tds-1", same, func(b []byte) any { return p.macKey.Sign(b) }),
	} {
		p.answerInPlaceOfHetzner(t, h)
		if g := gatewaysSeenFrom(t, p.mac)["hetzner-workbench"]; g.Error == "" || g.Program.Commit != "" {
			t.Errorf("%s: %+v", name, g)
		}
	}
	p.answerInPlaceOfHetzner(t, answer("hetzner-workbench", same, byHz))
	if g := gatewaysSeenFrom(t, p.mac)["hetzner-workbench"]; g.Error != "" || g.Program.Commit != "false" {
		t.Errorf("a good answer: %+v", g)
	}
}

func TestAGatewayTellsItsStateOnlyToAGatewayThatSignedTheAsk(t *testing.T) {
	p := newStatePair(t)
	ask, _ := json.Marshal(relayMessage{Kind: stateAskKind, From: "hetzner-workbench", To: "macbook-tds-1", Nonce: "n", Time: time.Now()})
	if _, err := p.mac.srv.TellState(p.hzKey.Sign(ask)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.mac.srv.TellState(p.macKey.Sign(ask)); err == nil {
		t.Error("it told a caller with another key")
	}
	log, _ := os.ReadFile(filepath.Join(p.mac.state, "audit.log"))
	if n := strings.Count(string(log), `"state.tell"`); n != 1 {
		t.Errorf("%d audit lines, want one for the refusal only", n)
	}
}
