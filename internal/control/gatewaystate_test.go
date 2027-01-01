package control

import (
	"encoding/json"
	"encoding/pem"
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
	for _, g := range result[[]GatewayState](t, r.open(r.owner, "gateways", GatewaysArgs{Secrets: true})) {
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

func TestAGatewayTellsTheOthersThatANewCAWaitsAndNotForWhichHosts(t *testing.T) {
	p := newPairedPair(t, func(c *Config) { c.CAWaits = c.Name == "hetzner-workbench" })
	v1 := p.mustApprove(1, p.next)
	if got := gatewaysSeenFrom(t, p.mac); *got["macbook-tds-1"].CAWaits || *got["hetzner-workbench"].CAWaits {
		t.Fatalf("no policy has a new host yet: %+v", got)
	}
	p.mustApprove(2, strings.Replace(p.next, "tools:\n", "tools:\n  github:\n    hosts: [api.github.com]\n    header: Authorization\n    secrets:\n      agent: {reference: op://TDS/github/token, gateways: [macbook-tds-1, hetzner-workbench]}\n", 1), v1)
	got := gatewaysSeenFrom(t, p.mac)
	if *got["macbook-tds-1"].CAWaits || !*got["hetzner-workbench"].CAWaits {
		t.Errorf("%+v", got)
	}
	if b, _ := json.Marshal(got); strings.Contains(string(b), "github.com") {
		t.Errorf("the state tells the policy: %s", b)
	}

	n := result[Status](t, p.hz.open(p.hz.owner, "status", nil)).NextCA
	result[CARenewResult](t, p.hz.open(p.hz.owner, "ca.trust", CATrustArgs{SHA1: n.SHA1}))
	if *gatewaysSeenFrom(t, p.mac)["hetzner-workbench"].CAWaits {
		t.Error("the CA waits after the switch")
	}
}

func TestAGatewayTellsTheOthersWhatNeedsItsOwnerAndNamesNoSecret(t *testing.T) {
	page := httptest.NewTLSServer(http.NotFoundHandler())
	defer page.Close()
	cert := filepath.Join(t.TempDir(), "approve.crt")
	p := newPairedPair(t, func(c *Config) {
		if c.Name == "hetzner-workbench" {
			c.PageCert = cert
		}
	})
	p.mustApprove(1, p.next)
	// Nobody ran vakhter secrets load, so the secrets of the owner are missing.
	missing := len(result[Status](t, p.hz.open(p.hz.owner, "status", nil)).NotLoaded)
	if g := gatewaysSeenFrom(t, p.mac)["hetzner-workbench"]; missing == 0 || g.NotLoaded != missing || g.PolicyWaits || !g.PageCertEnds.IsZero() {
		t.Fatalf("%d secrets are missing: %+v", missing, g)
	}

	// The renewal job writes the certificate while the daemon runs.
	leaf := page.Certificate()
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0o600)
	p.hz.stage(map[string]string{"all.yaml": strings.Replace(p.next, "duration: 1h", "duration: 3h", 1)})
	got := gatewaysSeenFrom(t, p.mac)
	if g := got["hetzner-workbench"]; !g.PolicyWaits || !g.PageCertEnds.Equal(leaf.NotAfter) {
		t.Errorf("%+v", g)
	}
	if g := got["macbook-tds-1"]; g.PolicyWaits || !g.PageCertEnds.IsZero() {
		t.Errorf("only the other gateway has these: %+v", g)
	}
	if b, _ := json.Marshal(got); strings.Contains(string(b), "op://") || strings.Contains(string(b), "duration") {
		t.Errorf("the state tells the policy: %s", b)
	}
}

// A gateway holds mu while it reads secrets, and 1Password can be slow.
func TestAGatewayTellsItsStateWhileItReadsSecrets(t *testing.T) {
	p := newStatePair(t)
	p.hz.srv.mu.Lock()
	defer p.hz.srv.mu.Unlock()
	if g := gatewaysSeenFrom(t, p.mac)["hetzner-workbench"]; g.Error != "" || g.CAWaits == nil {
		t.Errorf("%+v", g)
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
	p.answerInPlaceOf(t, "hetzner-workbench", h)
}

func (p *pairedPair) answerInPlaceOf(t *testing.T, name string, h http.HandlerFunc) {
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.urls[name] = srv.URL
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
	if _, err := p.mac.srv.TellState(p.hzKey.Sign(ask)); err == nil {
		t.Error("a recorded ask worked again")
	}
	log, _ := os.ReadFile(filepath.Join(p.mac.state, "audit.log"))
	if n := strings.Count(string(log), `"state.tell"`); n != 2 {
		t.Errorf("%d audit lines, want one for each refusal", n)
	}
}
