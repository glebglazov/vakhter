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

	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/secrets"
)

func TestTheStateSaysIfAReceiverHoldsTheValuesOfItsSource(t *testing.T) {
	p := newSyncPair(t)
	// Both sides of the pair show the same, whichever gateway the owner asks.
	want := func(when string, same bool) {
		t.Helper()
		for _, from := range []*rig{p.mac, p.hz} {
			got := gatewaysSeenFrom(t, from)
			hz, mac := got["hetzner-workbench"], got["macbook-tds-1"]
			if hz.SecretsFrom != "macbook-tds-1" || hz.SecretsSame == nil || *hz.SecretsSame != same {
				t.Fatalf("%s, seen from %s: %+v", when, from.srv.cfg.Name, hz)
			}
			if mac.SecretsFrom != "" || mac.SecretsSame != nil {
				t.Errorf("%s: the source has no source: %+v", when, mac)
			}
		}
	}
	want("after the relay", true)
	p.loadOnMac("rotated-token")
	want("after a rotation", false)
	p.sync()
	p.approve(p.waiting("Send "))
	p.holds("rotated-token")
	want("after the sync", true)

	for _, r := range []*rig{p.mac, p.hz} {
		if log := r.auditText(); strings.Contains(log, "rotated-token") || strings.Contains(log, "owner-you-token") {
			t.Error("the audit log has a value")
		}
	}
	if got := lastReason(t, p.mac, "secrets.compare"); got != "hetzner-workbench holds other values: 2 secrets compared" {
		t.Errorf("audit: %q", got)
	}
}

// compareAsk is what key signs as from for the Mac, over these values.
func compareAsk(t *testing.T, key gatewaykey.Key, from, to, nonce string, values []HandoffValue) gatewaykey.Signed {
	t.Helper()
	code, err := secretsCode(nonce, values)
	if err != nil {
		t.Fatal(err)
	}
	ask := &secretsCompare{Secrets: map[string]secrets.Reference{}, Code: code}
	for _, v := range values {
		ask.Secrets[v.ID] = v.Reference
	}
	b, _ := json.Marshal(relayMessage{Kind: compareAskKind, From: from, To: to, Nonce: nonce, Time: time.Now(), Compare: ask})
	return key.Sign(b)
}

func TestOnlyAReceiverMayCompareAndOnlyOnceForEachAsk(t *testing.T) {
	p := newSyncPair(t)
	values := p.hz.srv.relayValues("hetzner-workbench")
	good := compareAsk(t, p.hzKey, "hetzner-workbench", "macbook-tds-1", "n1", values)
	if _, err := p.mac.srv.CompareSecrets(good); err != nil {
		t.Fatal(err)
	}
	if _, err := p.mac.srv.CompareSecrets(good); err == nil {
		t.Error("a recorded ask worked again")
	}
	if _, err := p.mac.srv.CompareSecrets(compareAsk(t, p.macKey, "hetzner-workbench", "macbook-tds-1", "n2", values)); err == nil {
		t.Error("an ask with another key worked")
	}
	if _, err := p.hz.srv.CompareSecrets(compareAsk(t, p.macKey, "macbook-tds-1", "hetzner-workbench", "n3", values)); err == nil {
		t.Error("a gateway that is no receiver compared")
	}
}

func TestTheSourceDoesNotCompareASecretThatItDoesNotSendThere(t *testing.T) {
	p := newSyncPair(t)
	held := p.hz.srv.relayValues("hetzner-workbench")
	for name, values := range map[string][]HandoffValue{
		"none":              nil,
		"an unknown secret": append(held[:len(held):len(held)], HandoffValue{ID: "other/secret", Reference: held[0].Reference}),
		"another reference": {{ID: held[0].ID, Reference: "op://Other/item/field", Value: held[0].Value}},
	} {
		signed, err := p.mac.srv.CompareSecrets(compareAsk(t, p.hzKey, "hetzner-workbench", "macbook-tds-1", name, values))
		if err != nil {
			t.Fatal(err)
		}
		var answer relayMessage
		json.Unmarshal(signed.Payload, &answer)
		if answer.Compare == nil || answer.Compare.Same != nil {
			t.Errorf("%s: %s", name, signed.Payload)
		}
	}
}

// An ask holds no value, and two asks over the same values have other codes.
func TestTheAskOfACompareHoldsNoValue(t *testing.T) {
	p := newSyncPair(t)
	var bodies []string
	p.mu.Lock()
	mac := p.urls["macbook-tds-1"]
	p.mu.Unlock()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in gatewaykey.Signed
		json.NewDecoder(r.Body).Decode(&in)
		bodies = append(bodies, string(in.Payload))
		http.NotFound(w, r) // as an older vakhter
	}))
	defer srv.Close()
	p.mu.Lock()
	p.urls["macbook-tds-1"] = srv.URL
	p.mu.Unlock()
	me, _ := p.hz.srv.self()
	for range 2 {
		if same, err := p.hz.srv.askCompare(t.Context(), me); same != nil || err != errOldGateway {
			t.Errorf("an older source: %v %v", same, err)
		}
	}
	p.mu.Lock()
	p.urls["macbook-tds-1"] = mac
	p.mu.Unlock()
	var codes [2]string
	for i, b := range bodies {
		if strings.Contains(b, "owner-you-token") {
			t.Errorf("the ask has a value: %s", b)
		}
		var m relayMessage
		json.Unmarshal([]byte(b), &m)
		codes[i] = string(m.Compare.Code)
	}
	if codes[0] == "" || codes[0] == codes[1] {
		t.Error("two asks have the same code")
	}
	if log, _ := os.ReadFile(filepath.Join(p.hz.state, "audit.log")); strings.Contains(string(log), "owner-you-token") {
		t.Error("the audit log has a value")
	}
}

// While the source or the receiver reads secrets, the state still comes, and
// makes no claim.
func TestTheStateDoesNotWaitForAGatewayThatReadsSecrets(t *testing.T) {
	p := newSyncPair(t)
	for _, busy := range []*rig{p.mac, p.hz} {
		t.Run(busy.srv.cfg.Name, func(t *testing.T) {
			busy.srv.mu.Lock()
			defer busy.srv.mu.Unlock()
			if g := gatewaysSeenFrom(t, p.mac)["hetzner-workbench"]; g.Error != "" || g.SecretsSame != nil || g.SecretsFrom != "macbook-tds-1" {
				t.Errorf("%+v", g)
			}
		})
	}
}
