package control

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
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
	if compareLines(t, p.mac, "hetzner-workbench holds other values") == 0 || compareLines(t, p.mac, "hetzner-workbench holds the same values") == 0 {
		t.Error("the audit log lacks an answer")
	}
}

// compareAsk is what key signs as from, for a person who asked.
func compareAsk(key gatewaykey.Key, from, to, nonce string, c secretsCompare) gatewaykey.Signed {
	b, _ := json.Marshal(relayMessage{Kind: compareAskKind, From: from, To: to, Nonce: nonce, Time: time.Now(), Secrets: true, Compare: &c})
	return key.Sign(b)
}

// compareOnMac does both steps on the Mac as hetzner-workbench, over values.
func (p *pairedPair) compareOnMac(nonce string, values []HandoffValue) (key []byte, same *bool, err error) {
	p.t.Helper()
	step := func(nonce string, c secretsCompare) (secretsCompare, error) {
		signed, err := p.mac.srv.CompareSecrets(compareAsk(p.hzKey, "hetzner-workbench", "macbook-tds-1", nonce, c))
		var m relayMessage
		if err == nil {
			json.Unmarshal(signed.Payload, &m)
			return *m.Compare, nil
		}
		return secretsCompare{}, err
	}
	got, err := step(nonce+"-key", secretsCompare{})
	if err != nil {
		p.t.Fatal(err)
	}
	key = got.Key
	sealed, err := sealCode(nonce, values, key)
	if err != nil {
		p.t.Fatal(err)
	}
	got, err = step(nonce, secretsCompare{Key: key, Sealed: sealed})
	return key, got.Same, err
}

func TestOnlyAReceiverMayCompareAndACompareKeyWorksOnce(t *testing.T) {
	p := newSyncPair(t)
	values := p.hz.srv.relayValues("hetzner-workbench")
	key, same, err := p.compareOnMac("n1", values)
	if err != nil || same == nil || !*same {
		t.Fatalf("%v %v", same, err)
	}
	sealed, _ := sealCode("n2", values, key)
	for name, c := range map[string]struct {
		at  *rig
		ask gatewaykey.Signed
	}{
		"a key that was used":         {p.mac, compareAsk(p.hzKey, "hetzner-workbench", "macbook-tds-1", "n2", secretsCompare{Key: key, Sealed: sealed})},
		"a nonce that was used":       {p.mac, compareAsk(p.hzKey, "hetzner-workbench", "macbook-tds-1", "n1", secretsCompare{})},
		"a key of the wrong size":     {p.mac, compareAsk(p.hzKey, "hetzner-workbench", "macbook-tds-1", "n3", secretsCompare{Key: []byte("short")})},
		"signed by another gateway":   {p.mac, compareAsk(p.macKey, "hetzner-workbench", "macbook-tds-1", "n4", secretsCompare{})},
		"a gateway that gets nothing": {p.hz, compareAsk(p.macKey, "macbook-tds-1", "hetzner-workbench", "n5", secretsCompare{})},
	} {
		if _, err := c.at.srv.CompareSecrets(c.ask); err == nil {
			t.Errorf("%s worked", name)
		}
	}
}

func TestTheSourceForgetsACompareKeyThatNobodyUsed(t *testing.T) {
	p := newSyncPair(t)
	old := compareKeyWait
	compareKeyWait = 20 * time.Millisecond
	defer func() { compareKeyWait = old }()
	if _, err := p.mac.srv.CompareSecrets(compareAsk(p.hzKey, "hetzner-workbench", "macbook-tds-1", "n", secretsCompare{})); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the key is gone", func() bool {
		p.mac.srv.rmu.Lock()
		defer p.mac.srv.rmu.Unlock()
		return len(p.mac.srv.relay.compareKeys) == 0
	})
}

func TestTheSourceComparesOnlyWhatItSendsThere(t *testing.T) {
	p := newSyncPair(t)
	held := p.hz.srv.relayValues("hetzner-workbench")
	yes, no := true, false
	if len(held) < 2 {
		t.Fatal("the test needs two secrets")
	}
	with := func(change func(*HandoffValue)) []HandoffValue {
		out := slices.Clone(held)
		change(&out[0])
		return out
	}
	for name, c := range map[string]struct {
		values []HandoffValue
		want   *bool
	}{
		"nothing":           {nil, nil},
		"an unknown secret": {append(held[:len(held):len(held)], HandoffValue{ID: "other/secret", Reference: held[0].Reference}), nil},
		"another reference": {with(func(v *HandoffValue) { v.Reference = "op://Other/item/field" }), nil},
		"a part of them":    {held[:1], nil},
		"a renamed source":  {with(func(v *HandoffValue) { v.Source = "a new name of the source" }), &yes},
		"another value":     {with(func(v *HandoffValue) { v.Value = "old" }), &no},
	} {
		_, same, err := p.compareOnMac(name, c.values)
		if err != nil || (same == nil) != (c.want == nil) || same != nil && *same != *c.want {
			t.Errorf("%s: %v %v", name, same, err)
		}
	}

	// A source that lacks the strong secret must not answer about the weak one.
	p.mac.srv.mu.Lock()
	for id := range p.mac.srv.cur.Vault {
		if id.String() == held[1].ID {
			delete(p.mac.srv.cur.Vault, id)
		}
	}
	p.mac.srv.mu.Unlock()
	if _, same, err := p.compareOnMac("the source lacks one", held[:1]); err != nil || same != nil {
		t.Errorf("the source lacks one: %v %v", same, err)
	}
}

// A proxy that ends the TLS connection reads each message. It sees no value, no
// name of a secret and no code, only the answer.
func TestAProxySeesNoValueNameOrCodeInACompare(t *testing.T) {
	p := newSyncPair(t)
	var seen []string
	page := approve.Handler(p.mac.srv)
	p.answerInPlaceOf(t, "macbook-tds-1", func(w http.ResponseWriter, r *http.Request) {
		var in, out gatewaykey.Signed
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &in)
		r.Body, r.RemoteAddr = io.NopCloser(bytes.NewReader(body)), "100.100.1.2:40000"
		rec := httptest.NewRecorder()
		page.ServeHTTP(rec, r)
		json.Unmarshal(rec.Body.Bytes(), &out)
		if r.URL.Path != "/relay/cas" { // it goes on by itself, and has no secret
			seen = append(seen, string(in.Payload), string(out.Payload))
		}
		w.WriteHeader(rec.Code)
		w.Write(rec.Body.Bytes())
	})
	me, _ := p.hz.srv.self()
	if same, err := p.hz.srv.askCompare(t.Context(), me); err != nil || same == nil || !*same {
		t.Fatalf("%v %v", same, err)
	}
	if len(seen) != 4 {
		t.Fatalf("%d messages, want two asks and two answers", len(seen))
	}
	for _, m := range seen {
		for _, secret := range []string{"owner-you-token", "github", "op://", `"code"`} {
			if strings.Contains(m, secret) {
				t.Errorf("a message shows %s: %s", secret, m)
			}
		}
	}

	p.answerInPlaceOf(t, "macbook-tds-1", http.NotFound)
	if same, err := p.hz.srv.askCompare(t.Context(), me); same != nil || err != errOldGateway {
		t.Errorf("a source with an older vakhter: %v %v", same, err)
	}
}

// The name of the source goes into a command that the owner may copy.
func TestAGatewayCannotPutItsOwnWordsInPlaceOfItsSource(t *testing.T) {
	p := newSyncPair(t)
	p.answerInPlaceOf(t, "hetzner-workbench", func(w http.ResponseWriter, r *http.Request) {
		var in gatewaykey.Signed
		json.NewDecoder(r.Body).Decode(&in)
		var ask relayMessage
		json.Unmarshal(in.Payload, &ask)
		b, _ := json.Marshal(relayMessage{Kind: stateKind, From: "hetzner-workbench", To: "macbook-tds-1", Nonce: ask.Nonce, Time: time.Now(),
			State: &GatewayState{SecretsFrom: "x; rm -rf ~", SecretsSame: new(false)}})
		json.NewEncoder(w).Encode(p.hzKey.Sign(b))
	})
	if g := gatewaysSeenFrom(t, p.mac)["hetzner-workbench"]; g.Error != "" || g.SecretsFrom != "" || g.SecretsSame != nil {
		t.Errorf("%+v", g)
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
