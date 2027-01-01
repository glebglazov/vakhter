package control

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/apns/apnstest"
	"github.com/glebglazov/vakhter/internal/approve"
)

// clockPair is a sync pair whose clock the test moves.
func clockPair(t *testing.T, more ...func(*Config)) (*pairedPair, func(time.Duration)) {
	var ahead atomic.Int64
	more = append(more, func(c *Config) { c.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) } })
	return newSyncPair(t, more...), func(d time.Duration) { ahead.Add(int64(d)) }
}

func compareLines(t *testing.T, r *rig, reason string) int {
	n := 0
	for _, l := range auditLines(t, r.state) {
		if why, _ := l["reason"].(string); l["op"] == "secrets.compare" && strings.Contains(why, reason) {
			n++
		}
	}
	return n
}

func TestTheSourceStopsGuessesAndTellsTheOwner(t *testing.T) {
	apple := apnstest.New()
	p, pass := clockPair(t, func(c *Config) { c.AppleClient = apple.Client() })
	key, _ := apnstest.NewKey(t)
	if err := p.mac.srv.apple.setKey(key); err != nil {
		t.Fatal(err)
	}
	if ans, status := p.phone.call(p.macURL, p.macKey.Public(), approve.AppPush, iphoneAddress); status != 200 || ans.Error != "" {
		t.Fatalf("register: %d %+v", status, ans)
	}
	right := p.hz.srv.relayValues("hetzner-workbench")
	wrong := slices.Clone(right)
	wrong[0].Value = "a guess"

	for i := range 10 {
		if _, same, err := p.compareOnMac(fmt.Sprint("wrong", i), wrong); err != nil || same == nil || *same {
			t.Fatalf("wrong code %d: %v %v", i, same, err)
		}
	}
	if st := result[Status](t, p.mac.open(p.mac.owner, "status", nil)); len(st.CompareWarnings) != 0 {
		t.Errorf("a warning below the limit: %+v", st.CompareWarnings)
	}
	for i := range 20 {
		if _, _, err := p.compareOnMac(fmt.Sprint("right", i), right); err == nil {
			t.Fatal("an answer after too many wrong codes shows which one is right")
		}
	}
	got := open(t, apple.Next(t))
	for got.Kind == requestClosed { // the send that made the pair
		got = open(t, apple.Next(t))
	}
	if got.Gateway != "macbook-tds-1" || !strings.HasPrefix(got.APS.Alert.Body, "hetzner-workbench sent many wrong codes") {
		t.Errorf("%+v", got)
	}
	// The notice goes with the audit line: one, and not one for each refused code.
	if n := compareLines(t, p.mac, "too many wrong codes"); n != 1 {
		t.Errorf("%d audit lines about the limit", n)
	}

	pass(time.Minute)
	if _, same, err := p.compareOnMac("later", right); err != nil || same == nil || !*same {
		t.Errorf("a minute later: %v %v", same, err)
	}
	if n := compareLines(t, p.mac, "holds the same values"); n != 1 {
		t.Errorf("%d audit lines for the right code", n)
	}

	p.mac.srv.wrong.warnings = nil
	p.mac.srv.loadCompareWarnings() // as after a restart
	st := result[Status](t, p.mac.open(p.mac.owner, "status", nil))
	if len(st.CompareWarnings) != 1 || st.CompareWarnings[0].Gateway != "hetzner-workbench" || st.CompareWarnings[0].Wrong != 10 {
		t.Errorf("%+v", st.CompareWarnings)
	}
	if g := gatewaysSeenFrom(t, p.hz)["macbook-tds-1"]; g.CompareWarnings != 1 {
		t.Errorf("seen from the other gateway: %+v", g)
	}
	pass(warningDays)
	if got := p.mac.srv.compareWarnings(); len(got) != 0 {
		t.Errorf("an old warning stays: %+v", got)
	}
}

// vakhter upgrade asks for the states every few seconds, also while the secrets
// differ after a rotation.
func TestAStateAskWithNoQuestionAboutSecretsSendsNoCode(t *testing.T) {
	p := newSyncPair(t)
	p.loadOnMac("rotated-token")
	for _, from := range []*rig{p.mac, p.hz} {
		for range maxWrongCodes + 2 {
			for _, g := range result[[]GatewayState](t, from.open(from.owner, "gateways", nil)) {
				if g.Error != "" || g.SecretsSame != nil {
					t.Fatalf("%+v", g)
				}
			}
		}
	}
	if n := compareLines(t, p.mac, ""); n != 0 || len(p.mac.srv.compareWarnings()) != 0 {
		t.Errorf("%d codes, warnings %+v", n, p.mac.srv.compareWarnings())
	}
	if g := gatewaysSeenFrom(t, p.mac)["hetzner-workbench"]; g.SecretsSame == nil || *g.SecretsSame {
		t.Errorf("the status does not say that they differ: %+v", g)
	}
}

// A receiver with an older vakhter compares at each state ask, also those of the
// upgrade that brings it this version. Who leaves out Secrets learns nothing.
func TestAnOlderReceiverGetsNoAnswerAndNoWarning(t *testing.T) {
	p := newSyncPair(t)
	right := p.hz.srv.relayValues("hetzner-workbench")
	wrong := slices.Clone(right)
	wrong[0].Value = "a guess"
	ask := func(nonce string, c secretsCompare) secretsCompare {
		b, _ := json.Marshal(relayMessage{Kind: compareAskKind, From: "hetzner-workbench", To: "macbook-tds-1", Nonce: nonce, Time: time.Now(), Compare: &c})
		signed, err := p.mac.srv.CompareSecrets(p.hzKey.Sign(b))
		if err != nil {
			t.Fatal(err)
		}
		var m relayMessage
		if err := json.Unmarshal(signed.Payload, &m); err != nil {
			t.Fatal(err)
		}
		return *m.Compare
	}
	for i := range maxWrongCodes + 2 {
		for name, values := range map[string][]HandoffValue{"right": right, "wrong": wrong} {
			nonce := fmt.Sprint(name, i)
			key := ask(nonce+"-key", secretsCompare{}).Key
			sealed, err := sealCode(nonce, values, key)
			if err != nil {
				t.Fatal(err)
			}
			if got := ask(nonce, secretsCompare{Key: key, Sealed: sealed}); got.Same != nil {
				t.Fatalf("a %s code got the answer %v", name, *got.Same)
			}
		}
	}
	if got := p.mac.srv.compareWarnings(); len(got) != 0 {
		t.Errorf("%+v", got)
	}
	if _, same, err := p.compareOnMac("a person asks", right); err != nil || same == nil || !*same {
		t.Errorf("the old codes counted: %v %v", same, err)
	}
}

// Who knows the limit guesses more slowly.
func TestSlowGuessesWarnToo(t *testing.T) {
	p, pass := clockPair(t)
	for i := range 100 {
		if n := len(p.mac.srv.compareWarnings()); n != 0 {
			t.Fatalf("a warning after %d", i)
		}
		if err := p.mac.srv.countCode("hetzner-workbench", false); err != nil {
			t.Fatalf("code %d: %v", i, err)
		}
		pass(10 * time.Second)
	}
	if got := p.mac.srv.compareWarnings(); len(got) != 1 || got[0].Wrong != 100 {
		t.Errorf("%+v", got)
	}
	// Right codes never count.
	for range 1000 {
		if err := p.mac.srv.countCode("macbook-tds-1", true); err != nil {
			t.Fatal(err)
		}
	}
}
