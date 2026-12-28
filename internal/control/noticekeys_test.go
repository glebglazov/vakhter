package control

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
)

// noticeKeyOf is a notice key as an iPhone makes it, and how it opens words.
func noticeKeyOf(t *testing.T) (approve.NoticeKey, func(p applePayload) approval.Ask) {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := approval.ParsePublic("p256:" + base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	return approve.NoticeKey{Key: pub}, func(p applePayload) approval.Ask {
		t.Helper()
		key, err := hpke.NewDHKEMPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("vakhter/notice-words/1\n"+p.Gateway+"\n"+p.Request), p.Words)
		if err != nil {
			t.Fatal(err)
		}
		var a approval.Ask
		if err := json.Unmarshal(plain, &a); err != nil {
			t.Fatal(err)
		}
		return a
	}
}

func TestOnlyTheAppCanReadWhatARequestIsAbout(t *testing.T) {
	h := newAppleHub(t, noPasskey)
	mac := h.macKey.Public()
	if !h.app.pull(h.macURL, mac, approve.PullRequest{}).NoticeKey {
		t.Error("the Mac sends its notices to the hub, and does not ask for the notice key")
	}
	key, words := noticeKeyOf(t)
	for range 2 { // the app gives it at each start
		if ans, status := h.app.call(h.macURL, mac, approve.AppNoticeKey, key); status != 200 || ans.Error != "" {
			t.Fatalf("%d %+v", status, ans)
		}
	}
	log, _ := os.ReadFile(filepath.Join(h.mac.state, "audit.log"))
	if strings.Count(string(log), `"app.notice-key"`) != 1 {
		t.Errorf("the audit log:\n%s", log)
	}

	ctx, cancel := context.WithCancel(t.Context())
	go h.mac.srv.Require(ctx, useRequest("tok-aaaa", policy.ApprovalFor(10*time.Minute)))
	sent := h.apple.Next(t)
	p := open(t, sent)
	if p.APS.Alert.Body != "A request waits for you." || p.APS.Mutable != 1 {
		t.Errorf("%s", sent.Body)
	}
	if a := words(p); a.Caller != "coding" || a.Tool != "openai" || a.Secret != "work" {
		t.Errorf("the words: %+v", a)
	}
	for _, word := range []string{"openai", "coding"} {
		if strings.Contains(sent.Body, word) {
			t.Errorf("Apple can read %q", word)
		}
	}
	if len(sent.Body) > 4096 {
		t.Errorf("a notice of %d bytes: Apple takes 4096", len(sent.Body))
	}
	cancel()
	if p := open(t, h.apple.Next(t)); p.Kind != requestClosed || p.Words != nil || p.APS.Mutable != 0 {
		t.Errorf("the close: %+v", p)
	}

	// The key stays after a start, and goes with the app.
	again, err := openNoticeKeys(h.mac.state)
	if err != nil {
		t.Fatal(err)
	}
	now := h.mac.srv.rosterNow()
	if sealed, err := again.seal(now, approval.Ask{}, "mac", "n"); err != nil || len(sealed) != 1 {
		t.Errorf("after a start: %d %v", len(sealed), err)
	}
	now.Approvers = nil
	if sealed, _ := again.seal(now, approval.Ask{}, "mac", "n"); len(sealed) != 0 {
		t.Error("an app off the roster gets the words")
	}
}

// readAlong gives fn the message in each call to the hub.
type readAlong struct {
	http.RoundTripper
	fn func(message string)
}

func (r readAlong) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/relay/notice" {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		var signed gatewaykey.Signed
		if err := json.Unmarshal(body, &signed); err != nil {
			return nil, err
		}
		r.fn(string(signed.Payload))
	}
	return r.RoundTripper.RoundTrip(req)
}

func TestTheHubCannotReadARequestThatOnlyTheAppsApprove(t *testing.T) {
	got := make(chan string, 4)
	h := newAppleHub(t, noPasskey, func(c *Config) {
		client := *c.RelayClient
		client.Transport = readAlong{client.Transport, func(m string) { got <- m }}
		c.RelayClient = &client
	})
	key, _ := noticeKeyOf(t)
	h.app.call(h.macURL, h.macKey.Public(), approve.AppNoticeKey, key)
	go h.mac.srv.Require(t.Context(), useRequest("tok-aaaa", policy.ApprovalFor(10*time.Minute)))
	h.apple.Next(t)
	message := <-got
	if !strings.Contains(message, `"sealed"`) {
		t.Errorf("no encrypted words: %s", message)
	}
	for _, word := range []string{"openai", "coding"} {
		if strings.Contains(message, word) {
			t.Errorf("the hub can read %q: %s", word, message)
		}
	}
}

func TestABrokenFileOfNoticeKeysOnlyLosesTheKeys(t *testing.T) {
	h := newAppleHub(t)
	key, _ := noticeKeyOf(t)
	now := h.mac.srv.rosterNow()
	for _, content := range []string{"null", "{", `{"x": 1}`} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "notice-keys.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		k, _ := openNoticeKeys(dir)
		if changed, err := k.take(now, approval.KeyID{}, key.Key); err != nil || !changed {
			t.Errorf("%s: %v %v", content, changed, err)
		}
	}
}

func TestAGatewayTakesANoticeKeyOnlyFromAnAppOnTheRoster(t *testing.T) {
	h := newAppleHub(t)
	key, _ := noticeKeyOf(t)
	if _, status := newApp(h.signedPair).call(h.macURL, h.macKey.Public(), approve.AppNoticeKey, key); status != 403 {
		t.Errorf("a stranger: %d", status)
	}
	if ans, _ := h.app.call(h.macURL, h.macKey.Public(), approve.AppNoticeKey, map[string]string{"key": "p256:AAAA"}); ans.Error == "" {
		t.Error("a key that is no key was taken")
	}
	long := appNotice{Kind: requestWaits, Sealed: map[approval.KeyID][]byte{{}: make([]byte, approval.MaxNoticeWords+1)}}
	if err := h.mac.srv.toHub("mac", notice{Op: "n", TTL: 60, App: &long}); err == nil {
		t.Error("the hub took words that Apple refuses")
	}
	h.apple.None(t)
}
