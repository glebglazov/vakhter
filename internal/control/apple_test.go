package control

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/apns"
	"github.com/glebglazov/vakhter/internal/apns/apnstest"
	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/webpush/webpushtest"
)

var iphoneAddress = apns.Address{Token: strings.Repeat("0a", 32), App: "com.example.vakhter"}

// appleHub is the Mac and the hub, both paired with one app. Only the hub has
// an Apple push key, and the policy sends every notice there.
type appleHub struct {
	*signedPair
	macURL, hubURL string
	app            *app
	apple          *apnstest.Apple
	web            *pushService // of the browsers
}

func newAppleHub(t *testing.T, tweak ...func(*Config)) *appleHub {
	t.Helper()
	h := &appleHub{signedPair: newSignedPair(t), apple: apnstest.New(), web: newPushService()}
	h.before = "gateway: {notices_to: hetzner-workbench}\n" + h.before
	h.next = "gateway: {notices_to: hetzner-workbench}\n" + h.next
	client := func(c *Config) { c.AppleClient, c.PushClient = h.apple.Client(), h.web.client() }
	h.mac, h.macURL = h.startWithApps("macbook-tds-1", append(tweak, client)...)
	h.hz, h.hubURL = h.startWithApps("hetzner-workbench", client)
	h.app = newApp(h.signedPair)
	h.app.sign(h.listed("macbook-tds-1"), h.listed("hetzner-workbench"))
	h.app.pairWith(h.mac, h.macURL)
	h.app.pairWith(h.hz, h.hubURL)
	h.setKey()
	h.register()
	return h
}

func (h *appleHub) setKey() {
	h.t.Helper()
	key, _ := apnstest.NewKey(h.t)
	if err := h.hz.srv.apple.setKey(key); err != nil {
		h.t.Fatal(err)
	}
}

func (h *appleHub) register() {
	h.t.Helper()
	if ans, status := h.app.call(h.hubURL, h.hzKey.Public(), approve.AppPush, iphoneAddress); status != 200 || ans.Error != "" {
		h.t.Fatalf("register: %d %+v", status, ans)
	}
}

func open(t *testing.T, s apnstest.Sent) applePayload {
	t.Helper()
	var p applePayload
	if err := json.Unmarshal([]byte(s.Body), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestARequestOfTheMacReachesTheAppThroughTheHubAndItsEndTakesItsPlace(t *testing.T) {
	h := newAppleHub(t, noPasskey)
	mac := h.macKey.Public()
	if h.app.pull(h.macURL, mac, approve.PullRequest{}).Notices {
		t.Error("the Mac has no Apple push key and asks for the push address")
	}
	if !h.app.pull(h.hubURL, h.hzKey.Public(), approve.PullRequest{}).Notices {
		t.Error("the hub does not ask for the push address")
	}
	used := make(chan error, 1)
	go func() {
		used <- requireErr(h.mac.srv, context.Background(), useRequest("tok-aaaa", policy.ApprovalFor(10*time.Minute)))
	}()
	first := h.apple.Next(t)
	req := h.app.pull(h.macURL, mac, approve.PullRequest{Roster: h.app.now.Hash()}).Requests[0]
	p := open(t, first)
	if p.APS.Alert.Title != "macbook-tds-1" || p.APS.Alert.Body != "A request waits for you." || p.Kind != requestWaits || p.Request != req.Nonce || p.Gateway != "macbook-tds-1" {
		t.Errorf("%s", first.Body)
	}
	if first.Header.Get("apns-topic") != iphoneAddress.App || first.Header.Get("apns-collapse-id") != req.Nonce {
		t.Errorf("%v", first.Header)
	}
	// Apple reads the notice, and the request names the tool and the caller.
	for _, word := range []string{"openai", "coding", "work"} {
		if strings.Contains(first.Body, word) {
			t.Errorf("Apple gets %q: %s", word, first.Body)
		}
	}
	h.app.call(h.macURL, mac, approve.AppApprove, h.app.approve.Sign(approval.KindRequest, approval.Request{Gateway: mac, Nonce: req.Nonce, Text: req.Text}))
	if err := <-used; err != nil {
		t.Fatal(err)
	}
	last := h.apple.Next(t)
	if p := open(t, last); p.Kind != requestClosed || p.Request != req.Nonce || p.APS.Level != "passive" || p.APS.Sound != "" || p.APS.Wake != 1 || p.APS.Mutable != 1 {
		t.Errorf("%s", last.Body)
	}
	if last.Header.Get("apns-collapse-id") != req.Nonce {
		t.Error("the close has another name than its notice")
	}
	st := result[Status](t, h.hz.open(h.hz.owner, "status", nil))
	if st.Apple == nil || len(st.Apple.Apps) != 1 || st.Apple.Last == nil || !st.Apple.Last.OK || len(st.NoticesFor) != 1 {
		t.Errorf("the status of the hub: %+v", st.Apple)
	}
	if st := result[Status](t, h.mac.open(h.mac.owner, "status", nil)); st.NoticeHub != "hetzner-workbench" || st.NoticeHubLast == nil || !st.NoticeHubLast.OK || st.Apple != nil {
		t.Errorf("the status of the Mac: %+v", st)
	}
}

func TestAPolicyChangeAndItsEndReachTheApps(t *testing.T) {
	h := newAppleHub(t)
	p := &pairedPair{signedPair: h.signedPair, phone: h.app, macURL: h.macURL, hzURL: h.hubURL}
	p.mustApprove(1, h.next)
	var kinds []appKind
	for len(kinds) < 3 {
		got := open(t, h.apple.Next(t))
		kinds = append(kinds, got.Kind)
		if got.Kind == policyVersion && (got.APS.Alert.Body != "Policy version 1 is approved." || got.Gateway != "hetzner-workbench") {
			t.Errorf("%+v", got)
		}
	}
	slices.Sort(kinds)
	want := []appKind{policyVersion, requestClosed, requestWaits}
	slices.Sort(want)
	if !slices.Equal(kinds, want) {
		t.Errorf("notices %q, want %q", kinds, want)
	}
	h.apple.None(t)
}

// A program that can sign needs no request, and its version can take the
// notices away. The hub still tells the owner, also when it cannot run the
// version.
func TestTheOwnerLearnsOfAVersionThatNobodyAskedFor(t *testing.T) {
	h := newAppleHub(t)
	bring := func(n uint64, all string, prev ...approval.Signed) (approval.Signed, approval.Answer) {
		v := h.app.version(n, files(all), prev...)
		ans, _ := h.app.call(h.macURL, h.macKey.Public(), approve.AppApprove, approve.Approval{Signed: v, Before: prev, Files: files(all)})
		return v, ans
	}
	quiet := strings.Replace(h.next, "gateway: {notices_to: hetzner-workbench}\n", "", 1)
	one, ans := bring(1, quiet)
	if ans.Error != "" {
		t.Fatal(ans.Error)
	}
	if got := open(t, h.apple.Next(t)); got.Kind != policyVersion || got.APS.Alert.Body != "Policy version 1 is approved." {
		t.Fatalf("%+v", got)
	}
	two := h.app.version(2, files("tools: 7\n"), one)
	for range 2 { // the sender tries again
		if ans, _ := h.app.call(h.hubURL, h.hzKey.Public(), approve.AppApprove, approve.Approval{Signed: two, Before: []approval.Signed{one}, Files: files("tools: 7\n")}); ans.Error == "" {
			t.Fatal("a policy that does not load was taken")
		}
	}
	if got := open(t, h.apple.Next(t)); got.APS.Alert.Body != "Policy version 2 is approved." {
		t.Fatalf("%+v", got)
	}
	// It cannot take the other side of a split, and another gateway could.
	split := h.app.version(1, files(h.next))
	for range 2 {
		for _, v := range []approval.Signed{split, two} {
			h.app.call(h.hubURL, h.hzKey.Public(), approve.AppApprove, approve.Approval{Signed: v, Files: files(h.next)})
		}
	}
	if got := open(t, h.apple.Next(t)); got.APS.Alert.Body != "Policy version 1 is approved." {
		t.Fatalf("%+v", got)
	}
	h.apple.None(t)
}

func TestNoticesAboutSecretsSayNumbersAndGatewaysOnly(t *testing.T) {
	for want, n := range map[string]appNotice{
		"2 secrets are not loaded.":                                                                {Kind: secretsMissing, Count: 2},
		"1 secret is not loaded. It asked macbook-tds-1 for them.":                                 {Kind: secretsMissing, Count: 1, Source: "macbook-tds-1"},
		"It waits for its secrets, and macbook-tds-1 does not answer.":                             {Kind: sourceQuiet, Source: "macbook-tds-1"},
		"book sent many wrong codes of its secrets: an attack, or a bug. Run vakhter status here.": {Kind: wrongCodesCame, Source: "book"},
	} {
		if err := n.check(); err != nil || n.words("hetzner-workbench") != want {
			t.Errorf("%v %q, want %q", err, n.words("hetzner-workbench"), want)
		}
	}
	for _, n := range []appNotice{{Kind: "hello"}, {Kind: sourceQuiet, Source: "Click https://example.com"}} {
		if n.check() == nil {
			t.Errorf("%+v was taken", n)
		}
	}
}

func TestOnlyAnAppOnTheRosterGetsNotices(t *testing.T) {
	h := newAppleHub(t)
	hub, key := h.hz.srv, h.hzKey.Public()
	stranger := newApp(h.signedPair)
	if _, status := stranger.call(h.hubURL, key, approve.AppPush, iphoneAddress); status != 403 {
		t.Errorf("a stranger: %d", status)
	}
	if ans, _ := h.app.call(h.hubURL, key, approve.AppPush, apns.Address{Token: "../x", App: "a"}); ans.Error == "" {
		t.Error("a bad address was taken")
	}
	if ans, _ := h.app.call(h.macURL, h.macKey.Public(), approve.AppPush, iphoneAddress); ans.Error == "" {
		t.Error("a gateway with no Apple push key took an address")
	}
	h.register() // the app sends it at each start
	if log, _ := os.ReadFile(filepath.Join(h.hz.state, "audit.log")); strings.Count(string(log), "gets notices through Apple") != 1 || strings.Contains(string(log), iphoneAddress.Token) {
		t.Errorf("the audit log:\n%s", log)
	}
	for _, name := range []string{appleKeyFile, appleAppsFile} {
		if st, err := os.Stat(filepath.Join(h.hz.state, name)); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, st, err)
		}
	}
	// Both files work after a start.
	again, err := newApple(hub.cfg, hub.logf)
	if err != nil || len(again.apps(hub.rosterNow())) != 1 || !again.ready() {
		t.Fatalf("after a start: %v", err)
	}
	// A phone that the owner took off the roster.
	r := h.app.now
	r.Approvers = nil
	if got := again.apps(r); len(got) != 0 {
		t.Errorf("an app off the roster gets notices: %v", got)
	}

	// The app was deleted from the phone.
	h.apple.Answer = func(apnstest.Sent) (int, string) { return 410, `{"reason":"Unregistered"}` }
	hub.show("hetzner-workbench", notice{NoPage: true, TTL: 60, App: &appNotice{Kind: policyVersion, Version: 1}}, "")
	h.apple.Next(t)
	eventually(t, "the app is forgotten", func() bool { return len(hub.apple.apps(hub.rosterNow())) == 0 })
}

func TestTheAppleKeyIsForRootAndStaysOutOfErrors(t *testing.T) {
	h := newAppleHub(t)
	key, _ := apnstest.NewKey(t)
	if s := h.hz.open(h.hz.owner, "notices.key", key); !strings.Contains(s.errorText(), "root") {
		t.Error("a user set the key")
	}
	if st := result[AppleStatus](t, h.hz.open(0, "notices.key", key)); st.KeyID != key.ID {
		t.Errorf("%+v", st)
	}
	bad := key
	bad.PEM = "op://not/a/key"
	if msg := h.hz.open(0, "notices.key", bad).errorText(); strings.Contains(msg, "op://") {
		t.Errorf("%s", msg)
	}
}

func TestAWebPageGetsNoNoticeThatItCannotAnswer(t *testing.T) {
	h := newAppleHub(t)
	if err := h.hz.srv.Subscribe(webpushtest.NewPhone().Subscription("https://push.example.com/phone")); err != nil {
		t.Fatal(err)
	}
	for _, page := range []bool{false, true} {
		n := notice{Op: "nonce", Title: "t", Body: "b", TTL: 60, NoPage: !page, App: &appNotice{Kind: requestWaits}}
		if hub := h.mac.srv.tell(n); hub != "hetzner-workbench" {
			t.Fatalf("the notice went through %q", hub)
		}
		h.apple.Next(t)
		select {
		case <-h.web.got:
			if !page {
				t.Error("the page got a notice about a request that takes no passkey")
			}
		case <-time.After(300 * time.Millisecond):
			if page {
				t.Error("the page got no notice")
			}
		}
	}
	// The hub passes on only what it knows.
	if err := h.mac.srv.toHub("hetzner-workbench", notice{Op: "n", TTL: 60, App: &appNotice{Kind: "advert"}}); err == nil {
		t.Error("the hub took an unknown kind")
	}
	h.apple.None(t)
}
