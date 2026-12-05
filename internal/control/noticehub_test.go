package control

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/webpush/webpushtest"
)

// hubPair is the Mac, whose policy names hetzner-workbench as its notice hub,
// and the hub. Each has its approval page on a real TLS socket, its own push
// service and one phone that subscribed on its page.
type hubPair struct {
	mac, hub         *rig
	macPush, hubPush *pushService
	macPhone         *webpushtest.Phone
	hubPhone         *webpushtest.Phone
	macKey, hubKey   gatewaykey.Key
	mu               sync.Mutex
	urls             map[string]string
	got              [][]byte // the bodies that reached the hub's /relay/notice
	hubPage          *httptest.Server
}

func newHubPair(t *testing.T, hubUp bool) *hubPair {
	t.Helper()
	keys := t.TempDir()
	p := &hubPair{
		urls: map[string]string{}, macPush: newPushService(), hubPush: newPushService(),
		macPhone: webpushtest.NewPhone(), hubPhone: webpushtest.NewPhone(),
	}
	var err error
	if p.macKey, err = gatewaykey.LoadOrCreate(filepath.Join(keys, "mac.pem")); err != nil {
		t.Fatal(err)
	}
	if p.hubKey, err = gatewaykey.LoadOrCreate(filepath.Join(keys, "hz.pem")); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"all.yaml": "gateways:\n" +
		"  macbook-tds-1: {key: " + p.macKey.Public().String() + ", notices_to: hetzner-workbench}\n" +
		"  hetzner-workbench: {key: " + p.hubKey.Public().String() + "}\n" + basePolicy}

	// httptest gives each server the same certificate, so one client trusts both.
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	client := tmp.Client()
	tmp.Close()
	gateway := func(name, keyFile string, push *pushService) func(*Config) {
		return func(c *Config) {
			c.Name = name
			key, _ := os.ReadFile(filepath.Join(keys, keyFile))
			os.WriteFile(filepath.Join(c.State, "gateway-key.pem"), key, 0o600)
			c.PushClient = push.client()
			c.ProofWait = 60 * time.Second
			c.RelayClient = client
			c.GatewayURL = func(n string) string {
				p.mu.Lock()
				defer p.mu.Unlock()
				return p.urls[n]
			}
		}
	}
	serve := func(name string, r *rig) *httptest.Server {
		page := approve.Handler(r.srv)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			req.RemoteAddr = "100.100.1.2:40000" // a tailnet address: the gate is approve's test
			if req.URL.Path == "/relay/notice" {
				body, _ := io.ReadAll(req.Body)
				p.mu.Lock()
				p.got = append(p.got, body)
				p.mu.Unlock()
				req.Body = io.NopCloser(bytes.NewReader(body))
			}
			page.ServeHTTP(w, req)
		}))
		t.Cleanup(srv.Close)
		p.mu.Lock()
		p.urls[name] = srv.URL
		p.mu.Unlock()
		return srv
	}
	p.hub = newRig(t, files, gateway("hetzner-workbench", "hz.pem", p.hubPush))
	p.hubPage = serve("hetzner-workbench", p.hub)
	if !hubUp {
		p.hubPage.Close()
	}
	p.mac = newRig(t, files, gateway("macbook-tds-1", "mac.pem", p.macPush))
	serve("macbook-tds-1", p.mac)
	if err := p.mac.srv.Subscribe(p.macPhone.Subscription("https://push.example/mac")); err != nil {
		t.Fatal(err)
	}
	if err := p.hub.srv.Subscribe(p.hubPhone.Subscription("https://push.example/hub")); err != nil {
		t.Fatal(err)
	}
	return p
}

func readNotice(t *testing.T, phone *webpushtest.Phone, got *pushed) map[string]string {
	t.Helper()
	clear, err := phone.Decrypt(got.body)
	if err != nil {
		t.Fatal(err)
	}
	var msg map[string]string
	if err := json.Unmarshal(clear, &msg); err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestANoticeOfTheMacGoesOutThroughTheNoticeHubAndATapOpensTheMacsPage(t *testing.T) {
	p := newHubPair(t, true)
	s := p.mac.open(p.mac.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()

	got := p.hubPush.next(t)
	if !strings.HasPrefix(got.url, "https://push.example/hub") {
		t.Fatalf("the hub pushed to %s", got.url)
	}
	msg := readNotice(t, p.hubPhone, got)
	if msg["nonce"] != ch.Nonce || msg["url"] != p.urls["macbook-tds-1"]+"/op/"+ch.Nonce ||
		!strings.HasPrefix(msg["title"], "macbook-tds-1: ") || !strings.Contains(msg["body"], "gleb") {
		t.Fatalf("the notice from the hub: %v", msg)
	}
	p.macPush.none(t)

	if err := p.mac.srv.Prove(ch.Nonce, p.mac.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	result[IssueResult](t, s)
	if msg := readNotice(t, p.hubPhone, p.hubPush.next(t)); msg["close"] != ch.Nonce {
		t.Fatalf("the close from the hub: %v", msg)
	}
	p.macPush.none(t)

	st := result[Status](t, p.mac.open(p.mac.owner, "status", nil))
	if st.NoticeHub != "hetzner-workbench" || st.NoticeHubLast == nil || !st.NoticeHubLast.OK {
		t.Fatalf("the Mac's status: hub %q, last %+v", st.NoticeHub, st.NoticeHubLast)
	}
	if hs := result[Status](t, p.hub.open(p.hub.owner, "status", nil)); !slices.Equal(hs.NoticesFor, []string{"macbook-tds-1"}) {
		t.Fatalf("the hub's status: notices for %v", hs.NoticesFor)
	}
}

func TestTheHubGetsOnlyTheNoticeTextAndTheNonce(t *testing.T) {
	p := newHubPair(t, true)
	s := p.mac.open(p.mac.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	p.hubPush.next(t)

	p.mu.Lock()
	bodies := slices.Clone(p.got)
	p.mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("%d messages reached the hub", len(bodies))
	}
	var signed gatewaykey.Signed
	if err := json.Unmarshal(bodies[0], &signed); err != nil {
		t.Fatal(err)
	}
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(signed.Payload, &msg); err != nil {
		t.Fatal(err)
	}
	var fields []string
	for k := range msg {
		fields = append(fields, k)
	}
	slices.Sort(fields)
	if !slices.Equal(fields, []string{"from", "kind", "nonce", "notice", "time", "to"}) {
		t.Fatalf("the message holds %v", fields)
	}
	var n map[string]any
	if err := json.Unmarshal(msg["notice"], &n); err != nil {
		t.Fatal(err)
	}
	if len(n) != 4 || n["op"] != ch.Nonce || n["body"] != firstLine(ch.Text) || n["title"] == "" || n["ttl"] == nil {
		t.Fatalf("the notice holds %v", n)
	}
	rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ch.Text), firstLine(ch.Text)))
	if rest == "" {
		t.Fatal("the text of the operation has one line, so this test proves nothing")
	}
	if bytes.Contains(signed.Payload, []byte(rest)) {
		t.Fatal("the hub got more of the text than its first line")
	}
}

func TestWithTheHubDownTheMacSendsItsOwnNotice(t *testing.T) {
	t.Run("off", func(t *testing.T) { macSendsItsOwnNotice(t, newHubPair(t, false)) })
	t.Run("stuck", func(t *testing.T) {
		p := newHubPair(t, true)
		release := make(chan struct{})
		stuck := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
		t.Cleanup(stuck.Close)
		t.Cleanup(func() { close(release) })
		p.mu.Lock()
		p.urls["hetzner-workbench"] = stuck.URL
		p.mu.Unlock()
		macSendsItsOwnNotice(t, p)
	})
}

func macSendsItsOwnNotice(t *testing.T, p *hubPair) {
	start := time.Now()
	s := p.mac.open(p.mac.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()

	msg := readNotice(t, p.macPhone, p.macPush.next(t))
	if msg["nonce"] != ch.Nonce || msg["url"] != "" {
		t.Fatalf("the Mac's own notice: %v", msg)
	}
	if waited := time.Since(start); waited > noticeHubWait+time.Second {
		t.Fatalf("the own notice came after %s", waited)
	}
	if err := p.mac.srv.Prove(ch.Nonce, p.mac.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	result[IssueResult](t, s)
	if msg := readNotice(t, p.macPhone, p.macPush.next(t)); msg["close"] != ch.Nonce {
		t.Fatalf("the close: %v", msg)
	}
	st := result[Status](t, p.mac.open(p.mac.owner, "status", nil))
	if st.NoticeHubLast == nil || st.NoticeHubLast.OK || st.NoticeHubLast.Error == "" {
		t.Fatalf("the Mac's status: last %+v", st.NoticeHubLast)
	}
}

func TestTheHubRefusesANoticeThatIsNotSignedByAGatewayThatSendsToIt(t *testing.T) {
	p := newHubPair(t, true)
	stranger, err := gatewaykey.LoadOrCreate(filepath.Join(t.TempDir(), "x.pem"))
	if err != nil {
		t.Fatal(err)
	}
	msg := func(edit func(*relayMessage)) []byte {
		m := relayMessage{Kind: noticeKind, From: "macbook-tds-1", To: "hetzner-workbench", Nonce: "n-" + time.Now().Format(time.RFC3339Nano),
			Time: time.Now(), Notice: &notice{Op: "abc", Title: "Approve with your passkey", Body: "made-up", TTL: 60}}
		edit(&m)
		b, _ := json.Marshal(m)
		return b
	}
	for name, signed := range map[string]gatewaykey.Signed{
		"unsigned":                    {Payload: msg(func(*relayMessage) {})},
		"signed with another key":     stranger.Sign(msg(func(*relayMessage) {})),
		"from a gateway not listed":   stranger.Sign(msg(func(m *relayMessage) { m.From = "zavod" })),
		"from a gateway with no hub":  p.hubKey.Sign(msg(func(m *relayMessage) { m.From = "hetzner-workbench" })),
		"for another gateway":         p.macKey.Sign(msg(func(m *relayMessage) { m.To = "zavod" })),
		"old":                         p.macKey.Sign(msg(func(m *relayMessage) { m.Time = time.Now().Add(-time.Hour) })),
		"an ask in place of a notice": p.macKey.Sign(msg(func(m *relayMessage) { m.Kind = relayAskKind })),
		"a link that is not a nonce":  p.macKey.Sign(msg(func(m *relayMessage) { m.Notice.Op = "../../evil" })),
	} {
		if err := p.hub.srv.Notice(signed); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	p.hubPush.none(t)

	good := p.macKey.Sign(msg(func(*relayMessage) {}))
	if err := p.hub.srv.Notice(good); err != nil {
		t.Fatalf("a good notice: %v", err)
	}
	if msg := readNotice(t, p.hubPhone, p.hubPush.next(t)); msg["url"] != p.urls["macbook-tds-1"]+"/op/abc" {
		t.Fatalf("%v", msg)
	}
	if err := p.hub.srv.Notice(good); err == nil {
		t.Fatal("a replayed notice was taken")
	}
	p.hubPush.none(t)

	// Over the page, a refusal is 403 with no reason.
	body, _ := json.Marshal(gatewaykey.Signed{Payload: msg(func(*relayMessage) {})})
	res, err := p.hubPage.Client().Post(p.urls["hetzner-workbench"]+"/relay/notice", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	reason, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden || len(reason) != 0 {
		t.Fatalf("an unsigned notice over the page: %d %q", res.StatusCode, reason)
	}
}
