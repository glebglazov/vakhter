package control

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/webpush"
	"github.com/glebglazov/vakhter/internal/webpush/webpushtest"
)

// pushService is a fake push service. It records every request and answers
// with the status of the first deny prefix that the endpoint's path starts
// with, 201 otherwise. It never leaves the process.
type pushService struct {
	got  chan *pushed
	deny map[string]int
}

type pushed struct {
	url    string
	header http.Header
	body   []byte
}

func newPushService() *pushService {
	return &pushService{got: make(chan *pushed, 16), deny: map[string]int{}}
}

func (f *pushService) client() *http.Client { return &http.Client{Transport: f} }

func (f *pushService) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	f.got <- &pushed{r.URL.String(), r.Header.Clone(), body}
	status := 201
	for prefix, st := range f.deny {
		if strings.HasPrefix(r.URL.Path, prefix) {
			status = st
		}
	}
	return &http.Response{StatusCode: status, Body: http.NoBody, Header: http.Header{}}, nil
}

func (f *pushService) next(t *testing.T) *pushed {
	t.Helper()
	select {
	case p := <-f.got:
		return p
	case <-time.After(noticeHubWait + 2*time.Second): // a stuck notice hub holds the own notice this long
		t.Fatal("no push request came")
		return nil
	}
}

func (f *pushService) none(t *testing.T) {
	t.Helper()
	select {
	case p := <-f.got:
		t.Fatalf("an unexpected push request to %s", p.url)
	case <-time.After(150 * time.Millisecond):
	}
}

func pushRig(t *testing.T, svc *pushService, tweak ...func(*Config)) *rig {
	return newRig(t, defaultFiles(), append([]func(*Config){func(c *Config) {
		c.PushClient = svc.client()
		c.ProofWait = 60 * time.Second
	}}, tweak...)...)
}

func TestEveryPhoneGetsAnEncryptedNoticeWhenAnOperationWaitsForAPasskey(t *testing.T) {
	svc := newPushService()
	r := pushRig(t, svc)
	phones := map[string]*webpushtest.Phone{"/phone1": webpushtest.NewPhone(), "/phone2": webpushtest.NewPhone()}
	for path, p := range phones {
		if err := r.srv.Subscribe(p.Subscription("https://push.example" + path)); err != nil {
			t.Fatal(err)
		}
	}

	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()

	for range 2 {
		p := svc.next(t)
		path := strings.TrimPrefix(p.url, "https://push.example")
		phone := phones[path]
		if phone == nil {
			t.Fatalf("a request to %s", p.url)
		}
		delete(phones, path)
		if p.header.Get("TTL") != "60" || p.header.Get("Urgency") != "high" ||
			p.header.Get("Content-Encoding") != "aes128gcm" || !strings.HasPrefix(p.header.Get("Authorization"), "vapid t=") {
			t.Fatalf("headers %v", p.header)
		}
		clear, err := phone.Decrypt(p.body)
		if err != nil {
			t.Fatal(err)
		}
		var msg map[string]string
		if err := json.Unmarshal(clear, &msg); err != nil {
			t.Fatal(err)
		}
		if msg["nonce"] != ch.Nonce || msg["title"] == "" || !strings.Contains(msg["body"], "gleb") || strings.Contains(msg["body"], "\n") {
			t.Fatalf("payload %v", msg)
		}
		if strings.Contains(string(p.body), ch.Nonce) {
			t.Fatal("the nonce travels in the clear")
		}
	}
	if len(phones) != 0 {
		t.Fatalf("no notice for %v", phones)
	}
}

func TestADeadSubscriptionIsForgottenAndAFailedPushLeavesTheOperationAlone(t *testing.T) {
	svc := newPushService()
	svc.deny["/gone"], svc.deny["/down"] = 410, 503
	log := &syncLog{}
	r := pushRig(t, svc, func(c *Config) { c.Log = log })
	for _, ep := range []string{"/gone/SECRET", "/down/SECRET", "/fine/SECRET"} {
		if err := r.srv.Subscribe(webpushtest.NewPhone().Subscription("https://push.example" + ep)); err != nil {
			t.Fatal(err)
		}
	}

	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	for range 3 {
		svc.next(t)
	}
	waitFor(t, func() bool { return r.srv.Notices() == 2 }) // only /gone is forgotten

	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	if res := result[IssueResult](t, s); !strings.HasPrefix(res.Token, "vkt_") {
		t.Fatalf("a push error stopped the operation: %+v", res)
	}
	waitFor(t, func() bool { return strings.Contains(log.String(), "503") })
	logged := log.String()
	for _, secret := range []string{"push.example", "SECRET"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("the log holds the endpoint: %q", logged)
		}
	}
}

func TestNoNoticeGoesOutWhenNoPhoneSubscribed(t *testing.T) {
	svc := newPushService()
	r := pushRig(t, svc)
	r.open(r.owner, "token.issue", IssueArgs{As: "gleb"}).challenge()
	svc.none(t)
}

func TestTheVAPIDKeyAndSubscriptionsAreKeptInPrivateStateFiles(t *testing.T) {
	r := pushRig(t, newPushService())
	if len(r.srv.VAPIDPublic()) != 65 {
		t.Fatal("no VAPID public key")
	}
	if err := r.srv.Subscribe(webpushtest.NewPhone().Subscription("https://push.example/a")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"push-vapid.pem", "push-subscriptions.json"} {
		fi, err := os.Stat(filepath.Join(r.state, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, fi, err)
		}
	}
	if err := r.srv.Subscribe(webpushtest.NewPhone().Subscription("https://push.example/a")); err != nil || r.srv.Notices() != 1 {
		t.Fatalf("the same endpoint twice made two subscriptions: %v", err) // the phone posts again at each page load
	}
	again, err := New(r.srv.cfg) // a restart
	if err != nil {
		t.Fatal(err)
	}
	if string(again.VAPIDPublic()) != string(r.srv.VAPIDPublic()) || again.Notices() != 1 {
		t.Fatal("a restart lost the key or the subscriptions")
	}
}

func TestWithNoApprovalPageNoticesAreOff(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.Party.Origin = "" })
	if r.srv.VAPIDPublic() != nil || r.srv.Notices() != 0 {
		t.Fatal("notices are on without a page")
	}
	if err := r.srv.Subscribe(webpush.Subscription{}); err == nil {
		t.Fatal("a subscription was kept")
	}
	if _, err := os.Stat(filepath.Join(r.state, "push-vapid.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a key was made")
	}
}

func TestACutNoticeKeepsWholeCharacters(t *testing.T) {
	if got := cut("héllo wörld", 6); got != "hé…" || len(got) > 6 {
		t.Fatalf("%q", got)
	}
	if cut("short", 10) != "short" {
		t.Fatal("a short text was cut")
	}
}

// syncLog is a log that the gateway's goroutines and the test both touch.
type syncLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("the condition did not come true")
}

func TestStatusCountsTheDevicesWithNoticesAndNamesNoEndpoint(t *testing.T) {
	r := pushRig(t, newPushService())
	for _, ep := range []string{"https://push.example/SECRET1", "https://push.example/SECRET2"} {
		if err := r.srv.Subscribe(webpushtest.NewPhone().Subscription(ep)); err != nil {
			t.Fatal(err)
		}
	}
	s := r.open(r.owner, "status", nil)
	rep := s.next()
	if strings.Contains(string(rep.Result), "SECRET") || strings.Contains(string(rep.Result), "push.example") {
		t.Fatalf("status shows an endpoint: %s", rep.Result)
	}
	var st Status
	if err := json.Unmarshal(rep.Result, &st); err != nil || st.Notices != 2 {
		t.Fatalf("%+v %v", st, err)
	}
}

// startRig is a gateway that has just started with the owner's two secrets not
// loaded, one phone subscribed, and a short wait before the start notice.
func startRig(t *testing.T, policy string) (*rig, *pushService, *webpushtest.Phone) {
	t.Helper()
	svc := newPushService()
	r := newRig(t, map[string]string{"all.yaml": policy}, func(c *Config) {
		c.PushClient = svc.client()
		c.Resolve = (&readLog{}).resolve
		c.StartNoticeWait = 400 * time.Millisecond
	})
	phone := webpushtest.NewPhone()
	if err := r.srv.Subscribe(phone.Subscription("https://push.example/phone")); err != nil {
		t.Fatal(err)
	}
	return r, svc, phone
}

func (f *pushService) noneWithin(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case p := <-f.got:
		t.Fatalf("an unexpected push request to %s", p.url)
	case <-time.After(d):
	}
}

func TestAGatewayThatStartsWithOwnerSecretsNotLoadedTellsThePhoneOnceWithCountsOnly(t *testing.T) {
	r, svc, phone := startRig(t, sourcesPolicy)
	p := svc.next(t)
	if p.header.Get("TTL") != "3600" {
		t.Errorf("TTL %q", p.header.Get("TTL"))
	}
	clear, err := phone.Decrypt(p.body)
	if err != nil {
		t.Fatal(err)
	}
	var msg map[string]string
	if err := json.Unmarshal(clear, &msg); err != nil {
		t.Fatal(err)
	}
	if msg["title"] != "vakhter started" || msg["body"] != "2 secrets not loaded. Run vakhter secrets load" {
		t.Fatalf("payload %v", msg)
	}
	if _, has := msg["nonce"]; has || len(msg) != 2 {
		t.Fatalf("a start notice names no operation: %v", msg)
	}
	for _, leak := range []string{"op://", "github", "personal"} {
		if strings.Contains(string(clear), leak) {
			t.Errorf("the notice names %q", leak)
		}
	}
	// A change of the policy later sends no second notice.
	narrow := strings.Replace(sourcesPolicy, "grants: {github/agent: free, github/you: free, pagerduty/account: free}", "grants: {github/you: free, pagerduty/account: free}", 1)
	r.stage(map[string]string{"all.yaml": narrow})
	svc.noneWithin(t, 700*time.Millisecond)
}

func TestTheStartNoticeCountsOnlyWhatIsStillNotLoadedAfterTheWait(t *testing.T) {
	r, svc, phone := startRig(t, sourcesPolicy)
	r.load(t, LoadArgs{Values: ownerValues[:1]}) // the owner loaded one in the meantime
	svc.next(t)                                  // the notice of that load's proof comes first
	svc.next(t)                                  // then the close of that notice, when the load ends
	clear, err := phone.Decrypt(svc.next(t).body)
	if err != nil || !strings.Contains(string(clear), "1 secret not loaded. Run vakhter secrets load") {
		t.Fatalf("%s %v", clear, err)
	}
}

func TestNoStartNoticeWhenTheVaultCameBackInFull(t *testing.T) {
	r, svc, _ := startRig(t, sourcesPolicy)
	receive(t, r, []HandoffValue{
		{ID: "github/agent", Source: "personal", Reference: ownerValues[0].Reference, Value: "a"},
		{ID: "github/you", Source: "personal", Reference: ownerValues[1].Reference, Value: "b"},
	})
	svc.noneWithin(t, 900*time.Millisecond)
}

func TestNoStartNoticeWhenNoSecretWaitsForTheOwner(t *testing.T) {
	_, svc, _ := startRig(t, basePolicy)
	svc.noneWithin(t, 900*time.Millisecond)
}
