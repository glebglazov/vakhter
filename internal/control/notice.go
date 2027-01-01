package control

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/webpush"
)

// Notices tell the owner's phone that an operation waits for a proof. The
// approval page gets them through the push service of the phone's browser, and
// the vakhter apps through Apple (apple.go). A notice proves nothing: the
// signature over the operation is still the proof. So a notice that is lost,
// late or sent to the wrong phone costs the owner a glance at the terminal and
// nothing else.

const (
	noticeBodyLimit = 160 // bytes
	noticeSendWait  = 10 * time.Second
	// startNoticeWait is how long a started gateway waits for its secrets to
	// come back, from a restart's handoff or from the owner, before it tells
	// the phone what is still not loaded.
	startNoticeWait = 30 * time.Second
	// startNoticeTTL is how long a push service keeps a start notice for a
	// phone that is off.
	startNoticeTTL = time.Hour
	// policyNoticeTTL is the same for a notice that a policy version runs. The
	// owner must see that one, also after a night with the phone off.
	policyNoticeTTL  = 24 * time.Hour
	noticeTitleLimit = 80 // bytes
	// noticeHubWait is how long a gateway waits for its notice hub to take a
	// notice before it sends its own. A call that waits for an approval on
	// use holds 30 seconds, so the notice must leave in a small part of
	// them. A POST over the tailnet takes far less than one second, also
	// through a relay server, so a hub that takes longer is down or stuck,
	// and the gateway's own notice still leaves the owner 27 seconds.
	noticeHubWait = 3 * time.Second
	noticeKind    = "vakhter/notice/1"
)

// notices is the push side of the gateway: its key, the phones, and how to
// reach the push service. Its zero value is off, for a gateway with no
// approval page.
type notices struct {
	sender *webpush.Sender
	subs   *webpush.Subscriptions
}

// notice is what the phones show, or take away. A gateway with a notice hub
// sends exactly this to the hub, so this is all that the hub gets: never the
// full text of an operation, and never a value. Title and Body are for the
// approval page: the hub encrypts them for the phone, so it can read them. A
// request that only the apps approve leaves them empty.
type notice struct {
	Op    string `json:"op,omitempty"` // the nonce of the operation; empty: the root of the page
	Title string `json:"title,omitempty"`
	Body  string `json:"body,omitempty"`
	Close bool   `json:"close,omitempty"` // take away the notice of Op
	TTL   int    `json:"ttl"`             // seconds that a push service keeps it
	// NoPage: the approval page cannot do anything about it, so it goes to
	// the apps only.
	NoPage bool `json:"no_page,omitempty"`
	// App is what the apps get. nil: they cannot do anything about it, or a
	// gateway from before the apps sent the notice.
	App *appNotice `json:"app,omitempty"`
}

// payload is what the service worker reads. url is the page that a tap
// opens; empty: the page of this gateway.
func (n notice) payload(url string) []byte {
	if n.Close {
		b, _ := json.Marshal(map[string]string{"close": n.Op})
		return b
	}
	m := map[string]string{"title": n.Title, "body": n.Body}
	if n.Op != "" {
		m["nonce"] = n.Op
	}
	if url != "" {
		m["url"] = url
	}
	b, _ := json.Marshal(m)
	return b
}

func ttlSeconds(d time.Duration) int { return int((d + time.Second - 1) / time.Second) }

// HubAnswer is how the notice hub, or Apple, answered the last notice of this
// gateway.
type HubAnswer struct {
	Time  time.Time `json:"time"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
}

// hubLast keeps the last answer of the notice hub, for status and doctor.
type hubLast struct {
	mu     sync.Mutex
	hub    string
	answer HubAnswer
}

func (h *hubLast) record(hub string, at time.Time, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hub, h.answer = hub, HubAnswer{Time: at, OK: err == nil}
	if err != nil {
		h.answer.Error = err.Error()
	}
}

// get is the last answer of hub, if this gateway sent it a notice.
func (h *hubLast) get(hub string) *HubAnswer {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hub != hub || hub == "" {
		return nil
	}
	a := h.answer
	return &a
}

func newNotices(cfg Config) (notices, error) {
	if cfg.Party.Origin == "" {
		return notices{}, nil
	}
	key, err := webpush.LoadOrCreateVAPID(filepath.Join(cfg.State, "push-vapid.pem"))
	if err != nil {
		return notices{}, err
	}
	client := cfg.PushClient
	if client == nil {
		client = &http.Client{Timeout: noticeSendWait}
	}
	return notices{
		sender: &webpush.Sender{Key: key, Subject: cfg.Party.Origin, Client: client, Now: cfg.Now},
		subs:   webpush.OpenSubscriptions(filepath.Join(cfg.State, "push-subscriptions.json")),
	}, nil
}

// VAPIDPublic is the key that the page subscribes with.
func (s *Server) VAPIDPublic() []byte {
	if s.notices.sender == nil {
		return nil
	}
	return s.notices.sender.Key.Public()
}

// Subscribe keeps a phone's push subscription. The page's gate has checked
// where it came from.
func (s *Server) Subscribe(sub webpush.Subscription) error {
	if err := s.mayKeep(); err != nil {
		return err
	}
	if s.notices.subs == nil {
		return errors.New("notices are off: the approval page does not run")
	}
	return s.notices.subs.Add(sub)
}

// Notices says how many phones get notices.
func (s *Server) Notices() int {
	if s.notices.subs == nil {
		return 0
	}
	subs, err := s.notices.subs.List()
	if err != nil {
		return 0
	}
	return len(subs)
}

// notify sends a notice for a pending operation. It returns at once, and the
// channel gives the hub that took the notice, or "" when this gateway sent
// it itself, so that the close goes the same way.
func (s *Server) notify(p *pendingOp) <-chan string {
	n := s.noticeFor(p, requestWaits)
	if !n.NoPage { // the hub can read these two
		n.Title = "Approve with your passkey"
		n.Body = cut(firstLine(p.text), noticeBodyLimit)
	}
	n.TTL = ttlSeconds(p.expires.Sub(s.cfg.Now()))
	if n.App != nil && p.ask != nil {
		var err error
		if n.App.Sealed, err = s.noticeKeys.seal(s.rosterNow(), *p.ask, s.cfg.Name, p.nonce); err != nil {
			s.logf("notices: a notice goes without its words: %v", err)
		}
	}
	via := make(chan string, 1)
	go func() { via <- s.tell(n) }()
	return via
}

// noticeFor is a notice about p for those who can give its proof.
func (s *Server) noticeFor(p *pendingOp, kind appKind) notice {
	n := notice{Op: p.nonce, NoPage: !slices.Contains(p.accepts, policy.Passkey)}
	if slices.Contains(p.accepts, policy.App) {
		n.App = &appNotice{Kind: kind}
	}
	return n
}

// noticeClose tells the phones that an operation ended, so that each removes
// its notice. The worker finds the notice by the nonce that tags it. The
// close goes the way of the notice: a close from another page cannot find it.
// Like a notice, it proves nothing.
func (s *Server) noticeClose(p *pendingOp, hub string) {
	n := s.noticeFor(p, requestClosed)
	// The notice that it takes back can still wait for a phone until p expires.
	n.Close, n.TTL = true, ttlSeconds(max(s.cfg.ProofWait, p.expires.Sub(s.cfg.Now())))
	if hub == "" {
		s.show(s.cfg.Name, n, "")
		return
	}
	if err := s.toHub(hub, n); err != nil {
		s.logf("notices: the notice hub %s did not take a close: %v", hub, err)
	}
}

// tell sends a notice through the notice hub of the running policy, and, when
// there is none or it does not take the notice in noticeHubWait, to this
// gateway's own phones. No approval may wait for another gateway, so a hub
// that is down costs nothing more than the notice of its own page. It gives
// the hub that took the notice, or "".
func (s *Server) tell(n notice) string {
	if hub := s.noticeHub(); hub != "" {
		err := s.toHub(hub, n)
		if err == nil {
			return hub
		}
		s.logf("notices: the notice hub %s did not take a notice, so this gateway sends its own: %v", hub, err)
	}
	s.show(s.cfg.Name, n, "")
	return ""
}

// noticeHub names the gateway that sends the notices of this one; empty: none.
func (s *Server) noticeHub() string {
	if _, ok := s.self(); !ok {
		return ""
	}
	return s.view.Load().approved.NoticeHub(s.cfg.Name)
}

// noticesFor names the gateways whose notices this one sends.
func (s *Server) noticesFor() []string {
	var out []string
	for _, g := range s.otherGateways() {
		if s.view.Load().approved.NoticeHub(g.Name) == s.cfg.Name {
			out = append(out, g.Name)
		}
	}
	return out
}

// show sends a notice of the gateway from to the phones of this one. page is
// the link that a tap on a notice of the approval page opens. It returns at
// once.
func (s *Server) show(from string, n notice, page string) {
	ttl := time.Duration(n.TTL) * time.Second
	if !n.NoPage {
		s.push(n.payload(page), ttl)
	}
	if n.App != nil {
		s.apple.send(s.rosterNow(), from, n.Op, *n.App, ttl)
	}
}

// toHub sends one notice, signed with the gateway key, to the hub, and keeps
// its answer for status.
func (s *Server) toHub(hub string, n notice) error {
	err := func() error {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		payload, err := json.Marshal(relayMessage{
			Kind: noticeKind, From: s.cfg.Name, To: hub,
			Nonce: base64.RawURLEncoding.EncodeToString(raw), Time: s.cfg.Now(), Notice: &n,
		})
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), noticeHubWait)
		defer cancel()
		return s.postRelay(ctx, hub, "/relay/notice", s.key.Sign(payload))
	}()
	s.hub.record(hub, s.cfg.Now(), err)
	return err
}

// opNonce is the form of an operation's nonce: base64url. The hub puts it in
// a link and in apns.Push.Collapse, so it takes nothing else.
var opNonce = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Notice is the hub side: after the checks of a relay message, and a nonce
// that it did not see before, it sends the notice of another gateway to its
// own phones. It makes the link itself, to the approval page of the sender,
// so a sender cannot point the phone at another page. A tap opens that page,
// which shows the sender's own text and takes the proof from the phone.
func (s *Server) Notice(signed gatewaykey.Signed) error {
	from, n, url, err := s.takeNotice(signed)
	if err != nil {
		s.cfg.Audit.Write(audit.Entry{Time: s.cfg.Now(), Op: "notice.take", Outcome: audit.Refused, Reason: err.Error()})
		s.logf("notices: %v", err)
		return err
	}
	s.show(from, n, url)
	return nil
}

// takeNotice checks a notice of another gateway, and gives the sender, the
// notice with the limits of this hub, and the link that a tap opens.
func (s *Server) takeNotice(signed gatewaykey.Signed) (string, notice, string, error) {
	msg, err := s.openRelay(signed, noticeKind, func(from, me policy.Member) bool {
		return s.view.Load().approved.NoticeHub(from.Name) == me.Name
	})
	if err != nil {
		return "", notice{}, "", err
	}
	if err := s.firstUse(msg); err != nil {
		return "", notice{}, "", err
	}
	switch n := msg.Notice; {
	case n == nil:
		return "", notice{}, "", fmt.Errorf("a notice message from %s with no notice", msg.From)
	case n.App != nil && n.App.check() != nil:
		return "", notice{}, "", fmt.Errorf("a notice from %s: %w", msg.From, n.App.check())
	case n.Op != "" && !opNonce.MatchString(n.Op):
		return "", notice{}, "", fmt.Errorf("a notice from %s for an operation that is not a nonce", msg.From)
	case n.Close && n.Op == "":
		return "", notice{}, "", fmt.Errorf("a close from %s with no operation", msg.From)
	case s.Notices() == 0 && (n.App == nil || len(s.apple.apps(s.rosterNow())) == 0):
		return "", notice{}, "", errors.New("no phone gets this notice from this hub: open the vakhter app once, or turn on notices at the root of its approval page")
	}
	base, err := s.gatewayURL(msg.From)
	if err != nil {
		return "", notice{}, "", err
	}
	n := *msg.Notice
	n.Title = cut(firstLine(msg.From+": "+n.Title), noticeTitleLimit)
	n.Body = cut(firstLine(n.Body), noticeBodyLimit)
	n.TTL = min(max(n.TTL, 0), ttlSeconds(policyNoticeTTL))
	if n.Op == "" {
		return msg.From, n, base + "/", nil
	}
	return msg.From, n, base + "/op/" + n.Op, nil
}

// noticeOnStart tells the phones, once for each start of the gateway, how many
// secrets of the sources that the owner reads are not loaded, so that the owner
// knows to run vakhter secrets load. It waits first: a restart that root does
// gives the secrets back within seconds, and a gateway that got them all has
// nothing to tell. The notice has no nonce, and a tap on it opens the root of
// the approval page. It names a count and a command, never a secret.
func (s *Server) noticeOnStart(ctx context.Context) {
	select {
	case <-time.After(s.cfg.StartNoticeWait):
	case <-ctx.Done():
		return
	}
	v := s.view.Load()
	missing := 0
	for _, name := range v.approved.OwnerSources() {
		missing += len(v.notLoadedSources[name])
	}
	if missing == 0 {
		return
	}
	noun := "secrets"
	if missing == 1 {
		noun = "secret"
	}
	body := fmt.Sprintf("%d %s not loaded. Run vakhter secrets load", missing, noun)
	app := &appNotice{Kind: secretsMissing, Count: missing}
	if senders := s.senders(); len(senders) > 0 {
		app.Source = onlyOne(senders)
		body = fmt.Sprintf("%d %s not loaded. Asked %s for them", missing, noun, oneOf(senders))
	}
	s.tell(notice{Title: "vakhter started", Body: body, TTL: ttlSeconds(startNoticeTTL), App: app})
}

// noticeQuiet tells the phones that nobody sends this gateway its owner
// secrets, and what the owner may do instead.
func (s *Server) noticeQuiet(senders []string) {
	me, _ := s.self()
	body := fmt.Sprintf("%s does not answer. On %s: vakhter secrets load", oneOf(senders), me.Name)
	switch {
	case me.OwnerLoad == policy.OwnerLoadRefused && len(senders) > 1:
		body = fmt.Sprintf("No lead gateway sends them. Start %s, and run vakhter secrets load there", oneOf(senders))
	case me.OwnerLoad == policy.OwnerLoadRefused:
		body = fmt.Sprintf("%s does not answer. Start it: %s takes its secrets only from it", senders[0], me.Name)
	}
	s.tell(notice{
		Title: "vakhter waits for its secrets", Body: body, TTL: ttlSeconds(startNoticeTTL),
		App: &appNotice{Kind: sourceQuiet, Source: onlyOne(senders)},
	})
}

// oneOf is the gateways in words, for a text that fits one of them too.
func oneOf(names []string) string { return strings.Join(names, " or ") }

// onlyOne is for an appNotice, which has room for one gateway name.
func onlyOne(names []string) string {
	if len(names) != 1 {
		return ""
	}
	return names[0]
}

// noticeReplaced tells the phones that the values of a send took the place of
// loaded ones. An owner who did not expect it learns of it at once.
func (s *Server) noticeReplaced(n int, source string) {
	s.tell(notice{
		Title: "vakhter replaced secrets", Body: replacedWords(n, source), TTL: ttlSeconds(startNoticeTTL),
		App: &appNotice{Kind: secretsChanged, Count: n, Source: source},
	})
}

func replacedWords(n int, source string) string {
	if n == 1 {
		return "1 loaded secret has a new value from " + source
	}
	return fmt.Sprintf("%d loaded secrets have new values from %s", n, source)
}

// noticeWrongCodes tells the phones that from may be in the hands of somebody
// who guesses its secrets.
func (s *Server) noticeWrongCodes(from string) {
	s.tell(notice{
		Title: "vakhter got many wrong codes", Body: wrongCodesWords(from), TTL: ttlSeconds(policyNoticeTTL),
		App: &appNotice{Kind: wrongCodesCame, Source: from},
	})
}

func wrongCodesWords(from string) string {
	return from + " sent many wrong codes of its secrets: an attack, or a bug. Run vakhter status here"
}

// push sends one payload to every phone with a subscription. It returns at
// once: each send runs in its own goroutine, and an error only goes to the log.
func (s *Server) push(payload []byte, ttl time.Duration) {
	if s.notices.subs == nil {
		return
	}
	subs, err := s.notices.subs.List()
	if err != nil {
		s.logf("notices: %v", err)
		return
	}
	for _, sub := range subs {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), noticeSendWait)
			defer cancel()
			err := s.notices.sender.Send(ctx, sub, payload, ttl)
			if errors.Is(err, webpush.ErrGone) {
				err = s.notices.subs.Remove(sub.Endpoint)
			}
			if err != nil {
				s.logf("notices: a phone did not get its notice: %v", err)
			}
		}()
	}
}

func firstLine(text string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(text), "\n")
	return strings.TrimSpace(line)
}

// cut shortens s to at most n bytes, on a character boundary, with an ellipsis.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n-len("…")]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "…"
}
