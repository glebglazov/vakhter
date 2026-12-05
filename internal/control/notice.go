package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/webpush"
)

// Notices tell the owner's phone that an operation waits for a passkey. A
// notice proves nothing: the passkey's signature over the challenge is still
// the proof. So a notice that is lost, late or sent to the wrong phone costs
// the owner a glance at the terminal and nothing else.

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
)

// notices is the push side of the gateway: its key, the phones, and how to
// reach the push service. Its zero value is off, for a gateway with no
// approval page.
type notices struct {
	sender *webpush.Sender
	subs   *webpush.Subscriptions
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

// notify sends a notice for a pending operation to every phone. It returns at
// once: each send runs in its own goroutine, and an error only goes to the log.
func (s *Server) notify(p *pendingOp) {
	payload, _ := json.Marshal(map[string]string{
		"nonce": p.nonce,
		"title": "Approve with your passkey",
		"body":  cut(firstLine(p.text), noticeBodyLimit),
	})
	s.push(payload, (p.expires.Sub(s.cfg.Now()) + time.Second - 1).Truncate(time.Second))
}

// noticeClose tells the phones that an operation ended, so that each removes
// its notice. The worker finds the notice by the nonce that tags it. Like a
// notice, it proves nothing.
func (s *Server) noticeClose(p *pendingOp) {
	payload, _ := json.Marshal(map[string]string{"close": p.nonce})
	s.push(payload, (s.cfg.ProofWait + time.Second - 1).Truncate(time.Second))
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
	if me, ok := s.self(); ok && me.SecretsFrom != "" {
		body = fmt.Sprintf("%d %s not loaded. Asked %s for them", missing, noun, me.SecretsFrom)
	}
	payload, _ := json.Marshal(map[string]string{"title": "vakhter started", "body": body})
	s.push(payload, startNoticeTTL)
}

// noticeQuiet tells the phones that the source of this gateway's owner
// secrets does not answer, and what the owner may do instead.
func (s *Server) noticeQuiet(me policy.Member) {
	body := fmt.Sprintf("%s does not answer. On %s: vakhter secrets load", me.SecretsFrom, me.Name)
	if me.OwnerLoad == policy.OwnerLoadRefused {
		body = fmt.Sprintf("%s does not answer. Start it: %s takes its secrets only from it", me.SecretsFrom, me.Name)
	}
	payload, _ := json.Marshal(map[string]string{"title": "vakhter waits for its secrets", "body": body})
	s.push(payload, startNoticeTTL)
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
