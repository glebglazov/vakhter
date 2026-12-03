package webpush

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Subscription is what a browser gives for one push service endpoint. The
// endpoint's path is a bearer secret for sending to that browser, and the keys
// decide who can read the messages: none of it belongs in a log line.
type Subscription struct {
	Endpoint string `json:"endpoint"`
	P256dh   []byte `json:"p256dh"`
	Auth     []byte `json:"auth"`
}

// ErrGone says that the push service dropped the subscription (404 or 410):
// the browser unsubscribed or the app is gone. The caller forgets it.
var ErrGone = errors.New("the push service dropped the subscription")

// Sender sends messages to push services with one VAPID key.
type Sender struct {
	Key     *VAPIDKey
	Subject string       // an https: or mailto: URL that the push service may contact
	Client  *http.Client // the seam: tests put a client that never leaves the process
	Now     func() time.Time
}

// Send encrypts payload for sub and posts it. The push service keeps the
// message for ttl at most; the notice is of no use after the challenge ends.
// An error never holds the endpoint.
func (s *Sender) Send(ctx context.Context, sub Subscription, payload []byte, ttl time.Duration) error {
	endpoint, err := url.Parse(sub.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" {
		return errors.New("the subscription endpoint is not an https URL")
	}
	body, err := Encrypt(payload, sub.P256dh, sub.Auth)
	if err != nil {
		return err
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	auth, err := s.Key.authorization(endpoint, s.Subject, now())
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("the subscription endpoint is not a URL")
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("TTL", strconv.Itoa(int(ttl/time.Second)))
	req.Header.Set("Urgency", "high")
	res, err := s.Client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // its text holds the URL
			err = ue.Err
		}
		return fmt.Errorf("the push service did not answer: %w", err)
	}
	res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusGone:
		return ErrGone
	case res.StatusCode >= 300:
		return fmt.Errorf("the push service answered %d", res.StatusCode)
	}
	return nil
}
