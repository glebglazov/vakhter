// Package apns sends notices to the vakhter apps through Apple's push service.
package apns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	production = "https://api.push.apple.com"
	sandbox    = "https://api.sandbox.push.apple.com"
	// authLife is how long one signed token serves. Apple refuses one that is
	// older than an hour, and a new one within 20 minutes of the last.
	authLife = 40 * time.Minute
	// MaxCollapse is how long Apple lets the name of a notice be.
	MaxCollapse = 64
)

// Key is the push key of an Apple team: the .p8 file from the developer
// account, with the two IDs that Apple shows for it. Who has it can send
// notices to the apps of the team, and nothing more.
type Key struct {
	Team string `json:"team"`
	ID   string `json:"key_id"`
	PEM  string `json:"key"`

	priv *ecdsa.PrivateKey
}

var appleID = regexp.MustCompile(`^[A-Z0-9]{10}$`)

// Check reads the PEM text and checks the two IDs. A key works only after it.
// An error never holds the key.
func (k *Key) Check() error {
	if !appleID.MatchString(k.Team) || !appleID.MatchString(k.ID) {
		return errors.New("the team ID and the key ID have 10 capital letters and digits each")
	}
	block, _ := pem.Decode([]byte(k.PEM))
	if block == nil {
		return errors.New("this is not the .p8 file of an Apple push key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	priv, ok := key.(*ecdsa.PrivateKey)
	if err != nil || !ok || priv.Curve != elliptic.P256() {
		return errors.New("this is not the .p8 file of an Apple push key")
	}
	k.priv = priv
	return nil
}

// Address is where Apple delivers a notice to one app on one device. It is no
// secret, for only the team's key can send to it, but it stays out of the logs.
type Address struct {
	Token string `json:"token"` // hex, from the device
	App   string `json:"app"`   // the app ID, which Apple calls the topic
	// Development: Xcode installed the app, so Apple's development server
	// has its address.
	Development bool `json:"development,omitempty"`
}

var (
	deviceToken = regexp.MustCompile(`^([0-9a-f]{2}){16,128}$`) // Apple gives no fixed size
	appID       = regexp.MustCompile(`^[A-Za-z0-9.-]{1,155}$`)
)

// Check refuses an address that is not in Apple's form. Token and App go into
// a URL and a header, so nothing else may.
func (a Address) Check() error {
	if !deviceToken.MatchString(a.Token) || !appID.MatchString(a.App) {
		return errors.New("this is not a push address")
	}
	return nil
}

// Push is one notice.
type Push struct {
	Payload []byte
	// Collapse names the notice: a later one with the same name takes its
	// place on the device.
	Collapse string
	// Until is how long Apple keeps it for a device that is off.
	Until time.Time
}

// ErrGone says that Apple does not know the address any more: the app is gone
// from the device. The caller forgets it.
var ErrGone = errors.New("the app is not on the device any more")

// Sender sends notices with one checked key.
type Sender struct {
	Key    Key
	Client *http.Client
	Now    func() time.Time

	mu     sync.Mutex
	auth   string
	signed time.Time
}

// Send gives one notice to Apple. An error never holds the address.
func (s *Sender) Send(ctx context.Context, to Address, p Push) error {
	if err := to.Check(); err != nil {
		return err
	}
	auth, err := s.authorization()
	if err != nil {
		return err
	}
	host := production
	if to.Development {
		host = sandbox
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, host+"/3/device/"+to.Token, bytes.NewReader(p.Payload))
	if err != nil {
		return errors.New("this is not a push address")
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Apns-Topic", to.App)
	req.Header.Set("Apns-Push-Type", "alert")
	req.Header.Set("Apns-Priority", "10")
	req.Header.Set("Apns-Expiration", strconv.FormatInt(p.Until.Unix(), 10))
	if p.Collapse != "" {
		req.Header.Set("Apns-Collapse-Id", p.Collapse)
	}
	res, err := s.Client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // its text holds the URL
			err = ue.Err
		}
		return fmt.Errorf("Apple did not answer: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK {
		return nil
	}
	if res.StatusCode == http.StatusGone {
		return ErrGone
	}
	var why struct {
		Reason string `json:"reason"`
	}
	json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&why)
	return refusal(res.StatusCode, why.Reason)
}

// appleReason is the form of the reasons that Apple lists.
var appleReason = regexp.MustCompile(`^[A-Za-z]{1,64}$`)

// refusal says what the owner can do about a reason of Apple.
func refusal(status int, reason string) error {
	hint := map[string]string{
		"InvalidProviderToken":       "the key, its key ID and the team ID do not go together, or the key is revoked",
		"BadEnvironmentKeyIdInToken": "the key is for the other environment: an app from Xcode needs Sandbox, one from TestFlight needs Production",
		"BadDeviceToken":             "the address is for the other environment, or the app is of another team",
		"DeviceTokenNotForTopic":     "the app has another app ID now: open it once",
		"TopicDisallowed":            "the key may not send to this app ID",
	}[reason]
	switch {
	case !appleReason.MatchString(reason):
		return fmt.Errorf("Apple answered %d", status)
	case hint == "":
		return fmt.Errorf("Apple answered %d %s", status, reason)
	}
	return fmt.Errorf("Apple answered %d %s: %s", status, reason, hint)
}

// authorization is the signed token that says which team sends: ES256 over the
// key ID, the team and the time.
func (s *Sender) authorization() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	if age := now.Sub(s.signed); s.auth != "" && age >= 0 && age < authLife {
		return s.auth, nil
	}
	if s.Key.priv == nil {
		return "", errors.New("the Apple push key was not checked")
	}
	b64 := base64.RawURLEncoding
	head, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": s.Key.ID})
	claims, _ := json.Marshal(map[string]any{"iss": s.Key.Team, "iat": now.Unix()})
	text := b64.EncodeToString(head) + "." + b64.EncodeToString(claims)
	digest := sha256.Sum256([]byte(text))
	r, v, err := ecdsa.Sign(rand.Reader, s.Key.priv, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64) // r and s, each 32 bytes, as JWS wants
	r.FillBytes(sig[:32])
	v.FillBytes(sig[32:])
	s.auth, s.signed = "bearer "+text+"."+b64.EncodeToString(sig), now
	return s.auth, nil
}
