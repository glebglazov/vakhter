// Package totp makes the codes of a virtual MFA device from its seed, as RFC
// 6238 defines them with the only parameters that AWS takes: HMAC-SHA1, 6
// digits and a 30-second step. The seed is a secret, so no error and no
// printed Key holds it.
package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Period is the length of one time step. Each step has its own code.
const Period = 30 * time.Second

// Key is the seed of one MFA device. It prints as [totp seed].
type Key struct{ seed []byte }

func (Key) String() string                { return "[totp seed]" }
func (Key) GoString() string              { return "[totp seed]" }
func (Key) Format(f fmt.State, verb rune) { fmt.Fprint(f, "[totp seed]") }

// Parse reads a seed as 1Password gives it for a one-time password field, an
// otpauth://totp/...?secret=BASE32 URI, or as the bare base32 secret. A URI
// that names another algorithm, number of digits or period is refused,
// because AWS takes only SHA1, 6 and 30.
func Parse(text string) (Key, error) {
	text = strings.TrimSpace(text)
	secret := text
	if strings.HasPrefix(strings.ToLower(text), "otpauth:") {
		var err error
		if secret, err = secretOfURI(text); err != nil {
			return Key{}, err
		}
	}
	secret = strings.ToUpper(strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '=' {
			return -1
		}
		return r
	}, secret))
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	switch {
	case err != nil:
		return Key{}, errors.New("the TOTP seed is not base32 and not an otpauth://totp URI")
	case len(seed) == 0:
		return Key{}, errors.New("the TOTP seed is empty")
	}
	return Key{seed: seed}, nil
}

// secretOfURI checks the parameters of an otpauth URI and gives its secret.
// An error names a parameter, never its value or the URI: with a missing &, the
// value of any parameter can hold the seed.
func secretOfURI(text string) (string, error) {
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "otpauth" {
		return "", errors.New("the TOTP seed is an otpauth URI that cannot be read")
	}
	if u.Host != "totp" {
		return "", errors.New("the otpauth URI is not of type totp")
	}
	q := u.Query()
	for _, p := range []struct{ name, want string }{{"algorithm", "SHA1"}, {"digits", "6"}, {"period", "30"}} {
		if got := q.Get(p.name); got != "" && !strings.EqualFold(got, p.want) {
			return "", fmt.Errorf("the otpauth URI has another %s than %s, and AWS takes only that one", p.name, p.want)
		}
	}
	secret := q.Get("secret")
	if secret == "" {
		return "", errors.New("the otpauth URI has no secret")
	}
	return secret, nil
}

// Step is the number of the time step that t is in.
func Step(t time.Time) int64 { return t.Unix() / int64(Period/time.Second) }

// StepStart is when a step starts.
func StepStart(step int64) time.Time { return time.Unix(step*int64(Period/time.Second), 0) }

// Code is the 6-digit code of a step (RFC 4226 section 5.3 with RFC 6238's
// time counter).
func (k Key) Code(step int64) string {
	mac := hmac.New(sha1.New, k.seed)
	binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1_000_000)
}
