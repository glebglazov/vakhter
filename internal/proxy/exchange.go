package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/policy"
)

const (
	// exchangeMargin is how long before its end the gateway stops using a short
	// token: the same margin as for STS keys.
	exchangeMargin = 5 * time.Minute
	// exchangeTimeout bounds one exchange. It does not follow the caller that
	// started it: other callers wait for the same answer.
	exchangeTimeout = 30 * time.Second
	maxExchangeBody = 1 << 20
)

// exchangeCache keeps, for each secret, the short token that its exchange gave,
// and the refresh token that the last answer rotated to. It is per secret, not
// per caller: authorize runs before the cache is read, so a caller reads only
// the token of the secret that it was granted.
type exchangeCache struct {
	mu      sync.Mutex
	entries map[policy.SecretID]*exchanged
}

type exchanged struct {
	// fingerprint covers what the token depends on: the exchange and the loaded
	// values. When a reload or a policy change alters any of them, the entry
	// starts again, so a short token never outlives the secret that made it.
	fingerprint string
	// values hashes the loaded values alone. An entry that a change of the
	// exchange settings starts again keeps its rotated token while it is equal.
	values  string
	token   string
	expires time.Time
	// rotated is the refresh_token that the last answer gave. It is the value
	// of the secret for the next exchange, kept in memory only.
	rotated string
	flight  *flight
}

// flight is one exchange in progress. Callers that need the same token wait for it.
type flight struct {
	done  chan struct{}
	token string
	err   error
}

// answer is the part of an exchange's reply that the gateway reads.
type answer struct {
	token        string
	expiresIn    time.Duration // 0 when the answer gives none
	refreshToken string
}

// shortToken returns the short token of the secret id of tool, and the values
// that an answer must not carry: the secret and its with: values. It sends
// one exchange at a time per secret, and keeps its token until 5 minutes
// before it ends. A failure is an error with no secret in it, and is not kept.
func (g *Gateway) shortToken(ctx context.Context, state State, tool policy.Tool, id policy.SecretID) (string, []string, error) {
	ex := tool.Token.Exchange
	main, with, scrub, err := loadValues(state, tool, id)
	if err != nil {
		return "", nil, err
	}
	return g.cachedToken(ctx, id, fingerprint(ex, main, with), ex.Rotates(), main, scrub, func(ctx context.Context, value string) (answer, error) {
		return g.sendExchange(ctx, tool, ex, value, with)
	})
}

// cachedToken returns the short token of secret id. fetch makes one exchange
// from a value: the secret, or the refresh token that the last answer
// rotated to. A token is kept as rotated only when rotates is true, that is,
// when the exchange is a refresh_token grant that sends the secret as its
// refresh_token. The cache starts again when fp changes. scrub is the list of
// values that the caller already holds; the result adds a rotated token.
func (g *Gateway) cachedToken(ctx context.Context, id policy.SecretID, fp fprint, rotates bool, main string, scrub []string, fetch func(ctx context.Context, value string) (answer, error)) (string, []string, error) {
	c := &g.exchanges
	// done adds the rotated refresh token, which is a secret too, to the list.
	done := func(e *exchanged, token string, err error) (string, []string, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if e.rotated != "" {
			scrub = append(scrub, e.rotated)
		}
		return token, scrub, err
	}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[policy.SecretID]*exchanged{}
	}
	e := c.entries[id]
	if e == nil || e.fingerprint != fp.all {
		next := &exchanged{fingerprint: fp.all, values: fp.values}
		if e != nil && rotates && e.values == fp.values {
			next.rotated = e.rotated
		}
		e = next
		c.entries[id] = e
	}
	if e.token != "" && g.now().Before(e.expires) {
		token := e.token
		c.mu.Unlock()
		return done(e, token, nil)
	}
	if f := e.flight; f != nil {
		c.mu.Unlock()
		select {
		case <-f.done:
			return done(e, f.token, f.err)
		case <-ctx.Done():
			return "", nil, ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	e.flight = f
	value := main
	if e.rotated != "" {
		value = e.rotated
	}
	c.mu.Unlock()

	xctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), exchangeTimeout)
	defer cancel()
	a, err := fetch(xctx, value)

	c.mu.Lock()
	if e.flight == f {
		e.flight = nil
	}
	if err == nil && e.fingerprint == fp.all {
		e.token = a.token
		e.expires = time.Time{}
		if a.expiresIn > exchangeMargin {
			e.expires = g.now().Add(a.expiresIn - exchangeMargin)
		}
		if rotates && a.refreshToken != "" {
			e.rotated = a.refreshToken
		}
	}
	c.mu.Unlock()
	f.token, f.err = a.token, err
	close(f.done)
	return done(e, a.token, err)
}

// sendExchange posts the form of ex to its URL, which the policy check made a
// host of the tool, and reads the answer. No error holds a value of the secret.
func (g *Gateway) sendExchange(ctx context.Context, tool policy.Tool, ex policy.Exchange, secret string, with map[string]string) (answer, error) {
	if !slices.Contains(tool.Hosts, ex.Host()) {
		return answer{}, errors.New("exchange url is not a host of the tool")
	}
	pairs := []string{"{" + policy.SecretPlaceholder + "}", secret}
	for _, name := range sortedKeys(with) {
		pairs = append(pairs, "{"+name+"}", with[name])
	}
	fill := strings.NewReplacer(pairs...) // one pass: a value that holds "{x}" stays as it is
	form := url.Values{}
	for k, v := range ex.Form {
		form.Set(k, fill.Replace(v))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ex.URL, strings.NewReader(form.Encode()))
	if err != nil {
		return answer{}, errors.New("exchange request is not valid")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := g.transport().RoundTrip(req)
	if err != nil {
		return answer{}, errors.New("exchange could not reach the token url")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxExchangeBody+1))
	switch {
	case resp.StatusCode/100 != 2:
		return answer{}, fmt.Errorf("exchange answered %d", resp.StatusCode)
	case err != nil || len(raw) > maxExchangeBody:
		return answer{}, errors.New("exchange answer could not be read")
	}
	return parseAnswer(raw, ex.Token)
}

// answerFields names the fields of an exchange answer that the gateway reads.
// expiresAt, when set, is a Unix time in seconds or an RFC 3339 time.
type answerFields struct {
	token, expiresIn, expiresAt string
}

func parseAnswer(raw []byte, field string) (answer, error) {
	return parseAnswerFields(raw, answerFields{token: field, expiresIn: "expires_in"}, time.Time{})
}

// parseAnswerFields reads the answer; now is the time that expiresAt counts from.
func parseAnswerFields(raw []byte, f answerFields, now time.Time) (answer, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return answer{}, errors.New("exchange answer is not JSON")
	}
	var a answer
	if json.Unmarshal(fields[f.token], &a.token); a.token == "" {
		// The field name may come from a script, so it stays out of the error.
		return answer{}, errors.New("exchange answer has no token")
	}
	json.Unmarshal(fields["refresh_token"], &a.refreshToken)
	if f.expiresIn != "" {
		if secs, ok := number(fields[f.expiresIn]); ok {
			a.expiresIn = lifetime(secs)
		}
	}
	if f.expiresAt != "" {
		if secs, ok := number(fields[f.expiresAt]); ok {
			a.expiresIn = lifetime(secs - float64(now.Unix()))
		} else if end, ok := timeOf(fields[f.expiresAt]); ok {
			a.expiresIn = lifetime(end.Sub(now).Seconds())
		}
	}
	return a, nil
}

// maxLifetime caps how long the gateway keeps a short token, whatever the
// answer says.
const maxLifetime = 24 * time.Hour

// lifetime turns seconds from an answer into a duration to keep a token. A
// value that is not finite or is not above 0 gives 0, which is not cacheable.
func lifetime(secs float64) time.Duration {
	switch {
	case math.IsNaN(secs) || math.IsInf(secs, 0) || secs <= 0:
		return 0
	case secs >= maxLifetime.Seconds():
		return maxLifetime
	}
	return time.Duration(secs * float64(time.Second))
}

// number reads a JSON number, or a string that holds one: servers send both.
func number(raw json.RawMessage) (float64, bool) {
	var n json.Number
	if json.Unmarshal(raw, &n) != nil {
		var text string
		json.Unmarshal(raw, &text)
		n = json.Number(text)
	}
	v, err := strconv.ParseFloat(string(n), 64)
	return v, err == nil
}

// timeOf reads an RFC 3339 string. Unix seconds go through number.
func timeOf(raw json.RawMessage) (time.Time, bool) {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		if t, err := time.Parse(time.RFC3339, text); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// fingerprint is a hash of what a cached token depends on. It is a hash so that
// the cache holds no second copy of a value in a form that could be printed.
func fingerprint(ex policy.Exchange, main string, with map[string]string) fprint {
	parts := []string{ex.URL, ex.Token}
	for _, k := range ex.FormKeys() {
		parts = append(parts, k, ex.Form[k])
	}
	return fingerprintOf(parts, main, with)
}

// fprint is the fingerprint of an exchange: all covers the exchange and the
// values, values the values alone.
type fprint struct{ all, values string }

// fingerprintOf hashes the parts that describe the exchange, then the values.
func fingerprintOf(parts []string, main string, with map[string]string) fprint {
	vh := sha256.New()
	put := func(h io.Writer, s string) { fmt.Fprintf(h, "%d:%s", len(s), s) }
	put(vh, main)
	for _, k := range sortedKeys(with) {
		put(vh, k)
		put(vh, with[k])
	}
	values := hex.EncodeToString(vh.Sum(nil))
	h := sha256.New()
	for _, p := range parts {
		put(h, p)
	}
	put(h, values)
	return fprint{all: hex.EncodeToString(h.Sum(nil)), values: values}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

var errNotLoaded = errors.New("a value of the secret is not loaded")
