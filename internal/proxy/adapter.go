package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/adapter"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// adapterPlace finds the token and sets the secret by running the script of
// the tool. find_token sees the request without its body: it runs before the
// caller is known, and a caller with no token must not make the gateway buffer
// a body. apply sees the body only when the tool opts in.
type adapterPlace struct {
	prog *adapter.Program
	name string
	body bool
	host string
	now  func() time.Time
}

func (p adapterPlace) failed(fn string, err error) *failure {
	reason := "adapter " + p.name + " failed in " + fn
	var se *adapter.ScriptError
	if errors.As(err, &se) {
		reason = se.Error()
	}
	return &failure{http.StatusBadGateway, reason, "vakhter: the adapter failed"}
}

func (p adapterPlace) find(r *http.Request) (found, *failure) {
	if p.prog == nil {
		return found{}, &failure{http.StatusBadGateway, "adapter " + p.name + " is not loaded", "vakhter: the adapter failed"}
	}
	req := &adapter.Request{Method: r.Method, Host: p.host, Path: r.URL.EscapedPath(), Header: r.Header, RawQuery: r.URL.RawQuery}
	word, ok, err := p.prog.FindToken(r.Context(), req, p.now)
	if err != nil {
		return found{}, p.failed("find_token", err)
	}
	if !ok {
		return found{}, noToken
	}
	tw := parseTokenWord(word)
	return found{word: tw, apply: func(out *http.Request, s secretView) ([]string, *failure) {
		return p.apply(out, tw, s)
	}}, nil
}

func (p adapterPlace) apply(out *http.Request, tw tokenWord, s secretView) ([]string, *failure) {
	req := &adapter.Request{Method: out.Method, Host: p.host, Path: out.URL.EscapedPath(), Header: out.Header, RawQuery: out.URL.RawQuery}
	if p.body {
		body, tooBig, err := readBody(out)
		switch {
		case tooBig:
			return nil, &failure{http.StatusRequestEntityTooLarge, "body over the adapter limit", "vakhter: the request body is over 1 MiB, which an adapter that reads the body takes"}
		case err != nil:
			return nil, &failure{http.StatusBadRequest, "body could not be read", "vakhter: the request body could not be read"}
		}
		req.Body, req.HasBody = body, true
	}
	written, err := p.prog.Apply(out.Context(), req, adapter.Secret{Value: s.value, Values: s.values, Token: s.token, HasToken: s.hasToken}, p.now)
	if err != nil {
		return nil, p.failed("apply", err)
	}
	out.Header, out.URL.RawQuery = req.Header, req.RawQuery
	if req.Path != out.URL.EscapedPath() {
		decoded, err := url.PathUnescape(req.Path)
		if err != nil {
			return nil, p.failed("apply", nil)
		}
		out.URL.Path, out.URL.RawPath = decoded, req.Path
	}
	if holds(out, tw.Token) {
		return nil, &failure{http.StatusBadGateway, "adapter " + p.name + " left the gateway token in the request", "vakhter: the adapter failed"}
	}
	scrub := slices.Clone(written)
	for _, v := range append([]string{s.value, s.token}, mapValues(s.values)...) {
		if v != "" {
			scrub = append(scrub, v)
		}
	}
	return scrub, nil
}

// readBody reads the whole request body up to the adapter limit and puts it
// back, so that the request still carries it.
func readBody(out *http.Request) (body []byte, tooBig bool, err error) {
	if out.Body == nil || out.Body == http.NoBody {
		return nil, false, nil
	}
	body, err = io.ReadAll(io.LimitReader(out.Body, adapter.MaxBody+1))
	if err != nil {
		return nil, false, err
	}
	if len(body) > adapter.MaxBody {
		return nil, true, nil
	}
	out.Body, out.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	return body, false, nil
}

// holds says whether the gateway token is still in a header, in the query or in
// the path of the outgoing request, as it is or decoded.
func holds(out *http.Request, token string) bool {
	if token == "" {
		return false
	}
	for _, vs := range out.Header {
		for _, v := range vs {
			if strings.Contains(v, token) {
				return true
			}
		}
	}
	if strings.Contains(out.URL.Path, token) || strings.Contains(out.URL.EscapedPath(), token) {
		return true
	}
	q := out.URL.RawQuery
	if un, err := url.QueryUnescape(q); err == nil && strings.Contains(un, token) {
		return true
	}
	return strings.Contains(q, token)
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, k := range sortedKeys(m) {
		out = append(out, m[k])
	}
	return out
}

// adapterSecret reads the secret for a script: its main value, its with:
// values and, when the script has exchange(secret), the short token. The
// scrub list holds all of them.
func (g *Gateway) adapterSecret(ctx context.Context, state State, tool policy.Tool, id policy.SecretID, prog *adapter.Program) (secretView, []string, error) {
	main, with, scrub, err := loadValues(state, tool, id)
	if err != nil {
		return secretView{}, nil, err
	}
	view := secretView{value: main, values: with}
	if prog != nil && prog.HasExchange() {
		token, more, err := g.cachedToken(ctx, id, fingerprintOf([]string{"script", prog.Name(), sourceHash(state.Policy, tool)}, main, with), false, main, scrub,
			func(ctx context.Context, value string) (answer, error) {
				return g.sendScriptExchange(ctx, tool, prog, adapter.Secret{Value: value, Values: with})
			})
		if err != nil {
			return secretView{}, nil, err
		}
		view.token, view.hasToken = token, true
		scrub = append(more, token)
	}
	return view, scrub, nil
}

// sourceHash makes a change of the script start a new cache entry.
func sourceHash(p policy.Policy, tool policy.Tool) string {
	a, _ := p.Adapter(tool.Token.Adapter.Name)
	sum := sha256.Sum256([]byte(a.Source))
	return hex.EncodeToString(sum[:])
}

// loadValues reads the values of secret id from the vault: the main one, the
// with: values by name, and the scrub list that holds them.
func loadValues(state State, tool policy.Tool, id policy.SecretID) (string, map[string]string, []string, error) {
	main := state.Vault[id].Value()
	with := map[string]string{}
	for name := range tool.With[id.Name] {
		v, ok := state.Vault[id.With(secrets.Part(name))]
		if !ok {
			return "", nil, nil, errNotLoaded
		}
		with[name] = v.Value()
	}
	return main, with, append([]string{main}, mapValues(with)...), nil
}

// sendScriptExchange runs exchange(secret) and sends the request it returns.
// The URL must be https, with no user and no port, at a host of the tool, so a
// script cannot send the secret to another host. Its token field and its
// expiry field are read as the script says. A script gets no rotation: the
// refresh token that an answer holds is not kept.
func (g *Gateway) sendScriptExchange(ctx context.Context, tool policy.Tool, prog *adapter.Program, secret adapter.Secret) (answer, error) {
	ex, err := prog.Exchange(ctx, secret, g.now)
	if err != nil {
		return answer{}, err
	}
	u, err := url.Parse(ex.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || !slices.Contains(tool.Hosts, u.Hostname()) {
		return answer{}, errors.New("exchange url must be https at a host of the tool, with no port")
	}
	req, err := http.NewRequestWithContext(ctx, ex.Method, ex.URL, bytes.NewReader(ex.Body))
	if err != nil {
		return answer{}, errors.New("exchange request is not valid")
	}
	req.Header = ex.Header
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
	fields := answerFields{token: ex.TokenField, expiresIn: ex.ExpiresIn, expiresAt: ex.ExpiresAt}
	if fields.expiresIn == "" && fields.expiresAt == "" {
		fields.expiresIn = "expires_in"
	}
	a, err := parseAnswerFields(raw, fields, g.now())
	a.refreshToken = ""
	return a, err
}
