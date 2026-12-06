package adapter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	starlarkjson "go.starlark.net/lib/json"
	"go.starlark.net/starlark"
)

// ExchangeRequest is the request that exchange(secret) asks the gateway to
// send, and where to read the short token in the answer. The gateway checks
// the URL is a host of the tool before it sends anything.
type ExchangeRequest struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
	// TokenField is the JSON field of the access token, "access_token" by default.
	TokenField string
	// ExpiresIn names the field that holds the lifetime in seconds, and
	// ExpiresAt the field that holds the end as Unix seconds or RFC 3339. At
	// most one is set; with neither the gateway reads "expires_in".
	ExpiresIn, ExpiresAt string
}

// Exchange runs exchange(secret). secret.token is None here.
func (p *Program) Exchange(ctx context.Context, secret Secret, clock Clock) (ExchangeRequest, error) {
	if p.exchangeFn == nil {
		return ExchangeRequest{}, errors.New("the adapter has no exchange")
	}
	secret.HasToken = false
	v, err := p.call(ctx, "exchange", p.exchangeFn, clock, secret.value())
	if err != nil {
		return ExchangeRequest{}, err
	}
	req, err := parseExchange(v)
	if err != nil {
		return ExchangeRequest{}, &ScriptError{p.name, "exchange", err}
	}
	return req, nil
}

func parseExchange(v starlark.Value) (ExchangeRequest, error) {
	d, ok := v.(*starlark.Dict)
	if !ok {
		return ExchangeRequest{}, errors.New("exchange must return a dict, got " + v.Type())
	}
	req := ExchangeRequest{Method: http.MethodPost, Header: http.Header{}, TokenField: "access_token"}
	var form, js starlark.Value
	for _, item := range d.Items() {
		key, _ := starlark.AsString(item[0])
		val := item[1]
		str := func() (string, error) {
			s, ok := starlark.AsString(val)
			if !ok {
				return "", fmt.Errorf("exchange %s must be a string", key)
			}
			return s, nil
		}
		var err error
		switch key {
		case "method":
			req.Method, err = str()
		case "url":
			req.URL, err = str()
		case "token":
			req.TokenField, err = str()
		case "expires_in":
			req.ExpiresIn, err = str()
		case "expires_at":
			req.ExpiresAt, err = str()
		case "headers":
			hd, ok := val.(*starlark.Dict)
			if !ok {
				return req, errors.New("exchange headers must be a dict")
			}
			for _, h := range hd.Items() {
				k, ok1 := starlark.AsString(h[0])
				hv, ok2 := starlark.AsString(h[1])
				if !ok1 || !ok2 || k == "" || strings.ContainsAny(k+hv, "\r\n") {
					return req, errors.New("exchange headers hold strings")
				}
				req.Header.Set(k, hv)
			}
		case "form":
			form = val
		case "json":
			js = val
		default:
			return req, fmt.Errorf("exchange has no field %q", key)
		}
		if err != nil {
			return req, err
		}
	}
	switch {
	case req.URL == "":
		return req, errors.New("exchange needs a url")
	case req.Method != http.MethodGet && req.Method != http.MethodPost:
		return req, errors.New("exchange method must be GET or POST")
	case form != nil && js != nil:
		return req, errors.New("exchange takes form or json, not both")
	case req.ExpiresIn != "" && req.ExpiresAt != "":
		return req, errors.New("exchange takes expires_in or expires_at, not both")
	}
	if form != nil {
		fd, ok := form.(*starlark.Dict)
		if !ok {
			return req, errors.New("exchange form must be a dict")
		}
		values := url.Values{}
		var keys []string
		for _, item := range fd.Items() {
			k, ok1 := starlark.AsString(item[0])
			fv, ok2 := starlark.AsString(item[1])
			if !ok1 || !ok2 {
				return req, errors.New("exchange form holds strings")
			}
			keys = append(keys, k)
			values.Set(k, fv)
		}
		sort.Strings(keys)
		req.Body = []byte(values.Encode())
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if js != nil {
		text, err := starlark.Call(&starlark.Thread{Name: "json"}, starlarkjson.Module.Members["encode"], starlark.Tuple{js}, nil)
		if err != nil {
			return req, errors.New("exchange json cannot be written")
		}
		req.Body = []byte(text.(starlark.String))
		req.Header.Set("Content-Type", "application/json")
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	return req, nil
}
