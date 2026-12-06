package adapter

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"go.starlark.net/starlark"
)

// requestValue is the `req` of a script: method, host, path, headers, query,
// and body when the tool opted in. Reading is always allowed; writing only
// in apply.
type requestValue struct {
	r        *Request
	headers  *headersValue
	query    *queryValue
	path     string // the escaped path as it now stands
	writable bool
}

func newRequest(r *Request, writable bool) *requestValue {
	h := r.Header
	if writable {
		h = h.Clone() // commit copies the edited headers back
	}
	return &requestValue{
		r:        r,
		headers:  &headersValue{h: h, writable: writable},
		query:    &queryValue{pairs: queryPairs(r.RawQuery), writable: writable},
		path:     r.Path,
		writable: writable,
	}
}

// commit puts the script's edits into r.
func (v *requestValue) commit(r *Request) {
	r.Header = v.headers.h
	r.RawQuery = v.query.encode()
	r.Path = v.path
}

// written lists the values that the script set in headers, in the query and
// in the path, except those that it marked public. A path that the script did
// not change is not a value that it wrote.
func (v *requestValue) written() []string {
	out := append(append([]string(nil), v.headers.set...), v.query.set...)
	if v.path != v.r.Path {
		decoded, _ := url.PathUnescape(v.path)
		out = append(out, v.path, decoded)
	}
	return out
}

// SetField is req.path = "/escaped/path", in apply only. The path must be an
// escaped path that starts with "/" and holds no query, fragment or control
// character, so the gateway can send it as it stands.
func (v *requestValue) SetField(name string, val starlark.Value) error {
	if name != "path" {
		return starlark.NoSuchAttrError(fmt.Sprintf("request has no .%s field or method", name))
	}
	if !v.writable {
		return fmt.Errorf("the request is read only in find_token")
	}
	s, ok := starlark.AsString(val)
	if !ok {
		return fmt.Errorf("req.path is a string, got %s", val.Type())
	}
	if _, err := url.PathUnescape(s); err != nil || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") ||
		strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r == 0x7f || r == '?' || r == '#' || r == '\\' }) {
		return fmt.Errorf("req.path must be an escaped path that starts with a single /")
	}
	v.path = s
	return nil
}

func (v *requestValue) String() string        { return "<request>" }
func (v *requestValue) Type() string          { return "request" }
func (v *requestValue) Freeze()               {}
func (v *requestValue) Truth() starlark.Bool  { return true }
func (v *requestValue) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: request") }
func (v *requestValue) AttrNames() []string {
	return []string{"body", "headers", "host", "method", "path", "query"}
}

func (v *requestValue) Attr(name string) (starlark.Value, error) {
	switch name {
	case "method":
		return starlark.String(v.r.Method), nil
	case "host":
		return starlark.String(v.r.Host), nil
	case "path":
		return starlark.String(v.path), nil
	case "headers":
		return v.headers, nil
	case "query":
		return v.query, nil
	case "body":
		if !v.r.HasBody {
			return nil, fmt.Errorf("req.body: the tool does not read the body; set adapter_body: true")
		}
		return starlark.Bytes(v.r.Body), nil
	}
	return nil, nil
}

// headersValue is the headers of a request, with case-insensitive names. A
// script reads with headers["X"] (an error when missing) or headers.get("X"),
// and writes with headers["X"] = v, headers.set and headers.delete.
type headersValue struct {
	h        http.Header
	writable bool
	set      []string // every value written that is not public
}

func (h *headersValue) String() string        { return "<headers>" }
func (h *headersValue) Type() string          { return "headers" }
func (h *headersValue) Freeze()               {}
func (h *headersValue) Truth() starlark.Bool  { return starlark.Bool(len(h.h) > 0) }
func (h *headersValue) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: headers") }
func (h *headersValue) AttrNames() []string   { return []string{"delete", "get", "has", "set"} }

func (h *headersValue) Get(k starlark.Value) (starlark.Value, bool, error) {
	name, ok := starlark.AsString(k)
	if !ok {
		return nil, false, fmt.Errorf("header names are strings, got %s", k.Type())
	}
	if vs := h.h.Values(name); len(vs) > 0 {
		return starlark.String(vs[0]), true, nil
	}
	return nil, false, nil
}

func (h *headersValue) SetKey(k, v starlark.Value) error {
	name, ok := starlark.AsString(k)
	value, ok2 := starlark.AsString(v)
	if !ok || !ok2 {
		return fmt.Errorf("a header name and value are strings")
	}
	return h.put(name, value, false)
}

func (h *headersValue) put(name, value string, public bool) error {
	switch {
	case !h.writable:
		return fmt.Errorf("the request is read only in find_token")
	case name == "" || strings.ContainsAny(name, " \t\r\n:") || strings.ContainsAny(value, "\r\n"):
		return fmt.Errorf("not a valid header")
	}
	h.h.Set(name, value)
	if !public {
		h.set = append(h.set, value)
	}
	return nil
}

func (h *headersValue) Attr(name string) (starlark.Value, error) {
	switch name {
	case "get":
		return starlark.NewBuiltin("headers.get", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
			var key string
			var dflt starlark.Value = starlark.None
			if err := starlark.UnpackArgs(b.Name(), args, kw, "name", &key, "default?", &dflt); err != nil {
				return nil, err
			}
			if vs := h.h.Values(key); len(vs) > 0 {
				return starlark.String(vs[0]), nil
			}
			return dflt, nil
		}), nil
	case "has":
		return starlark.NewBuiltin("headers.has", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
			var key string
			if err := starlark.UnpackArgs(b.Name(), args, kw, "name", &key); err != nil {
				return nil, err
			}
			return starlark.Bool(len(h.h.Values(key)) > 0), nil
		}), nil
	case "set":
		return starlark.NewBuiltin("headers.set", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
			var key, value string
			var public bool
			if err := starlark.UnpackArgs(b.Name(), args, kw, "name", &key, "value", &value, "public?", &public); err != nil {
				return nil, err
			}
			return starlark.None, h.put(key, value, public)
		}), nil
	case "delete":
		return starlark.NewBuiltin("headers.delete", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
			var key string
			if err := starlark.UnpackArgs(b.Name(), args, kw, "name", &key); err != nil {
				return nil, err
			}
			if !h.writable {
				return nil, fmt.Errorf("the request is read only in find_token")
			}
			h.h.Del(key)
			return starlark.None, nil
		}), nil
	}
	return nil, nil
}

// queryValue is the query of a request as the pairs that the caller wrote. A
// pair that the script does not touch goes upstream byte for byte.
type queryValue struct {
	pairs    []string
	writable bool
	set      []string // every value written that is not public
}

func (q *queryValue) String() string        { return "<query>" }
func (q *queryValue) Type() string          { return "query" }
func (q *queryValue) Freeze()               {}
func (q *queryValue) Truth() starlark.Bool  { return starlark.Bool(len(q.pairs) > 0) }
func (q *queryValue) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: query") }
func (q *queryValue) AttrNames() []string {
	return []string{"delete", "encode", "get", "get_all", "set"}
}

// encode is the raw query string as it now stands.
func (q *queryValue) encode() string { return strings.Join(q.pairs, "&") }

func (q *queryValue) values(name string) []string {
	var out []string
	for _, p := range q.pairs {
		if queryKey(p) != name {
			continue
		}
		_, v, _ := strings.Cut(p, "=")
		if d, err := url.QueryUnescape(v); err == nil {
			v = d
		}
		out = append(out, v)
	}
	return out
}

func (q *queryValue) Attr(name string) (starlark.Value, error) {
	fn := func(f func(args starlark.Tuple, kw []starlark.Tuple, b *starlark.Builtin) (starlark.Value, error)) starlark.Value {
		return starlark.NewBuiltin("query."+name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
			return f(args, kw, b)
		})
	}
	readOnly := fmt.Errorf("the request is read only in find_token")
	switch name {
	case "get":
		return fn(func(args starlark.Tuple, kw []starlark.Tuple, b *starlark.Builtin) (starlark.Value, error) {
			var key string
			var dflt starlark.Value = starlark.None
			if err := starlark.UnpackArgs(b.Name(), args, kw, "name", &key, "default?", &dflt); err != nil {
				return nil, err
			}
			if vs := q.values(key); len(vs) > 0 {
				return starlark.String(vs[0]), nil
			}
			return dflt, nil
		}), nil
	case "get_all":
		return fn(func(args starlark.Tuple, kw []starlark.Tuple, b *starlark.Builtin) (starlark.Value, error) {
			var key string
			if err := starlark.UnpackArgs(b.Name(), args, kw, "name", &key); err != nil {
				return nil, err
			}
			var out []starlark.Value
			for _, v := range q.values(key) {
				out = append(out, starlark.String(v))
			}
			return starlark.NewList(out), nil
		}), nil
	case "encode":
		return fn(func(args starlark.Tuple, kw []starlark.Tuple, b *starlark.Builtin) (starlark.Value, error) {
			if err := starlark.UnpackArgs(b.Name(), args, kw); err != nil {
				return nil, err
			}
			return starlark.String(q.encode()), nil
		}), nil
	case "set":
		return fn(func(args starlark.Tuple, kw []starlark.Tuple, b *starlark.Builtin) (starlark.Value, error) {
			var key, value string
			var public bool
			if err := starlark.UnpackArgs(b.Name(), args, kw, "name", &key, "value", &value, "public?", &public); err != nil {
				return nil, err
			}
			if !q.writable {
				return nil, readOnly
			}
			q.setPair(key, value, public)
			return starlark.None, nil
		}), nil
	case "delete":
		return fn(func(args starlark.Tuple, kw []starlark.Tuple, b *starlark.Builtin) (starlark.Value, error) {
			var key string
			if err := starlark.UnpackArgs(b.Name(), args, kw, "name", &key); err != nil {
				return nil, err
			}
			if !q.writable {
				return nil, readOnly
			}
			q.pairs = deleteKey(q.pairs, key)
			return starlark.None, nil
		}), nil
	}
	return nil, nil
}

// setPair gives the parameter one value: the first pair of that name takes it,
// later ones go, and a missing one is added at the end.
func (q *queryValue) setPair(key, value string, public bool) {
	pair := url.QueryEscape(key) + "=" + url.QueryEscape(value)
	if !public {
		q.set = append(q.set, value, url.QueryEscape(value))
	}
	var kept []string
	placed := false
	for _, p := range q.pairs {
		switch {
		case queryKey(p) != key:
			kept = append(kept, p)
		case !placed:
			kept = append(kept, pair)
			placed = true
		}
	}
	if !placed {
		kept = append(kept, pair)
	}
	q.pairs = kept
}

func deleteKey(pairs []string, key string) []string {
	var kept []string
	for _, p := range pairs {
		if queryKey(p) != key {
			kept = append(kept, p)
		}
	}
	return kept
}
