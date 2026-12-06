// Package adapter runs the Starlark scripts that let a tool of the gateway find
// the gateway token in a request and put the secret in, in ways that YAML
// cannot say. A script is text in the policy folder, so the person who approves
// a policy reads it. It runs in a sandbox: no load(), no network, no files,
// print goes nowhere, and each run has a step limit and a time limit.
//
// A script defines find_token(req) and apply(req, secret), and may define
// exchange(secret). The package knows nothing of the proxy: the caller gives
// it a Request, and takes back the changes and the values to scrub.
package adapter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
	"go.starlark.net/syntax"
)

const (
	// MaxSteps and TimeLimit bound one call of one function of a script. A
	// script that loops, or waits on a huge computation, is stopped.
	MaxSteps  = 1_000_000
	TimeLimit = 2 * time.Second
	// MaxBody is the largest request body that a script may read.
	MaxBody = 1 << 20
	// MinScrub is the shortest value that a script writes into a request and
	// that then goes on the scrub list. A shorter one would redact ordinary
	// text. A script marks a longer value public=True to keep it off the list.
	MinScrub = 8
	// MaxSource is the largest script, and MaxAdapters the most scripts in one policy.
	MaxSource   = 64 << 10
	MaxAdapters = 32
)

// maxSteps and timeLimit are what a run gets; a test lowers them.
var (
	maxSteps  uint64 = MaxSteps
	timeLimit        = TimeLimit
)

// Program is a compiled script. It is safe for concurrent use: each call has
// its own thread, and the globals of the script are frozen.
type Program struct {
	name       string
	findToken  starlark.Callable
	apply      starlark.Callable
	exchangeFn starlark.Callable // nil when the script has no exchange
}

// ScriptError is the failure of one function of a script. Its text names the
// adapter and the function and nothing else, so it may go to the audit log:
// the cause can hold a value that the script handled. Detail gives the cause,
// for the author of a script and for tests, never for a log.
type ScriptError struct {
	Adapter, Func string
	cause         error
}

func (e *ScriptError) Error() string {
	return fmt.Sprintf("adapter %s failed in %s", e.Adapter, e.Func)
}
func (e *ScriptError) Unwrap() error { return nil }

// Detail is the script's own error text, with its backtrace.
func (e *ScriptError) Detail() string {
	var eval *starlark.EvalError
	if errors.As(e.cause, &eval) {
		return eval.Backtrace()
	}
	return e.cause.Error()
}

// Compile reads src as the script called name, runs its top level once (which
// checkTopLevel first limits to definitions and literals, because staging a
// policy needs no proof and so the top level is code that nobody approved), and
// checks that it defines the functions that an adapter needs. A syntax error, a
// load(), or a missing function is an error here, so a bad script fails the
// policy load and never a call.
func Compile(name string, src []byte) (*Program, error) {
	if len(src) > MaxSource {
		return nil, fmt.Errorf("adapter %s: the script is over %d KiB", name, MaxSource>>10)
	}
	opts := &syntax.FileOptions{Set: true}
	file, prog, err := starlark.SourceProgramOptions(opts, name+".star", src, universe().Has)
	if err != nil {
		return nil, fmt.Errorf("adapter %s: %w", name, err)
	}
	if err := checkTopLevel(file); err != nil {
		return nil, fmt.Errorf("adapter %s: %w", name, err)
	}
	th := newThread(name, nil)
	stop := limit(th)
	globals, err := prog.Init(th, universe())
	stop()
	if err != nil {
		return nil, fmt.Errorf("adapter %s: %w", name, err)
	}
	globals.Freeze()
	p := &Program{name: name}
	for _, fn := range []struct {
		name     string
		dst      *starlark.Callable
		required bool
	}{{"find_token", &p.findToken, true}, {"apply", &p.apply, true}, {"exchange", &p.exchangeFn, false}} {
		v, ok := globals[fn.name]
		switch c, callable := v.(starlark.Callable); {
		case ok && callable:
			*fn.dst = c
		case ok:
			return nil, fmt.Errorf("adapter %s: %s must be a function", name, fn.name)
		case fn.required:
			return nil, fmt.Errorf("adapter %s: it must define %s", name, fn.name)
		}
	}
	return p, nil
}

// Name is the adapter's name, the file name without .star.
func (p *Program) Name() string { return p.name }

// HasExchange says whether the script defines exchange(secret).
func (p *Program) HasExchange() bool { return p.exchangeFn != nil }

// Request is what a script sees of an HTTP request. Header, RawQuery and Path
// (escaped) are the script's to change when it runs apply; body is read only.
type Request struct {
	Method, Host, Path string
	Header             http.Header
	RawQuery           string
	// Body is set only for a tool that opted in; then HasBody is true.
	Body    []byte
	HasBody bool
}

// Secret is the one secret that authorize picked: its main value, its with:
// values, and, after an exchange, the short token.
type Secret struct {
	Value  string
	Values map[string]string
	Token  string
	// HasToken is true when an exchange gave Token; else secret.token is None.
	HasToken bool
}

func (s Secret) value() starlark.Value {
	values := starlark.NewDict(len(s.Values))
	for k, v := range s.Values {
		values.SetKey(starlark.String(k), starlark.String(v))
	}
	values.Freeze()
	var token starlark.Value = starlark.None
	if s.HasToken {
		token = starlark.String(s.Token)
	}
	return starlarkstruct.FromStringDict(starlarkstruct.Default, starlark.StringDict{
		"value": starlark.String(s.Value), "values": values, "token": token,
	})
}

// Clock gives now() to a script. A test sets it to fix the time.
type Clock func() time.Time

// FindToken runs find_token on req. It returns the token word that the caller
// put in the request, or false when the script returns None or an empty string.
// The script may not change req.
func (p *Program) FindToken(ctx context.Context, req *Request, clock Clock) (string, bool, error) {
	rv := newRequest(req, false)
	v, err := p.call(ctx, "find_token", p.findToken, clock, rv)
	if err != nil {
		return "", false, err
	}
	switch s := v.(type) {
	case starlark.NoneType:
		return "", false, nil
	case starlark.String:
		return string(s), s != "", nil
	}
	return "", false, &ScriptError{p.name, "find_token", errors.New("must return a string or None, got " + v.Type())}
}

// Apply runs apply on req, which holds the request that goes upstream, and
// changes req.Header and req.RawQuery as the script sets them. It returns each
// value that the script wrote into a header or a query parameter and that is
// at least MinScrub long and that it did not mark public: the caller must
// scrub them from the answer. It also changes req.Path when the script sets it.
func (p *Program) Apply(ctx context.Context, req *Request, secret Secret, clock Clock) (written []string, err error) {
	rv := newRequest(req, true)
	if _, err := p.call(ctx, "apply", p.apply, clock, rv, secret.value()); err != nil {
		return nil, err
	}
	scrub := rv.written() // before commit, which makes req.Path the new path
	rv.commit(req)
	for _, v := range scrub {
		if len(v) >= MinScrub && !slices.Contains(written, v) {
			written = append(written, v)
		}
	}
	return written, nil
}

func (p *Program) call(ctx context.Context, fn string, f starlark.Callable, clock Clock, args ...starlark.Value) (starlark.Value, error) {
	th := newThread(p.name, clock)
	stop := limit(th)
	defer stop()
	go func() {
		select {
		case <-ctx.Done():
			th.Cancel("the call ended")
		case <-th.Local(doneKey).(chan struct{}):
		}
	}()
	defer close(th.Local(doneKey).(chan struct{}))
	v, err := starlark.Call(th, f, args, nil)
	if err != nil {
		return nil, &ScriptError{p.name, fn, err}
	}
	return v, nil
}

const (
	clockKey = "vakhter.clock"
	doneKey  = "vakhter.done"
)

// newThread makes a thread whose print goes nowhere and that has no load().
func newThread(name string, clock Clock) *starlark.Thread {
	th := &starlark.Thread{
		Name:  name,
		Print: func(*starlark.Thread, string) {},
		Load: func(*starlark.Thread, string) (starlark.StringDict, error) {
			return nil, errors.New("load() is not available in an adapter")
		},
	}
	if clock == nil {
		clock = time.Now
	}
	th.SetLocal(clockKey, clock)
	th.SetLocal(doneKey, make(chan struct{}))
	th.SetMaxExecutionSteps(maxSteps)
	return th
}

// limit stops th after TimeLimit and returns the function that ends the timer.
func limit(th *starlark.Thread) (stop func()) {
	t := time.AfterFunc(timeLimit, func() { th.Cancel("time limit") })
	return func() { t.Stop() }
}

// queryPairs splits a raw query into its pairs, as the caller wrote them.
func queryPairs(raw string) []string {
	if raw == "" {
		return nil
	}
	return strings.Split(raw, "&")
}

func queryKey(pair string) string {
	k, _, _ := strings.Cut(pair, "=")
	if d, err := url.QueryUnescape(k); err == nil {
		return d
	}
	return k
}
