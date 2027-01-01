// Package proxy is the forward proxy of the tool gateway. A CONNECT to the host
// of a tool gets the gateway CA's TLS, and each request in it gets the secret in
// place of the caller's gateway token. Any other host gets a blind tunnel. An
// aws tool has no host: a caller asks the gateway itself for STS keys, at
// /credentials/<tool>/<secret>. An ssh tool has no host either: an SSH agent
// asks the gateway itself for the keys of the caller and for signatures, at
// /ssh/keys and /ssh/sign.
package proxy

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/gatewayca"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// Redacted replaces each copy of a secret in an answer.
const Redacted = "[vakhter]"

// State is the policy, the secrets of its grants, and the CA that covers its
// hosts. A reload makes a new State and swaps it in whole, so a call never
// gets a grant of one policy with the vault or CA of another.
type State struct {
	Policy policy.Policy
	Vault  secrets.Vault
	CA     *gatewayca.CA
}

type Gateway struct {
	Callers  *callers.Store
	Audit    *audit.Log
	Upstream http.RoundTripper // nil: a clone of http.DefaultTransport with Proxy = nil, and a dial that honors connect:
	// UpstreamTLS is the TLS config of the default upstream transport, for
	// example a private root CA. Nil: the system roots. It is not used when Upstream is set.
	UpstreamTLS *tls.Config
	// Approver decides a call of a grant that policy marks for approval on
	// use. With none, such a call is refused.
	Approver Approver
	Now      func() time.Time

	awsKeys   awsCache
	exchanges exchangeCache
	mfaSteps  mfaSteps
	// sleep replaces the wait for the next MFA step in a test whose clock is Now.
	sleep    func(ctx context.Context, d time.Duration) error
	state    atomic.Pointer[State]
	once     sync.Once
	upstream http.RoundTripper
}

// Use makes s the state of each call that starts from now on. A call that
// already started finishes with the state it read.
func (g *Gateway) Use(s State) { g.state.Store(&s) }

// State is the state that a call starting now gets.
func (g *Gateway) State() State { return *g.state.Load() }

func (g *Gateway) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *Gateway) transport() http.RoundTripper {
	g.once.Do(func() {
		g.upstream = g.Upstream
		if g.upstream == nil {
			t := http.DefaultTransport.(*http.Transport).Clone()
			t.Proxy = nil // else vakhter loops through its own HTTPS_PROXY
			t.DialContext = g.dial
			if g.UpstreamTLS != nil {
				t.TLSClientConfig = g.UpstreamTLS.Clone()
			}
			g.upstream = t
		}
	})
	return g.upstream
}

// dial is the one place that applies the connect address of a tool. Each
// upstream call, whether the call of a caller, an exchange or an adapter,
// goes through the transport, which dials the host of the URL; for a host of
// a tool that names a connect address, this dials that address instead. TLS
// and the Host header still use the host of the URL, so the certificate is
// checked for the real name. It reads the state of the dial, so a reload
// moves the next new connection.
func (g *Gateway) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if tool, ok := g.State().Policy.ToolFor(strings.ToLower(host)); ok && !tool.Connect.IsZero() {
			addr = net.JoinHostPort(tool.Connect.Host, strconv.Itoa(tool.Connect.Port))
		}
	}
	return (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		// A request to the gateway itself has no scheme; a proxied one has an absolute URL.
		switch {
		case r.URL.Scheme != "":
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, credentialsPath):
			g.credentials(w, r)
			return
		case r.Method == http.MethodGet && r.URL.Path == SSHKeysPath:
			g.sshKeys(w, r)
			return
		case r.Method == http.MethodPost && r.URL.Path == SSHSignPath:
			g.sshSign(w, r)
			return
		}
		g.plain(w, r)
		return
	}
	authority := r.Host
	host := strings.ToLower(authority)
	if h, _, err := net.SplitHostPort(authority); err == nil {
		host = strings.ToLower(h)
	}
	if _, ok := g.State().Policy.ToolFor(host); !ok {
		g.tunnel(w, authority, host)
		return
	}
	g.intercept(w, authority, host)
}

// plain sends a plain HTTP call to a host of no tool as it is, because some
// clients (Ruby's net-http-persistent, which Bundler uses) take one proxy
// for HTTP and HTTPS. A secret never goes over plain HTTP, so a tool host gets
// 403.
func (g *Gateway) plain(w http.ResponseWriter, r *http.Request) {
	start := g.now()
	host := strings.ToLower(r.URL.Hostname())
	entry := audit.Entry{Time: start, Host: host, Method: r.Method, Path: r.URL.Path, Outcome: audit.Plain}
	defer func() { entry.Duration = g.now().Sub(start); g.Audit.Write(entry) }()

	if r.URL.Scheme != "http" || host == "" {
		entry.Outcome, entry.Reason, entry.Status = audit.Refused, "not a proxy request", http.StatusMethodNotAllowed
		http.Error(w, "vakhter: send CONNECT, or a plain HTTP request with an absolute URL", http.StatusMethodNotAllowed)
		return
	}
	if tool, ok := g.State().Policy.ToolFor(host); ok {
		entry.Tool = tool.Name
		entry.Outcome, entry.Reason, entry.Status = audit.Refused, "plain HTTP to a tool host", http.StatusForbidden
		http.Error(w, "vakhter: use https for a tool host", http.StatusForbidden)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	removeHopByHop(out.Header)
	resp, err := g.transport().RoundTrip(out)
	if err != nil {
		entry.Outcome, entry.Reason, entry.Status = audit.Error, "upstream failed", http.StatusBadGateway
		http.Error(w, "vakhter: upstream failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	removeHopByHop(resp.Header)
	for k, vs := range resp.Header {
		w.Header()[k] = vs
	}
	w.WriteHeader(resp.StatusCode)
	entry.Status = resp.StatusCode
	io.Copy(w, resp.Body)
}

// tunnel connects the caller to a host of no tool, and does not read the bytes.
func (g *Gateway) tunnel(w http.ResponseWriter, authority, host string) {
	start := g.now()
	entry := audit.Entry{Time: start, Host: host, Method: http.MethodConnect, Outcome: audit.Tunnel}
	defer func() { entry.Duration = g.now().Sub(start); g.Audit.Write(entry) }()

	upstream, err := net.DialTimeout("tcp", authority, 10*time.Second)
	if err != nil {
		entry.Outcome, entry.Reason, entry.Status = audit.Error, "tunnel dial failed", http.StatusBadGateway
		http.Error(w, "vakhter: cannot reach host", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, rw, err := hijack(w)
	if err != nil {
		entry.Outcome, entry.Reason = audit.Error, "hijack failed"
		return
	}
	defer client.Close()
	entry.Status = http.StatusOK
	io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")

	done := make(chan struct{}, 2)
	go func() { io.Copy(upstream, rw); upstream.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
	go func() { io.Copy(client, upstream); client.Close(); done <- struct{}{} }()
	<-done
	<-done
}

func hijack(w http.ResponseWriter) (net.Conn, io.Reader, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer cannot hijack")
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, nil, err
	}
	return conn, brw.Reader, nil
}

// intercept answers the TLS of a tool host with a leaf from the gateway CA and
// serves the plain HTTP/1.1 requests inside it.
func (g *Gateway) intercept(w http.ResponseWriter, authority, host string) {
	ca := g.State().CA
	if len(ca.Uncovered([]string{host})) > 0 {
		// A policy brought the host, and the CA that covers it waits: for the owner
		// of this Mac, or for an iPhone or iPad.
		http.Error(w, "vakhter: the gateway CA does not cover "+host+" yet: run vakhter ca trust, and vakhter status says what else is left", http.StatusServiceUnavailable)
		return
	}
	leaf, err := ca.Leaf(host)
	if err != nil {
		http.Error(w, "vakhter: no certificate", http.StatusInternalServerError)
		return
	}
	conn, buffered, err := hijack(w)
	if err != nil {
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		conn.Close()
		return
	}
	tlsConn := tls.Server(&bufferedConn{Conn: conn, r: buffered}, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"}, // the proxy reads and rewrites HTTP/1.1 only
		MinVersion:   tls.VersionTLS12,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	err = tlsConn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		conn.Close()
		return
	}

	l := newOneConnListener(tlsConn)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			g.forward(w, r, authority, host)
		}),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	srv.Serve(l)
}

// forward does one request of a caller in four steps: find the gateway token in
// the request (the tool's token place), authorize it, apply the granted secret
// in the token's place, and send upstream with the answer scrubbed. It audits
// each call. It reads the state once, so a reload during the request does not
// change it. A connection can outlive a reload, so the tool is found again here.
func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, authority, host string) {
	start := g.now()
	state := g.State()
	entry := audit.Entry{Time: start, Host: host, Method: r.Method, Path: r.URL.Path}
	defer func() { entry.Duration = g.now().Sub(start); g.Audit.Write(entry) }()

	tool, ok := state.Policy.ToolFor(host)
	if !ok {
		entry.Outcome, entry.Reason, entry.Status = audit.Refused, "host of no tool", http.StatusForbidden
		http.Error(w, "vakhter: this host is no longer a host of a tool; connect again", http.StatusForbidden)
		return
	}
	entry.Tool = tool.Name

	found, fail := placeOf(state.Policy, tool, host, g.now).find(r)
	if fail != nil {
		g.refuse(w, &entry, fail)
		return
	}
	// A token place in the path puts the gateway token in the audit entry and
	// in the approval's ask, so neither may carry the path.
	path := r.URL.Path
	if t := found.word.Token; t != "" && (strings.Contains(path, t) || strings.Contains(r.URL.EscapedPath(), t)) {
		path, entry.Path = Redacted, Redacted
	}
	granted, denied := g.authorize(r, state, tool, found.word, host, path, &entry)
	if denied != nil {
		if denied.status == http.StatusUnauthorized {
			refuseToken(w)
			return
		}
		http.Error(w, denied.body, denied.status)
		return
	}

	body := r.Body
	if r.ContentLength == 0 {
		body = http.NoBody
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, "https://"+authority+r.URL.RequestURI(), body)
	if err != nil {
		entry.Outcome, entry.Reason, entry.Status = audit.Error, "bad request", http.StatusBadRequest
		http.Error(w, "vakhter: bad request", http.StatusBadRequest)
		return
	}
	out.Header = r.Header.Clone()
	removeHopByHop(out.Header)
	out.Header.Del("Accept-Encoding") // the answer must be plain to be scrubbed
	out.ContentLength = r.ContentLength
	out.Host = authority
	view, scrub := secretView{value: granted.secret.Value()}, []string(nil)
	switch {
	case !tool.Token.Exchange.IsZero():
		var err error
		view.value, scrub, err = g.shortToken(r.Context(), state, tool, granted.id)
		if err != nil {
			g.refuseExchange(w, &entry, err)
			return
		}
	case tool.Token.Adapter.Name != "":
		a, _ := state.Policy.Adapter(tool.Token.Adapter.Name)
		var err error
		if view, scrub, err = g.adapterSecret(r.Context(), state, tool, granted.id, a.Program); err != nil {
			g.refuseExchange(w, &entry, err)
			return
		}
	}
	// The answer must not carry the placed value, nor what apply derived from
	// it, nor the secret and values that an exchange used.
	more, fail := found.apply(out, view)
	if fail != nil {
		g.refuse(w, &entry, fail)
		return
	}
	scrub = append(scrub, more...)

	resp, err := g.transport().RoundTrip(out)
	if err != nil {
		entry.Outcome, entry.Reason, entry.Status = audit.Error, "upstream failed", http.StatusBadGateway
		http.Error(w, "vakhter: upstream failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	removeHopByHop(resp.Header)
	resp.Header.Del("Content-Length") // scrubbing can change the length
	for k, vs := range resp.Header {
		for _, v := range vs {
			for _, old := range scrub {
				v = strings.ReplaceAll(v, old, Redacted)
			}
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	entry.Outcome, entry.Status = audit.Forwarded, resp.StatusCode

	rc := http.NewResponseController(w)
	var scrubbed io.Reader = resp.Body
	for _, old := range scrub {
		scrubbed = newScrubReader(scrubbed, old, Redacted)
	}
	buf := make([]byte, 32*1024)
	for {
		n, rerr := scrubbed.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			rc.Flush()
		}
		if rerr != nil {
			return
		}
	}
}

// refuse ends the call with a failure of a forward step.
func (g *Gateway) refuse(w http.ResponseWriter, entry *audit.Entry, fail *failure) {
	entry.Outcome, entry.Reason, entry.Status = audit.Refused, fail.reason, fail.status
	if fail.status == http.StatusUnauthorized {
		refuseToken(w)
		return
	}
	if fail.status >= 500 {
		entry.Outcome = audit.Error
	}
	http.Error(w, fail.body, fail.status)
}

// refuseExchange ends the call when the secret could not be made ready for
// apply: a value is not loaded, or an exchange failed. The error holds no value.
func (g *Gateway) refuseExchange(w http.ResponseWriter, entry *audit.Entry, err error) {
	if errors.Is(err, errNotLoaded) {
		g.refuse(w, entry, &failure{http.StatusServiceUnavailable, "secret not loaded", "vakhter: the secret of this grant is not loaded"})
		return
	}
	g.refuse(w, entry, &failure{http.StatusBadGateway, "exchange failed: " + err.Error(), "vakhter: exchange failed"})
}

// refuseToken answers 401. git sends credentials only after a Basic challenge.
func refuseToken(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="vakhter"`)
	http.Error(w, "vakhter: a valid gateway token is required", http.StatusUnauthorized)
}

// grant is what a call holds once the gateway lets it use a secret.
type grant struct {
	who    callers.Identity
	id     policy.SecretID
	secret secrets.Secret
}

// denial is the answer to a call that gets no secret.
type denial struct {
	status int
	body   string
}

// authorize is the one place that decides whether a call gets a secret:
// identify the token, find the caller and its grant for the tool, find the
// loaded secret, and ask for an approval when the grant is marked for one.
// The forward proxy, the AWS credentials endpoint and the SSH sign endpoint
// call it (the last in its two steps, identify and useGrant), so they cannot
// differ. It fills the caller, secret, outcome and reason of entry,
// and the command of a call that used an approval. The call asks for approval
// as method, host and path.
func (g *Gateway) authorize(r *http.Request, state State, tool policy.Tool, word tokenWord, host, path string, entry *audit.Entry) (grant, *denial) {
	h, denied := g.identify(state, word.Token, entry)
	if denied != nil {
		return grant{}, denied
	}
	return g.useGrant(r.Context(), state, h, tool, word.Pick, useCall{Method: r.Method, Host: host, Path: path, Intent: word.Intent, req: r}, entry)
}

// holder is who holds a gateway token, and their entry in the policy.
type holder struct {
	who     callers.Identity
	tokenID string
	caller  policy.Caller
}

// useCall is what the owner sees of a call that waits for an approval on use:
// the call, and the ID of the intent that the caller registered for it. req is
// the HTTP call itself, which the deny rules of the grant check; it is nil for
// an SSH signature.
type useCall struct {
	Method, Host, Path, Intent string
	req                        *http.Request
}

// identify finds the caller of a gateway token in the policy. It fills the
// caller, token and session of entry.
func (g *Gateway) identify(state State, token string, entry *audit.Entry) (holder, *denial) {
	unauthorized := func(reason string) (holder, *denial) {
		entry.Outcome, entry.Reason, entry.Status = audit.Refused, reason, http.StatusUnauthorized
		return holder{}, &denial{http.StatusUnauthorized, "vakhter: a valid gateway token is required"}
	}
	who, err := g.Callers.Identify(token, g.now())
	switch {
	case errors.Is(err, callers.ErrUnknownToken):
		return unauthorized("unknown gateway token")
	case errors.Is(err, callers.ErrExpiredToken):
		return unauthorized("expired gateway token")
	case err != nil:
		entry.Outcome, entry.Reason, entry.Status = audit.Error, "token store failed", http.StatusBadGateway
		return holder{}, &denial{http.StatusBadGateway, "vakhter: token store failed"}
	}
	tokenID := callers.TokenID(token)
	entry.Caller, entry.Token, entry.Session = who.Name, tokenID, who.Session
	caller, ok := state.Policy.Caller(who.Name)
	if !ok {
		return unauthorized("caller not in policy")
	}
	entry.CallerKind = caller.Kind
	return holder{who: who, tokenID: tokenID, caller: caller}, nil
}

// useGrant gives the holder the secret of its grant for the tool, after an
// approval on use when the grant is marked for one.
func (g *Gateway) useGrant(ctx context.Context, state State, h holder, tool policy.Tool, pick string, call useCall, entry *audit.Entry) (grant, *denial) {
	who, caller := h.who, h.caller
	id, refusal := caller.Secret(tool.Name, pick)
	if refusal != "" {
		entry.Outcome, entry.Reason, entry.Status = audit.Refused, string(refusal), http.StatusForbidden
		return grant{}, &denial{http.StatusForbidden, refusalMessage(refusal, caller, tool, pick)}
	}
	entry.Secret = id.Name
	rule := caller.Grants[id]
	// A denied call never asks the phone, and never gets the secret.
	if len(rule.Deny) > 0 && call.req != nil {
		if why, denied := deniedBy(call.req, rule.Deny); denied {
			entry.Outcome, entry.Reason, entry.Status = audit.Refused, why, http.StatusForbidden
			return grant{}, &denial{http.StatusForbidden, "vakhter: caller " + who.Name + " may not use " + id.String() + " for this call: " + why}
		}
	}

	held, ok := state.Vault[id]
	if !ok {
		// The gateway starts with a secret that did not load, for example while
		// its source has no secret zero yet; a call must not go out with no secret.
		entry.Outcome, entry.Reason, entry.Status = audit.Error, "secret not loaded", http.StatusServiceUnavailable
		return grant{}, &denial{http.StatusServiceUnavailable, "vakhter: the secret of this grant is not loaded"}
	}
	// A call asks for each ask that covers it: the ask rule that it matches,
	// and the mark of the whole grant. A grant has one of the two in its file;
	// it has both only while a staged move between them waits.
	var asks []UseRequest
	ask := UseRequest{
		Caller: who.Name, CallerKind: caller.Kind, Session: who.Session, Label: who.Label,
		Token: who.Key, TokenID: h.tokenID, TokenEnds: who.Expires,
		Secret: id, Kind: tool.Kind, Title: tool.Titles[id.Name],
		Method: call.Method, Host: call.Host, Path: call.Path, Intent: call.Intent,
	}
	if len(rule.AskRules) > 0 && call.req != nil {
		if by, asked := askedBy(call.req, rule.AskRules); asked {
			r := ask
			r.Approval, r.Rule = by.Approval, by.Rule.String()
			asks = append(asks, r)
		}
	}
	if rule.Approval.Needed() {
		r := ask
		r.Approval = rule.Approval
		asks = append(asks, r)
	}
	var use Use // each ask of the call has the same intent, so the same use
	for _, r := range asks {
		var err error
		if use, err = g.requireApproval(ctx, r); err != nil {
			entry.Outcome, entry.Status = audit.Refused, http.StatusForbidden
			var body string
			entry.Reason, body = approvalRefusal(err, r)
			return grant{}, &denial{http.StatusForbidden, body}
		}
	}
	if len(asks) > 0 {
		entry.Reason = "approval on use"
		entry.Command, entry.Because = use.Command, use.Reason
		if asks[0].Rule != "" {
			entry.Reason += " for ask rule " + asks[0].Rule
		}
	}
	return grant{who: who, id: id, secret: held}, nil
}

func (g *Gateway) requireApproval(ctx context.Context, r UseRequest) (Use, error) {
	if g.Approver == nil {
		return Use{}, ErrCannotAsk
	}
	return g.Approver.Require(ctx, r)
}

// approvalRefusal gives the audit reason and the body for a call that no
// approval covers.
func approvalRefusal(err error, r UseRequest) (reason, body string) {
	what := r.Secret.String()
	if r.Rule != "" {
		what += " (ask rule " + r.Rule + ")"
	}
	switch {
	case errors.Is(err, ErrWaiting):
		return "approval pending", "vakhter: " + what + " needs an approval" + waitingAdvice(err, r)
	case errors.Is(err, ErrExpired):
		return "approval expired", "vakhter: " + what + " needs an approval, and the request ended with no answer. Do not run this in a loop. Tell the owner, and run it again when they are ready"
	case errors.Is(err, ErrNoReason):
		return "approval needs a reason", "vakhter: " + what + " needs your approval, and an agent must say why: set " + ReasonVar + " to the purpose of your task, with the same words for each command of that task, and run the command again"
	case errors.Is(err, ErrCannotAsk):
		return "approval cannot be asked", "vakhter: " + what + " needs your approval: " + err.Error()
	}
	return "approval failed", "vakhter: " + what + " needs your approval, and the request failed"
}

// waitingAdvice tells the caller what to do while the owner has not answered.
// Most callers are agents, and one that tries again in a loop sends a request
// to the phone each time that the one before it ended.
func waitingAdvice(err error, r UseRequest) string {
	if r.Approval.Scope() == policy.ScopeCommand {
		return ", and nobody gave it in time. The request ends with this command. Do not run this in a loop. Tell the owner, and run it again when they are ready"
	}
	var w WaitingError
	errors.As(err, &w)
	left := "less than a minute"
	switch m := int(w.Left / time.Minute); {
	case m == 1:
		left = "1 more minute"
	case m > 1:
		left = strconv.Itoa(m) + " more minutes"
	}
	advice := ": the request waits on the owner's phone for " + left + ". Do not run this in a loop. Tell the owner, do other work, and run it once more later"
	if r.Approval.Scope() == policy.ScopeReason {
		advice += ". Keep the words of " + ReasonVar + ", because other words make a new request"
	}
	return advice
}

// refusalMessage tells the caller why it got 403. It names secrets, never
// their values.
// An aws caller names its secret in the helper's argument, not in its token.
func refusalMessage(r policy.Refusal, caller policy.Caller, tool policy.Tool, pick string) string {
	switch {
	case r == policy.PickNotGranted:
		return "vakhter: this caller has no grant for secret " + pick + " of tool " + tool.Name
	case r == policy.PickRequired && tool.Kind == policy.ToolAWS:
		return "vakhter: this caller may use several secrets of tool " + tool.Name + "; name one: " + tool.Name + "/" + strings.Join(caller.SecretNames(tool.Name), " or "+tool.Name+"/")
	case r == policy.PickRequired:
		return "vakhter: this caller may use several secrets of tool " + tool.Name + "; add one to the gateway token: #" + strings.Join(caller.SecretNames(tool.Name), " or #")
	}
	return "vakhter: this caller has no grant for this tool"
}

// credential is the gateway token that a caller sent in a tool's header, and
// the shape of that header, so the secret can go in the token's place.
//
// Most tools take the token as the last word: "token vkt_…", "Bearer vkt_…",
// or the bare value of Api-Key; the words before it stay. When the last word
// has '=', as in PagerDuty's "Token token=vkt_…", the token is what follows
// the last '='; a gateway token is unpadded base64url and has none. A "Basic" header is
// base64 of user:password, as git and Bundler send it; the gateway token is the
// password, or the user when the password is empty, and the other part stays.
// A URL cannot hold '#', so in Basic the pick may come as "%23", its escape.
type credential struct {
	word   tokenWord
	fields []string // the header's words
	key    string   // "token=" when the last word is key=token
	basic  *basicPair
}

type basicPair struct {
	user, password string
	tokenIsUser    bool
}

func readCredential(value string) (credential, bool) {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return credential{}, false
	}
	if len(fields) == 2 && strings.EqualFold(fields[0], "Basic") {
		raw, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil {
			return credential{}, false
		}
		user, password, ok := strings.Cut(string(raw), ":")
		if !ok {
			return credential{}, false
		}
		pair := &basicPair{user: user, password: password, tokenIsUser: password == ""}
		token := password
		if pair.tokenIsUser {
			token = user
		}
		if token == "" {
			return credential{}, false
		}
		return credential{word: parseTokenWord(strings.ReplaceAll(token, "%23", "#")), fields: fields, basic: pair}, true
	}
	last := fields[len(fields)-1]
	key := ""
	if i := strings.LastIndex(last, "="); i >= 0 {
		key, last = last[:i+1], last[i+1:]
	}
	if last == "" {
		return credential{}, false
	}
	return credential{word: parseTokenWord(last), fields: fields, key: key}, true
}

// with returns the header with secret in place of the gateway token, and for
// Basic the base64 part, which an answer could echo.
func (c credential) with(secret string) (header, encoded string) {
	if c.basic == nil {
		fields := append([]string(nil), c.fields...)
		fields[len(fields)-1] = c.key + secret
		return strings.Join(fields, " "), ""
	}
	pair := c.basic.user + ":" + secret
	if c.basic.tokenIsUser {
		pair = secret + ":"
	}
	encoded = base64.StdEncoding.EncodeToString([]byte(pair))
	return c.fields[0] + " " + encoded, encoded
}

// tokenWord is the last word of a tool's header as a caller sends it: a
// gateway token, after a '~' the ID of the intent of the command that sends
// it, and after the last '#' the name of the secret it picks:
// "vkt_…~i7f3a#work", or "vkt_…~i7f3a" with no pick. A token is base64url,
// so it never contains '~' or '#'. The ID comes before the pick because a
// query parameter cannot hold a '#' (ADR 0054), and '~' is safe in a URL.
// Pick and Intent are empty when none is sent.
type tokenWord struct {
	Token  string
	Pick   string
	Intent string
}

func parseTokenWord(word string) tokenWord {
	var w tokenWord
	if i := strings.LastIndex(word, "#"); i >= 0 {
		word, w.Pick = word[:i], word[i+1:]
	}
	w.Token, w.Intent, _ = strings.Cut(word, "~")
	return w
}

var hopByHop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func removeHopByHop(h http.Header) {
	for _, k := range hopByHop {
		h.Del(k)
	}
}

// bufferedConn reads first what the HTTP server already buffered from the conn.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
