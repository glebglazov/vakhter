// Package proxy is the forward proxy of the tool gateway. A CONNECT to the host
// of a tool gets the gateway CA's TLS, and each request in it gets the secret in
// place of the caller's gateway token. Any other host gets a blind tunnel.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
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

// State is the policy and the secrets of its grants. A reload makes a new
// State and swaps it in whole, so a call never gets a grant of one policy with
// the vault of another.
type State struct {
	Policy policy.Policy
	Vault  secrets.Vault
}

type Gateway struct {
	Callers  *callers.Store
	CA       *gatewayca.CA
	Audit    *audit.Log
	Upstream http.RoundTripper // nil: a clone of http.DefaultTransport with Proxy = nil
	Now      func() time.Time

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
			g.upstream = t
		}
	})
	return g.upstream
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "vakhter is not a plain HTTP proxy", http.StatusMethodNotAllowed)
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
	leaf, err := g.CA.Leaf(host)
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

// forward does one request of a caller: identify, find its grant, swap the
// token for the granted secret, send upstream, scrub the answer, and audit.
// It reads the state once, so a reload during the request does not change it.
// A connection can outlive a reload, so the tool is found again here.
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

	refuse := func(reason string) {
		entry.Outcome, entry.Reason, entry.Status = audit.Refused, reason, http.StatusUnauthorized
		http.Error(w, "vakhter: a valid gateway token is required", http.StatusUnauthorized)
	}

	// The last space-separated field is the gateway token; the words before it
	// (token, Bearer) stay.
	fields := strings.Fields(r.Header.Get(tool.Header))
	if len(fields) == 0 {
		refuse("no gateway token")
		return
	}
	word := parseTokenWord(fields[len(fields)-1])
	callerName, err := g.Callers.Identify(word.Token, g.now())
	switch {
	case errors.Is(err, callers.ErrUnknownToken):
		refuse("unknown gateway token")
		return
	case errors.Is(err, callers.ErrExpiredToken):
		refuse("expired gateway token")
		return
	case err != nil:
		entry.Outcome, entry.Reason, entry.Status = audit.Error, "token store failed", http.StatusBadGateway
		http.Error(w, "vakhter: token store failed", http.StatusBadGateway)
		return
	}
	entry.Caller, entry.Token = callerName, callers.TokenID(word.Token)
	caller, ok := state.Policy.Caller(callerName)
	if !ok {
		refuse("caller not in policy")
		return
	}
	entry.CallerKind = caller.Kind
	id, refusal := caller.Secret(tool.Name, word.Pick)
	if refusal != "" {
		entry.Outcome, entry.Reason, entry.Status = audit.Refused, string(refusal), http.StatusForbidden
		http.Error(w, refusalMessage(refusal, caller, tool.Name, word.Pick), http.StatusForbidden)
		return
	}
	entry.Secret = id.Name

	secret := state.Vault[id].Value()
	fields[len(fields)-1] = secret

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
	out.Header.Set(tool.Header, strings.Join(fields, " "))
	out.Header.Del("Accept-Encoding") // the answer must be plain to be scrubbed
	out.ContentLength = r.ContentLength
	out.Host = authority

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
			w.Header().Add(k, strings.ReplaceAll(v, secret, Redacted))
		}
	}
	w.WriteHeader(resp.StatusCode)
	entry.Outcome, entry.Status = audit.Forwarded, resp.StatusCode

	rc := http.NewResponseController(w)
	scrubbed := newScrubReader(resp.Body, secret, Redacted)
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

// refusalMessage tells the caller why it got 403. It names secrets, never
// their values.
func refusalMessage(r policy.Refusal, caller policy.Caller, tool, pick string) string {
	switch r {
	case policy.PickNotGranted:
		return "vakhter: this caller has no grant for secret " + pick + " of tool " + tool
	case policy.PickRequired:
		return "vakhter: this caller may use several secrets of tool " + tool + "; add one to the gateway token: #" + strings.Join(caller.Grants[tool], " or #")
	}
	return "vakhter: this caller has no grant for this tool"
}

// tokenWord is the last word of a tool's header as a caller sends it: a
// gateway token and, after the last '#', the name of the secret it picks. A
// token is base64url, so it never contains '#'. Pick is empty when none is sent.
type tokenWord struct {
	Token string
	Pick  string
}

func parseTokenWord(word string) tokenWord {
	i := strings.LastIndex(word, "#")
	if i < 0 {
		return tokenWord{Token: word}
	}
	return tokenWord{Token: word[:i], Pick: word[i+1:]}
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
