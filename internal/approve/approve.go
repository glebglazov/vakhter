// Package approve serves the approval page: the page the owner's phone opens
// over the tailnet to read the gateway's own text of an operation and sign
// the gateway's challenge with a passkey. The page holds no state. Every
// decision is the Backend's; the page only carries bytes between the phone
// and the Backend, and refuses a POST that does not come from the phone.
package approve

import (
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/glebglazov/vakhter/internal/proof"
)

// Pending is an operation that waits for a passkey.
type Pending struct {
	Nonce   string // base64url of the challenge
	Text    string // the gateway's own words
	Expires time.Time
}

// Enrollment is an open invitation to enroll a passkey.
type Enrollment struct {
	ID        string // random, base64url, in the /enroll/<id> link
	Challenge []byte
	UserID    []byte   // random, for navigator.credentials.create
	Exclude   [][]byte // IDs already enrolled
	Expires   time.Time
}

// Backend is the gateway side of the page. The control server implements it.
type Backend interface {
	Party() proof.Party
	Pending() []Pending                          // operations waiting for a passkey
	Prove(nonce string, a proof.Assertion) error // one use per nonce
	Credentials() [][]byte                       // allowCredentials for get()
	Enrollment(id string) (Enrollment, bool)
	// Enroll checks the registration and holds the key until the person at
	// the CLI confirms the address it came from.
	Enroll(id string, from netip.Addr, r proof.Registration) error
	// MayApprove says whether the address belongs to an enrolled passkey.
	MayApprove(from netip.Addr) bool
}

// Tailnet is the address space of a tailnet: the IPv4 range of Tailscale and
// its IPv6 range. A registration may come from any address in it.
var Tailnet = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

func onTailnet(a netip.Addr) bool {
	for _, p := range Tailnet {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

//go:embed web
var webFS embed.FS

var pages = template.Must(template.ParseFS(webFS, "web/*.html"))

// maxBody is far above any real assertion or registration.
const maxBody = 64 << 10

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Handler serves the pages. A POST that a remote address may not make is
// refused with 403 and no detail: a proof only from the address of an enrolled
// passkey, a registration from any address of the tailnet.
func Handler(b Backend) http.Handler {
	s := &server{b: b}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.list)
	mux.HandleFunc("GET /op/{nonce}", s.op)
	mux.HandleFunc("POST /op/{nonce}", s.gate(s.b.MayApprove, s.prove))
	mux.HandleFunc("GET /enroll/{id}", s.enroll)
	mux.HandleFunc("POST /enroll/{id}", s.gate(onTailnet, s.register))
	mux.Handle("GET /app.js", asset("web/app.js", "text/javascript; charset=utf-8"))
	mux.Handle("GET /style.css", asset("web/style.css", "text/css; charset=utf-8"))
	return headers(mux)
}

type server struct{ b Backend }

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// gate refuses a request whose peer address fails may. It trusts only the TCP
// peer, never a header.
func (s *server) gate(may func(netip.Addr) bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !may(ap.Addr().Unmap()) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func asset(name, contentType string) http.Handler {
	body, err := webFS.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Write(body)
	})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64All(in [][]byte) []string {
	out := make([]string, len(in))
	for i, b := range in {
		out[i] = b64(b)
	}
	return out
}

// view is what the templates show. Byte values are base64url strings that the
// script reads from data attributes, so the page has no inline script.
type view struct {
	Pending     []pendingView
	Text        string
	Nonce       string
	ID          string
	Party       string
	Timeout     int // milliseconds
	Credentials []string
	Challenge   string
	UserID      string
	Exclude     []string
}

type pendingView struct {
	Nonce, Text, Left string
}

func (s *server) render(w http.ResponseWriter, name string, v view) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pages.ExecuteTemplate(w, name, v); err != nil {
		// The header is already sent; nothing more to tell the phone.
		return
	}
}

func timeLeft(t time.Time) string {
	d := time.Until(t).Round(time.Second)
	if d <= 0 {
		return "expired"
	}
	if d < time.Minute {
		return d.String() + " left"
	}
	return d.Truncate(time.Minute).String() + " left"
}

func timeoutMs(t time.Time) int {
	ms := int(time.Until(t) / time.Millisecond)
	return max(ms, 1000)
}

func (s *server) list(w http.ResponseWriter, r *http.Request) {
	var v view
	for _, p := range s.b.Pending() {
		v.Pending = append(v.Pending, pendingView{p.Nonce, p.Text, timeLeft(p.Expires)})
	}
	s.render(w, "list.html", v)
}

func (s *server) find(nonce string) (Pending, bool) {
	for _, p := range s.b.Pending() {
		if p.Nonce == nonce {
			return p, true
		}
	}
	return Pending{}, false
}

func (s *server) op(w http.ResponseWriter, r *http.Request) {
	p, ok := s.find(r.PathValue("nonce"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	challenge, err := base64.RawURLEncoding.DecodeString(p.Nonce)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.render(w, "op.html", view{
		Text: p.Text, Nonce: p.Nonce, Party: s.b.Party().ID,
		Challenge: b64(challenge), Timeout: timeoutMs(p.Expires),
		Credentials: b64All(s.b.Credentials()),
	})
}

func (s *server) enroll(w http.ResponseWriter, r *http.Request) {
	e, ok := s.b.Enrollment(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.render(w, "enroll.html", view{
		ID: e.ID, Party: s.b.Party().ID, Challenge: b64(e.Challenge),
		UserID: b64(e.UserID), Exclude: b64All(e.Exclude), Timeout: timeoutMs(e.Expires),
	})
}

// body is what both pages post. Each byte field is base64url without padding.
type body struct {
	ID                string `json:"id"`
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
	PublicKey         string `json:"publicKey"`
	Algorithm         int    `json:"algorithm"`
}

// readBody parses the request at the boundary: JSON only, size limited.
func readBody(w http.ResponseWriter, r *http.Request) (body, error) {
	var in body
	if r.Header.Get("Content-Type") != "application/json" {
		return in, errors.New("content type must be application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return in, errors.New("body is not valid JSON of the expected shape")
	}
	if _, err := dec.Token(); err != io.EOF {
		return in, errors.New("body has data after the JSON value")
	}
	return in, nil
}

func decode(fields ...string) ([][]byte, error) {
	out := make([][]byte, len(fields))
	for i, f := range fields {
		b, err := base64.RawURLEncoding.DecodeString(f)
		if err != nil || len(b) == 0 {
			return nil, errors.New("a field is not base64url")
		}
		out[i] = b
	}
	return out, nil
}

func reply(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"ok": status == http.StatusOK, "error": msg})
}

func (s *server) prove(w http.ResponseWriter, r *http.Request) {
	nonce := r.PathValue("nonce")
	if _, ok := s.find(nonce); !ok {
		http.NotFound(w, r)
		return
	}
	in, err := readBody(w, r)
	if err != nil {
		reply(w, http.StatusBadRequest, err.Error())
		return
	}
	f, err := decode(in.ID, in.ClientDataJSON, in.AuthenticatorData, in.Signature)
	if err != nil {
		reply(w, http.StatusBadRequest, err.Error())
		return
	}
	a := proof.Assertion{ID: f[0], ClientDataJSON: f[1], AuthenticatorData: f[2], Signature: f[3]}
	if err := s.b.Prove(nonce, a); err != nil {
		reply(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	reply(w, http.StatusOK, "")
}

func (s *server) register(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.b.Enrollment(id); !ok {
		http.NotFound(w, r)
		return
	}
	in, err := readBody(w, r)
	if err != nil {
		reply(w, http.StatusBadRequest, err.Error())
		return
	}
	f, err := decode(in.ID, in.ClientDataJSON, in.AuthenticatorData, in.PublicKey)
	if err != nil {
		reply(w, http.StatusBadRequest, err.Error())
		return
	}
	reg := proof.Registration{ID: f[0], ClientDataJSON: f[1], AuthenticatorData: f[2], PublicKey: f[3], Algorithm: in.Algorithm}
	from, _ := netip.ParseAddrPort(r.RemoteAddr) // the gate parsed it
	if err := s.b.Enroll(id, from.Addr().Unmap(), reg); err != nil {
		reply(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	reply(w, http.StatusOK, "")
}
