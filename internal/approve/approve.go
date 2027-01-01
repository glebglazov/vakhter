// Package approve serves the approval page: the page the owner's phone opens
// over the tailnet to read the gateway's own text of an operation and sign
// the gateway's challenge with a passkey. The page holds no state. Every
// decision is the Backend's; the page only carries bytes between the phone
// and the Backend, and refuses a POST that does not come from the phone.
package approve

import (
	"context"
	"crypto/ecdh"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/webpush"
)

// Pending is an operation that waits for a passkey.
type Pending struct {
	Nonce   string // base64url of the challenge
	Text    string // the gateway's own words
	Expires time.Time
	Wait    *RequestWait // nil: the operation is no approval on use
}

// Enrollment is an open invitation to enroll a passkey.
type Enrollment struct {
	ID        string // random, base64url, in the /enroll/<id> link
	Challenge []byte
	UserID    []byte   // random, for navigator.credentials.create
	Exclude   [][]byte // IDs already enrolled
	Expires   time.Time
}

// DeviceLink is an open invitation to add an approver device: the device signs
// the challenge with a passkey that the gateway knows.
type DeviceLink struct {
	ID        string // random, base64url, in the /device/<id> link
	Challenge []byte
	Expires   time.Time
}

// Backend is the gateway side of the page. The control server implements it.
type Backend interface {
	AppBackend
	Party() proof.Party
	Pending() []Pending                          // operations waiting for a passkey
	Prove(nonce string, a proof.Assertion) error // one use per nonce
	Credentials() [][]byte                       // allowCredentials for get()
	Enrollment(id string) (Enrollment, bool)
	// Enroll checks the registration and holds the key until the person at
	// the CLI confirms the address it came from.
	Enroll(id string, from netip.Addr, r proof.Registration) error
	DeviceLink(id string) (DeviceLink, bool)
	// AddDevice checks the signature and holds the address until the person
	// at the CLI confirms it.
	AddDevice(id string, from netip.Addr, a proof.Assertion) error
	// MayApprove says whether the address is an approver device.
	MayApprove(from netip.Addr) bool
	// VAPIDPublic is the key a phone subscribes to notices with; nil when
	// notices are off.
	VAPIDPublic() []byte
	// Subscribe keeps a phone's push subscription, replacing one with the
	// same endpoint.
	Subscribe(sub webpush.Subscription) error
	// RelayAsk takes the ask of another gateway for its owner secrets, signed
	// with its gateway key. It refuses, with no detail for the sender, an ask
	// that the policy does not allow.
	RelayAsk(m gatewaykey.Signed) error
	// RelayValues takes the owner secrets that another gateway sends, signed
	// with its gateway key, for an ask that this gateway made.
	RelayValues(m gatewaykey.Signed) error
	// RelaySync makes this gateway ask for its owner secrets now, because the
	// gateway that sends them says so, signed with its gateway key.
	RelaySync(m gatewaykey.Signed) error
	// Notice takes a notice of another gateway, signed with its gateway key,
	// and sends it to the phones of this page, when the policy names this
	// gateway as its notice hub.
	Notice(m gatewaykey.Signed) error
	// SignedPolicy takes the policy versions that another gateway carries,
	// signed with its gateway key. The backend checks the signature of the app
	// itself.
	SignedPolicy(m gatewaykey.Signed) error
	// StagedPolicy takes the staged policy that another gateway carries. It
	// only waits, as one that was staged here.
	StagedPolicy(m gatewaykey.Signed) error
	// TakeCAs takes the gateway CAs that another gateway carries. An iPhone or
	// iPad signed each one, and the backend checks that.
	TakeCAs(m gatewaykey.Signed) error
	// TakeRelease takes the vakhter releases that another gateway carries, signed
	// with its gateway key, and answers which files are missing. The backend
	// checks the signature of the iPhone or iPad itself.
	TakeRelease(m gatewaykey.Signed) (gatewaykey.Signed, error)
	// TakeReleasePart takes bytes of a file of the newest release.
	TakeReleasePart(m gatewaykey.Signed) (gatewaykey.Signed, error)
	// TellState says what this gateway runs to another gateway that signed the
	// ask. The answer is signed with the key of this one.
	TellState(m gatewaykey.Signed) (gatewaykey.Signed, error)
	// CompareSecrets says to a gateway that gets its owner secrets from this
	// one if both hold the same values.
	CompareSecrets(m gatewaykey.Signed) (gatewaykey.Signed, error)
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

// maxRelayBody holds the values of every owner secret of a gateway.
// maxPolicyBody holds every policy version with the largest files
// (sharedpolicy.CheckFiles), which JSON writes as base64 inside of base64. A part
// of a release (release.MaxPart) is smaller.
const (
	maxRelayBody  = 1 << 20
	maxPolicyBody = 8 << 20
)

// worker-src and manifest-src let the page run its service worker and be
// added to the Home Screen; everything else stays shut.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; " +
	"connect-src 'self'; worker-src 'self'; manifest-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Handler serves the pages. A request that a remote address may not make is
// refused with 403 and no detail, except that a refused page tells how to add
// the device: the list, the text of an operation, a proof
// and a subscription to notices only from an approver device, a registration
// or the signature of a new device from any address of the tailnet.
func Handler(b Backend) http.Handler {
	s := &server{b: b}
	mux := http.NewServeMux()
	// The list and the text of an operation are for approver devices only:
	// another gateway on the tailnet may post to the relay paths, but it must
	// not read what waits here.
	mux.HandleFunc("GET /{$}", s.gate(s.b.MayApprove, s.list))
	mux.HandleFunc("GET /op/{nonce}", s.gate(s.b.MayApprove, s.op))
	mux.HandleFunc("POST /op/{nonce}", s.gate(s.b.MayApprove, s.prove))
	mux.HandleFunc("GET /enroll/{id}", s.enroll)
	mux.HandleFunc("POST /enroll/{id}", s.gate(onTailnet, s.register))
	mux.HandleFunc("GET /device/{id}", s.device)
	mux.HandleFunc("POST /device/{id}", s.gate(onTailnet, s.addDevice))
	mux.HandleFunc("POST /notices", s.gate(s.b.MayApprove, s.subscribe))
	// Another gateway calls these. The tailnet address only keeps the rest of
	// the internet out: the Backend checks the gateway key that signed.
	mux.HandleFunc("POST /relay/ask", s.gate(onTailnet, s.relay(maxRelayBody, s.b.RelayAsk)))
	mux.HandleFunc("POST /relay/values", s.gate(onTailnet, s.relay(maxRelayBody, s.b.RelayValues)))
	mux.HandleFunc("POST /relay/sync", s.gate(onTailnet, s.relay(maxRelayBody, s.b.RelaySync)))
	mux.HandleFunc("POST /relay/notice", s.gate(onTailnet, s.relay(maxRelayBody, s.b.Notice)))
	signed := func(limit int64, take func(gatewaykey.Signed) (gatewaykey.Signed, error)) http.HandlerFunc {
		return s.gate(onTailnet, answer(limit, func(_ context.Context, m gatewaykey.Signed) (gatewaykey.Signed, error) { return take(m) }))
	}
	mux.HandleFunc("POST /relay/state", signed(maxBody, s.b.TellState))
	mux.HandleFunc("POST /relay/compare", signed(maxBody, s.b.CompareSecrets))
	mux.HandleFunc("POST /relay/release", signed(maxRelayBody, s.b.TakeRelease))
	mux.HandleFunc("POST /relay/release-part", signed(maxPolicyBody, s.b.TakeReleasePart))
	mux.HandleFunc("POST /relay/cas", s.gate(onTailnet, s.relay(maxPolicyBody, s.b.TakeCAs)))
	mux.HandleFunc("POST /relay/staged", s.gate(onTailnet, s.relay(maxPolicyBody, s.b.StagedPolicy)))
	mux.HandleFunc("POST /relay/policy", s.gate(onTailnet, s.relay(maxPolicyBody, s.b.SignedPolicy)))
	s.appRoutes(mux)
	mux.Handle("GET /app.js", asset("web/app.js", "text/javascript; charset=utf-8"))
	mux.Handle("GET /notices.js", asset("web/notices.js", "text/javascript; charset=utf-8"))
	// The service worker is at the root so that its scope holds /op/*.
	mux.Handle("GET /sw.js", asset("web/sw.js", "text/javascript; charset=utf-8"))
	mux.Handle("GET /manifest.webmanifest", asset("web/manifest.webmanifest", "application/manifest+json"))
	for _, size := range []string{"180", "192", "512"} {
		mux.Handle("GET /icon-"+size+".png", asset("web/icon-"+size+".png", "image/png"))
	}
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

// refusedPage is the answer to a refused page: without a body, Safari offers
// to download the 403, and the person does not learn how to add the device.
// It is the same for every address, so it tells nothing about the gateway.
var refusedPage = must(webFS.ReadFile("web/refused.html"))

// gate refuses a request whose peer address fails may. It trusts only the TCP
// peer, never a header.
func (s *server) gate(may func(netip.Addr) bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !may(ap.Addr().Unmap()) {
			if r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusForbidden)
				w.Write(refusedPage)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func asset(name, contentType string) http.Handler {
	body := must(webFS.ReadFile(name))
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
	Wait        string // empty: the operation is no approval on use
	Nonce       string
	ID          string
	Party       string
	Timeout     int // milliseconds
	Credentials []string
	Challenge   string
	UserID      string
	Exclude     []string
	VAPID       string // base64url of the key for notices; empty: notices are off
}

type pendingView struct {
	Nonce, Text, Wait, Left string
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

// waitText says if a command waits at the time of the load. The last try is an age
// and not a clock time, because the gateway can be in another time zone than the
// phone.
func waitText(r *RequestWait) string {
	switch {
	case r == nil:
		return ""
	case r.Calls > 0:
		return "A command waits for you now."
	}
	ago := "less than a minute"
	switch m := int(time.Since(time.Unix(r.Tried, 0)) / time.Minute); {
	case m == 1:
		ago = "1 minute"
	case m > 1:
		ago = strconv.Itoa(m) + " minutes"
	}
	return "No command waits now. Your tap lets the next try in. The last try was " + ago + " ago."
}

func timeoutMs(t time.Time) int {
	ms := int(time.Until(t) / time.Millisecond)
	return max(ms, 1000)
}

func (s *server) list(w http.ResponseWriter, r *http.Request) {
	v := view{VAPID: b64(s.b.VAPIDPublic())}
	for _, p := range s.b.Pending() {
		v.Pending = append(v.Pending, pendingView{p.Nonce, p.Text, waitText(p.Wait), timeLeft(p.Expires)})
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
		Text: p.Text, Wait: waitText(p.Wait), Nonce: p.Nonce, Party: s.b.Party().ID,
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

func (s *server) device(w http.ResponseWriter, r *http.Request) {
	l, ok := s.b.DeviceLink(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.render(w, "device.html", view{
		Party: s.b.Party().ID, Challenge: b64(l.Challenge), Timeout: timeoutMs(l.Expires),
		Credentials: b64All(s.b.Credentials()),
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
func readBody[T any](w http.ResponseWriter, r *http.Request) (T, error) {
	return readBodyUpTo[T](w, r, maxBody)
}

func readBodyUpTo[T any](w http.ResponseWriter, r *http.Request, limit int64) (T, error) {
	var in T
	if r.Header.Get("Content-Type") != "application/json" {
		return in, errors.New("content type must be application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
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
	in, err := readBody[body](w, r)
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
	in, err := readBody[body](w, r)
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

func (s *server) addDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.b.DeviceLink(id); !ok {
		http.NotFound(w, r)
		return
	}
	in, err := readBody[body](w, r)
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
	from, _ := netip.ParseAddrPort(r.RemoteAddr) // the gate parsed it
	if err := s.b.AddDevice(id, from.Addr().Unmap(), a); err != nil {
		reply(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	reply(w, http.StatusOK, "")
}

// subscription is the PushSubscription of the browser, as its toJSON gives it.
type subscription struct {
	Endpoint       string `json:"endpoint"`
	ExpirationTime any    `json:"expirationTime"`
	Keys           struct {
		P256dh string `json:"p256dh"`
		Auth   string `json:"auth"`
	} `json:"keys"`
}

// maxEndpoint is above any real push service endpoint.
const maxEndpoint = 2048

// relay passes a signed message of another gateway to take. A refusal says
// nothing more than 403, so a sender learns nothing about the policy.
func (s *server) relay(limit int64, take func(gatewaykey.Signed) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, err := readBodyUpTo[gatewaykey.Signed](w, r, limit)
		if err != nil {
			reply(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := take(in); err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *server) subscribe(w http.ResponseWriter, r *http.Request) {
	in, err := readBody[subscription](w, r)
	if err != nil {
		reply(w, http.StatusBadRequest, err.Error())
		return
	}
	f, err := decode(in.Keys.P256dh, in.Keys.Auth)
	if err != nil {
		reply(w, http.StatusBadRequest, err.Error())
		return
	}
	sub := webpush.Subscription{Endpoint: in.Endpoint, P256dh: f[0], Auth: f[1]}
	if err := checkSubscription(sub); err != nil {
		reply(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.b.Subscribe(sub); err != nil {
		reply(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	reply(w, http.StatusOK, "")
}

// checkSubscription keeps out what the gateway could not send to or that
// would point it at a machine on its own network: the endpoint must be an
// https URL with a host name, and the keys must be what RFC 8291 needs.
func checkSubscription(sub webpush.Subscription) error {
	u, err := url.Parse(sub.Endpoint)
	if err != nil || len(sub.Endpoint) > maxEndpoint || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("the endpoint is not an https URL")
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return errors.New("the endpoint's host is an IP address, not a name")
	}
	if _, err := ecdh.P256().NewPublicKey(sub.P256dh); err != nil {
		return errors.New("the p256dh key is not a P-256 point")
	}
	if len(sub.Auth) != 16 {
		return errors.New("the auth secret is not 16 bytes")
	}
	return nil
}
