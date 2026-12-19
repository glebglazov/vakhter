package main

// The fakes of the journey: the parts of a Mac, of the tailnet and of the
// internet that a test cannot use for real.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/install"
)

// ---- launchd ----

// journeySystem is fakeSystem, where loading the gateway's LaunchDaemon runs
// the gateway, and a port is busy when something listens on it.
type journeySystem struct {
	*fakeSystem
	j *Journey
	m *machine
}

func (s *journeySystem) LoadService(label, plist string) error {
	if err := s.fakeSystem.LoadService(label, plist); err != nil {
		return err
	}
	if label == install.Label {
		return s.j.startGateway(s.m, plist)
	}
	return nil
}

func (s *journeySystem) UnloadService(label string) error {
	if label == install.Label && s.m.gw != nil {
		s.m.gw.stop()
		s.m.gw = nil
	}
	return s.fakeSystem.UnloadService(label)
}

// PortBusy dials the proxy and the approval page where the journey has them.
func (s *journeySystem) PortBusy(addr string) (bool, error) {
	switch addr {
	case install.ProxyAddr, s.m.proxyAddr:
		addr = s.m.proxyAddr
	case s.m.ts.tn.ApproveAddr():
		addr = s.m.pageAddr
	default:
		return false, nil
	}
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false, nil
	}
	defer conn.Close()
	if addr == s.m.pageAddr {
		// A handshake, so that the page does not log a connection that left.
		tls.Client(conn, &tls.Config{InsecureSkipVerify: true}).Handshake()
	}
	return true, nil
}

// ---- the login keychain ----

// journeyKeychain trusts the certificates that were given to Trust, by their
// content, so a renewed CA is not trusted until it is given too.
type journeyKeychain struct {
	mu      sync.Mutex
	trusted map[string]bool // SHA-1 of the DER, upper-case hex
}

func (k *journeyKeychain) Where() string { return "the login keychain" }
func (k *journeyKeychain) Fix(p string) string {
	return "security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db '" + p + "'"
}

func certSHA1(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", errors.New(path + " holds no certificate")
	}
	sum := sha1.Sum(block.Bytes)
	return strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

func (k *journeyKeychain) Trust(p string) error {
	sum, err := certSHA1(p)
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.trusted[sum] = true
	return nil
}

func (k *journeyKeychain) Remove(sum string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.trusted, strings.ToUpper(strings.ReplaceAll(sum, ":", "")))
	return nil
}

func (k *journeyKeychain) Verify(p string) error {
	sum, err := certSHA1(p)
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.trusted[sum] {
		return errors.New("security verify-cert: the certificate is not trusted")
	}
	return nil
}

// ---- 1Password ----

// fakeOP is an op program on PATH: a script that knows one account and the
// values that the test sets. vakhter runs it as the real op, as a child.
type fakeOP struct {
	t      *testing.T
	path   string
	mu     sync.Mutex
	values map[string]string
}

func newFakeOP(t *testing.T, path string) *fakeOP {
	o := &fakeOP{t: t, path: path, values: map[string]string{}}
	o.write()
	return o
}

// Set makes `op read REF` print value.
func (o *fakeOP) Set(ref, value string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.values[ref] = value
	o.write()
}

func (o *fakeOP) write() {
	var cases strings.Builder
	refs := make([]string, 0, len(o.values))
	for ref := range o.values {
		refs = append(refs, ref)
	}
	slices.Sort(refs)
	for _, ref := range refs {
		fmt.Fprintf(&cases, "  %s) printf '%%s' %s ;;\n", shQuote(ref), shQuote(o.values[ref]))
	}
	script := `#!/bin/sh
# op of the journey test: one account, my.1password.com, and the test's values.
case "$1" in
account) printf '%s' '[{"url":"https://my.1password.com","email":"alex@example.com","shorthand":"my","account_uuid":"ACCOUNT","user_uuid":"USER"}]' ;;
whoami) exit 0 ;;
read)
  for ref; do :; done
  case "$ref" in
` + cases.String() + `  *) echo "[ERROR] could not read secret '$ref': it does not exist" >&2; exit 1 ;;
  esac ;;
*) echo "[ERROR] the journey's op does not do: $*" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(o.path, []byte(script), 0o755); err != nil {
		o.t.Fatal(err)
	}
}

// ---- the internet ----

// fakeInternet is every HTTPS host of the journey: one TLS server that makes
// a certificate for any name, under its own root. A host that the test made
// an API for answers 200 to a call with its secret, and 401 to any other.
type fakeInternet struct {
	ln   net.Listener
	pool *x509.CertPool
	mu   sync.Mutex
	apis map[string]string // host -> the secret its API takes
	logs []APICall
}

// APICall is one call that reached a host.
type APICall struct {
	Host, Path, Authorization string
	Status                    int
}

func newFakeInternet(t *testing.T) *fakeInternet {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "journey internet root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	n := &fakeInternet{pool: x509.NewCertPool(), apis: map[string]string{}}
	n.pool.AddCert(ca)
	var certs sync.Map
	leaf := func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c, ok := certs.Load(hello.ServerName); ok {
			return c.(*tls.Certificate), nil
		}
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: []string{hello.ServerName},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			return nil, err
		}
		c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
		certs.Store(hello.ServerName, c)
		return c, nil
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: leaf})
	if err != nil {
		t.Fatal(err)
	}
	n.ln = ln
	srv := &http.Server{Handler: http.HandlerFunc(n.serve)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return n
}

// API makes host answer the calls that carry secret in Authorization.
func (n *fakeInternet) API(host, secret string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.apis[host] = secret
}

// Calls are the calls that reached the hosts, in order.
func (n *fakeInternet) Calls() []APICall {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.logs)
}

func (n *fakeInternet) serve(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	n.mu.Lock()
	secret, ok := n.apis[host]
	n.mu.Unlock()
	status, body := http.StatusNotFound, `{"message":"Not Found"}`
	auth := r.Header.Get("Authorization")
	switch {
	case !ok:
	case secret != "" && (auth == "Bearer "+secret || auth == "token "+secret):
		status, body = http.StatusOK, fmt.Sprintf(`{"host":%q,"path":%q,"you":"alex"}`, host, r.URL.Path)
	default:
		status, body = http.StatusUnauthorized, `{"message":"Bad credentials"}`
	}
	n.mu.Lock()
	n.logs = append(n.logs, APICall{Host: host, Path: r.URL.Path, Authorization: auth, Status: status})
	n.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, body+"\n")
}

func (n *fakeInternet) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, n.ln.Addr().String())
}

// transport is how the gateway reaches the hosts of its tools: every name
// goes to this server, which it trusts.
func (n *fakeInternet) transport() http.RoundTripper {
	return &http.Transport{DialContext: n.dial, TLSClientConfig: &tls.Config{RootCAs: n.pool}}
}

// ---- programs on PATH ----

// addFakePrograms puts the programs of the guide on PATH:
//
//	gh api PATH                    GET https://api.github.com/PATH with "token $GH_TOKEN"
//	curl [-sSf] [-H 'K: V']... URL  GET URL
//	sh -c 'COMMAND LINE'           the journey's shell, in this program's env
//	claude -p 'COMMAND LINE'       a coding agent that runs one command line
//	launchctl kickstart -k system/LABEL
//	                               as root: stop the gateway and start it again
//
// gh and curl make their calls as programs do: through HTTPS_PROXY when it is
// set, and trusting SSL_CERT_FILE when it is set, else the internet's own
// root. A call that goes nowhere near the gateway still reaches only the fake
// internet.
func (j *Journey) addFakePrograms() {
	j.addProgram("gh", func(f *frame) int {
		if len(f.args) != 3 || f.args[1] != "api" {
			fmt.Fprintln(f.stderr, "gh of the journey: only gh api PATH")
			return 2
		}
		status, body, err := j.httpGet(f, "https://api.github.com/"+strings.TrimPrefix(f.args[2], "/"), http.Header{"Authorization": {"token " + f.getenv("GH_TOKEN")}})
		if err != nil {
			fmt.Fprintf(f.stderr, "error connecting to api.github.com: %v\n", err)
			return 1
		}
		if status >= 400 {
			var msg struct{ Message string }
			json.Unmarshal(body, &msg)
			fmt.Fprintf(f.stderr, "gh: %s (HTTP %d)\n", msg.Message, status)
			return 1
		}
		f.stdout.Write(body)
		return 0
	})
	j.addProgram("curl", func(f *frame) int {
		header, fail, target := http.Header{}, false, ""
		for i := 1; i < len(f.args); i++ {
			switch a := f.args[i]; {
			case a == "-H" && i+1 < len(f.args):
				k, v, _ := strings.Cut(f.args[i+1], ":")
				header.Add(strings.TrimSpace(k), strings.TrimSpace(v))
				i++
			case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--"):
				fail = fail || strings.Contains(a, "f")
			case a == "--fail":
				fail = true
			default:
				target = a
			}
		}
		status, body, err := j.httpGet(f, target, header)
		if err != nil {
			fmt.Fprintf(f.stderr, "curl: (35) %v\n", err)
			return 35
		}
		if fail && status >= 400 {
			fmt.Fprintf(f.stderr, "curl: (22) The requested URL returned error: %d\n", status)
			return 22
		}
		f.stdout.Write(body)
		return 0
	})
	j.addProgram("sh", func(f *frame) int {
		if len(f.args) != 3 || f.args[1] != "-c" {
			fmt.Fprintln(f.stderr, "sh of the journey: only sh -c 'COMMAND LINE'")
			return 2
		}
		return j.shell(f.args[2], f.stdin, f.stdout, f.stderr)
	})
	j.addProgram("launchctl", func(f *frame) int {
		if len(f.args) != 4 || f.args[1] != "kickstart" || f.args[2] != "-k" || f.args[3] != "system/"+install.Label {
			fmt.Fprintln(f.stderr, "launchctl of the journey: only launchctl kickstart -k system/"+install.Label)
			return 2
		}
		if !f.root {
			fmt.Fprintln(f.stderr, "Could not kickstart service: 1: Operation not permitted")
			return 1
		}
		m := j.machine
		if m.gw == nil {
			fmt.Fprintln(f.stderr, "Could not find service in domain for system")
			return 113
		}
		// A restart that is not a handoff: the new gateway has no owner secret.
		m.gw.stop()
		m.gw = nil
		if err := j.startGateway(m, m.plist); err != nil {
			fmt.Fprintln(f.stderr, err)
			return 1
		}
		return 0
	})
	j.addProgram("claude", func(f *frame) int {
		if len(f.args) != 3 || f.args[1] != "-p" {
			fmt.Fprintln(f.stderr, "claude of the journey: only claude -p 'COMMAND LINE'")
			return 2
		}
		return j.shell(f.args[2], f.stdin, f.stdout, f.stderr)
	})
}

// httpGet is a GET of a program of the journey, with the proxy and the roots
// of its env.
func (j *Journey) httpGet(f *frame, target string, header http.Header) (int, []byte, error) {
	roots := j.Internet.pool
	if file := f.getenv("SSL_CERT_FILE"); file != "" {
		roots = x509.NewCertPool()
		data, err := os.ReadFile(file)
		if err != nil {
			return 0, nil, err
		}
		roots.AppendCertsFromPEM(data)
	}
	var proxy *url.URL
	if p := f.getenv("HTTPS_PROXY"); p != "" {
		var err error
		if proxy, err = url.Parse(p); err != nil {
			return 0, nil, err
		}
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		Proxy:           func(*http.Request) (*url.URL, error) { return proxy, nil },
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if proxy != nil && addr == proxy.Host {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}
			return j.Internet.dial(ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header = header
	resp, err := (&http.Client{Transport: tr, Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

// ---- the phone ----

// fakePhone is the owner's phone on the tailnet: a browser that opens the
// approval page from its tailnet address, and a passkey (P-256) that signs
// what the page asks, as navigator.credentials does.
type fakePhone struct {
	j     *Journey
	key   *ecdsa.PrivateKey
	id    []byte
	count uint32
	used  map[string]bool // the links that the phone has acted on
	// Shown is what the phone showed for each tap, in order.
	Shown []string
}

func newFakePhone(t *testing.T, j *Journey) *fakePhone {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &fakePhone{j: j, key: key, id: id, used: map[string]bool{}}
}

var (
	pageLink = regexp.MustCompile(`https://[a-z0-9-]+\.` + regexp.QuoteMeta(journeyTailnet) + `:7843/(?:enroll|op)/[A-Za-z0-9_-]+`)
	listLink = regexp.MustCompile(`href="/op/([A-Za-z0-9_-]+)"`)
	pageText = regexp.MustCompile(`(?s)<div class="text">(.*?)</div>`)
)

// Tap is the owner's thumb on the phone. It waits until the phone is asked
// something, at most 10 seconds: a link that the running command printed,
// which the owner scans, or else an operation on the approval page's list,
// which a notice opens. It approves it with the passkey and returns the text
// that the phone showed: the gateway's own words, or "Enroll a passkey".
func (j *Journey) Tap() string {
	j.t.Helper()
	p := j.Phone
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		link := p.nextLink()
		if link == "" {
			continue
		}
		p.used[link] = true
		var shown string
		var err error
		if strings.Contains(link, "/enroll/") {
			shown, err = p.enroll(link)
		} else {
			shown, err = p.approve(link)
		}
		if err != nil {
			j.t.Fatalf("the phone at %s: %v\nthe command printed:\n%s", link, err, j.runningOutput())
		}
		shown = j.Normalize(shown)
		p.Shown = append(p.Shown, shown)
		return shown
	}
	j.t.Fatalf("Tap: the phone was asked nothing in 10 s; the command printed:\n%s", j.runningOutput())
	return ""
}

// runningOutput is what the running command printed so far.
func (j *Journey) runningOutput() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.running == nil {
		return "(no command runs)"
	}
	return j.Normalize(j.running.out.String())
}

// nextLink is the first link that the phone has not acted on.
func (p *fakePhone) nextLink() string {
	p.j.mu.Lock()
	r := p.j.running
	p.j.mu.Unlock()
	if r != nil {
		for _, l := range pageLink.FindAllString(r.out.String(), -1) {
			if !p.used[l] {
				return l
			}
		}
	}
	p.j.mu.Lock()
	machines := slices.Clone(p.j.machines)
	p.j.mu.Unlock()
	for _, m := range machines {
		page := "https://" + m.ts.tn.Name + ":7843/"
		status, list, err := p.get(page)
		if err != nil || status != http.StatusOK {
			continue // not an approver device yet, or the page is not up
		}
		for _, op := range listLink.FindAllStringSubmatch(list, -1) {
			if l := page + "op/" + op[1]; !p.used[l] {
				return l
			}
		}
	}
	return ""
}

// client reaches the page of each machine by its tailnet name.
func (p *fakePhone) client() (*http.Client, error) {
	return &http.Client{Timeout: 10 * time.Second, Transport: p.j.tailnetTransport()}, nil
}

func (p *fakePhone) get(link string) (int, string, error) {
	c, err := p.client()
	if err != nil {
		return 0, "", err
	}
	resp, err := c.Get(link)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

func (p *fakePhone) post(link string, body map[string]any) error {
	c, err := p.client()
	if err != nil {
		return err
	}
	data, _ := json.Marshal(body)
	resp, err := c.Post(link, "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the page answered %d: %s", resp.StatusCode, answer)
	}
	return nil
}

// page opens a page of the approval page and reads its data attributes.
func (p *fakePhone) page(link string) (attrs map[string]string, text string, err error) {
	status, body, err := p.get(link)
	if err != nil {
		return nil, "", err
	}
	if status != http.StatusOK {
		return nil, "", fmt.Errorf("GET answered %d", status)
	}
	attrs = map[string]string{}
	for _, m := range regexp.MustCompile(`data-([a-z]+)="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		attrs[m[1]] = html.UnescapeString(m[2])
	}
	if m := pageText.FindStringSubmatch(body); m != nil {
		text = html.UnescapeString(m[1])
	}
	return attrs, text, nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// clientData is what the browser signs: the type, the page's challenge and
// the page's origin.
func clientData(kind, challenge, link string) []byte {
	u, _ := url.Parse(link)
	cd, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": "https://" + u.Host})
	return cd
}

// enroll makes the passkey on the enroll page, as navigator.credentials.create.
func (p *fakePhone) enroll(link string) (string, error) {
	attrs, _, err := p.page(link)
	if err != nil {
		return "", err
	}
	cd := clientData("webauthn.create", attrs["challenge"], link)
	rp := sha256.Sum256([]byte(attrs["party"]))
	ad := append(rp[:], 0x45) // user present, user verified, attested credential data
	ad = binary.BigEndian.AppendUint32(ad, 0)
	ad = append(ad, make([]byte, 16)...) // AAGUID
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(p.id)))
	ad = append(append(ad, p.id...), 0xa0) // the COSE key, which the gateway does not read
	spki, _ := x509.MarshalPKIXPublicKey(&p.key.PublicKey)
	err = p.post(link, map[string]any{
		"id": b64url(p.id), "clientDataJSON": b64url(cd), "authenticatorData": b64url(ad),
		"publicKey": b64url(spki), "algorithm": -7,
	})
	return "Enroll a passkey", err
}

// approve signs the operation's challenge, as navigator.credentials.get.
func (p *fakePhone) approve(link string) (string, error) {
	attrs, text, err := p.page(link)
	if err != nil {
		return "", err
	}
	cd := clientData("webauthn.get", attrs["challenge"], link)
	rp := sha256.Sum256([]byte(attrs["party"]))
	p.count++
	ad := binary.BigEndian.AppendUint32(append(rp[:], 0x05), p.count) // user present, user verified
	ch := sha256.Sum256(cd)
	digest := sha256.Sum256(append(slices.Clone(ad), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	if err != nil {
		return "", err
	}
	err = p.post(link, map[string]any{
		"id": b64url(p.id), "clientDataJSON": b64url(cd), "authenticatorData": b64url(ad), "signature": b64url(sig),
	})
	return text, err
}
