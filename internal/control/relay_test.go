package control

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/secrets"
	"golang.org/x/crypto/nacl/box"
)

// syncBuffer is a log that a test reads while the gateway writes it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.buf.String() }

// pair is the Mac and hetzner-workbench, each a rig with its approval page on
// a real TLS socket, and a policy where hetzner-workbench gets its owner
// secrets from the Mac.
type pair struct {
	mac, hz       *rig
	macKey, hzKey gatewaykey.Key
	hzLog         *syncBuffer
	mu            sync.Mutex
	urls          map[string]string
	bodies        []gatewaykey.Signed // what reached hetzner-workbench's /relay/values
}

func newPair(t *testing.T, ownerLoad string) *pair {
	t.Helper()
	keys := t.TempDir()
	p := &pair{urls: map[string]string{}, hzLog: &syncBuffer{}}
	var err error
	if p.macKey, err = gatewaykey.LoadOrCreate(filepath.Join(keys, "mac.pem")); err != nil {
		t.Fatal(err)
	}
	if p.hzKey, err = gatewaykey.LoadOrCreate(filepath.Join(keys, "hz.pem")); err != nil {
		t.Fatal(err)
	}
	doc := relayPolicy(t, p.macKey.Public().String(), p.hzKey.Public().String())
	if ownerLoad != "" {
		doc = strings.Replace(doc, "secrets_from: macbook-tds-1}", "secrets_from: macbook-tds-1, owner_load: "+ownerLoad+"}", 1)
	}
	files := map[string]string{"all.yaml": doc}
	var client *http.Client
	gateway := func(name, keyFile string, log io.Writer) func(*Config) {
		return func(c *Config) {
			c.Name = name
			c.Resolve = (&readLog{}).resolve
			key, _ := os.ReadFile(filepath.Join(keys, keyFile))
			os.WriteFile(filepath.Join(c.State, "gateway-key.pem"), key, 0o600)
			c.GatewayURL = func(n string) string {
				p.mu.Lock()
				defer p.mu.Unlock()
				return p.urls[n]
			}
			c.RelayClient = client
			if log != nil {
				c.Log = log
			}
		}
	}
	serve := func(name string, r *rig, record bool) {
		page := approve.Handler(r.srv)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			req.RemoteAddr = "100.100.1.2:40000" // a tailnet address: the gate is approve's test
			if record && req.URL.Path == "/relay/values" {
				body, _ := io.ReadAll(req.Body)
				var m gatewaykey.Signed
				json.Unmarshal(body, &m)
				p.mu.Lock()
				p.bodies = append(p.bodies, m)
				p.mu.Unlock()
				req.Body = io.NopCloser(bytes.NewReader(body))
			}
			page.ServeHTTP(w, req)
		}))
		t.Cleanup(srv.Close)
		client = srv.Client()
		p.mu.Lock()
		p.urls[name] = srv.URL
		p.mu.Unlock()
	}
	// The Mac's page must be up before hetzner-workbench starts, because
	// hetzner-workbench asks at once. httptest gives each server the same
	// certificate, so one client trusts both.
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	client = tmp.Client()
	tmp.Close()
	p.mac = newRig(t, files, gateway("macbook-tds-1", "mac.pem", nil))
	serve("macbook-tds-1", p.mac, false)
	if res, _ := p.mac.load(t, LoadArgs{Values: ownerValues}); res.Loaded["personal"] != 2 {
		t.Fatalf("Mac load: %+v", res)
	}
	p.hz = newRig(t, files, gateway("hetzner-workbench", "hz.pem", p.hzLog))
	serve("hetzner-workbench", p.hz, true)
	return p
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("%s did not happen", what)
}

func (p *pair) waitingSend(t *testing.T) approve.Pending {
	t.Helper()
	var got approve.Pending
	eventually(t, "a send waits on the Mac", func() bool {
		for _, op := range p.mac.srv.Pending() {
			if strings.HasPrefix(op.Text, "Send ") {
				got = op
				return true
			}
		}
		return false
	})
	return got
}

func TestOneProofOnTheMacGivesHetznerItsOwnerSecrets(t *testing.T) {
	p := newPair(t, "")
	you := secrets.ID{Tool: "github", Name: "you"}
	agent := secrets.ID{Tool: "github", Name: "agent"}
	if _, ok := p.hz.held(you); ok {
		t.Fatal("hetzner-workbench holds github/you before any proof")
	}
	op := p.waitingSend(t)
	if !strings.HasPrefix(op.Text, "Send 2 secrets: personal 2 to hetzner-workbench.") {
		t.Fatalf("the Mac's text: %q", op.Text)
	}
	if err := p.mac.srv.Prove(op.Nonce, p.mac.assertion(op.Nonce)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "hetzner-workbench holds github/you", func() bool { _, ok := p.hz.held(you); return ok })
	if v, _ := p.hz.held(you); v != "owner-you-token" {
		t.Fatalf("github/you = %q", v)
	}
	if v, _ := p.hz.held(agent); v != "owner-agent-token" {
		t.Fatalf("github/agent = %q", v)
	}
	if served := p.hz.srv.cfg.Gateway.State(); served.Vault[you].Value() != "owner-you-token" {
		t.Fatal("hetzner-workbench does not serve github/you")
	}
	if len(p.mac.srv.Pending()) != 0 {
		t.Fatal("the send still waits after it was done")
	}

	// No value is in a log, the audit log or on disk of either side.
	for _, r := range []*rig{p.mac, p.hz} {
		filepath.Walk(r.state, func(path string, fi os.FileInfo, err error) error {
			if err == nil && !fi.IsDir() {
				if data, _ := os.ReadFile(path); bytes.Contains(data, []byte("owner-you-token")) {
					t.Errorf("a value is in %s", path)
				}
			}
			return nil
		})
	}
	if strings.Contains(p.hzLog.String(), "owner-you-token") {
		t.Error("a value is in the log of hetzner-workbench")
	}
	var reasons []string
	for _, l := range auditLines(t, p.hz.state) {
		if l["op"] == "relay.take" {
			reasons = append(reasons, l["reason"].(string))
		}
	}
	if len(reasons) != 1 || reasons[0] != "received 2 secrets from macbook-tds-1, refused 0" {
		t.Fatalf("hetzner-workbench audit: %v", reasons)
	}

	// On the wire the values are sealed: the signed body does not show them.
	p.mu.Lock()
	replay := p.bodies[0]
	p.mu.Unlock()
	if bytes.Contains(replay.Payload, []byte("owner-you-token")) {
		t.Fatal("the send shows a value in plain text")
	}

	// The same body again finds its nonce used.
	if err := p.hz.srv.RelayValues(replay); err == nil {
		t.Fatal("a replayed send was taken")
	}
}

// The Mac holds github/you only to send it on. Files that an agent stages must
// not make the Mac serve it, or send one more secret to hetzner-workbench.
func TestRemovalsNowGivesARelayedSecretToNoOtherGateway(t *testing.T) {
	const both = "[macbook-tds-1, hetzner-workbench]"
	lists := func(you, agent string) map[string]string {
		return map[string]string{"all.yaml": strings.NewReplacer(
			"github-you/token, gateways: [hetzner-workbench]", "github-you/token, gateways: "+you,
			"github-agent/token", "github-agent/token, gateways: "+agent,
			"pd/password", "pd/password, gateways: [hetzner-workbench]",
		).Replace(relayPolicy(t, testKey1, testKey2))}
	}
	r := newRig(t, lists("[hetzner-workbench]", "[macbook-tds-1]"), func(c *Config) { c.Name = "macbook-tds-1" })
	if res, _ := r.load(t, LoadArgs{Values: ownerValues}); res.Loaded["personal"] != 2 {
		t.Fatalf("load: %+v", res)
	}
	res := r.removeNow(lists(both, both))
	if res.Applied || len(res.Removals) != 0 || len(res.Additions) == 0 {
		t.Errorf("the wider lists do not wait: %+v", res)
	}
	if _, ok := r.srv.cfg.Gateway.State().Vault[secrets.ID{Tool: "github", Name: "you"}]; ok {
		t.Error("the Mac serves github/you, and nobody approved it")
	}
	if values, _ := r.srv.relayValues("hetzner-workbench"); len(values) != 1 {
		t.Errorf("the Mac would send %d secrets to hetzner-workbench, want 1", len(values))
	}
}

func TestHetznerRefusesValuesThatItsPolicyDoesNotLetIn(t *testing.T) {
	p := newPair(t, "")
	p.waitingSend(t) // hetzner-workbench has an open ask now
	p.hz.srv.rmu.Lock()
	var nonce string
	var askKey *[32]byte
	for n, ask := range p.hz.srv.relay.asks {
		nonce, askKey = n, ask.pub
	}
	p.hz.srv.rmu.Unlock()
	values := []HandoffValue{{ID: "github/you", Source: "personal", Reference: "op://Private/github-you/token", Value: "made-up"}}
	otherKey, _, _ := box.GenerateKey(rand.Reader)
	msg := func(edit func(*relayMessage)) []byte {
		sealed, err := sealValues(values, askKey)
		if err != nil {
			t.Fatal(err)
		}
		m := relayMessage{Kind: relayValuesKind, From: "macbook-tds-1", To: "hetzner-workbench", Nonce: nonce, Time: time.Now(), Sealed: sealed}
		edit(&m)
		b, _ := json.Marshal(m)
		return b
	}
	for name, signed := range map[string]gatewaykey.Signed{
		"signed with another key":   p.hzKey.Sign(msg(func(*relayMessage) {})),
		"for another gateway":       p.macKey.Sign(msg(func(m *relayMessage) { m.To = "zavod" })),
		"an ask in place of values": p.macKey.Sign(msg(func(m *relayMessage) { m.Kind = relayAskKind })),
		"old":                       p.macKey.Sign(msg(func(m *relayMessage) { m.Time = time.Now().Add(-time.Hour) })),
		"a nonce it never made":     p.macKey.Sign(msg(func(m *relayMessage) { m.Nonce = "x" })),
		"from itself":               p.hzKey.Sign(msg(func(m *relayMessage) { m.From = "hetzner-workbench" })),
		"not sealed":                p.macKey.Sign(msg(func(m *relayMessage) { m.Sealed = nil })),
		"sealed to another key": p.macKey.Sign(msg(func(m *relayMessage) {
			m.Sealed, _ = sealValues(values, otherKey)
		})),
	} {
		if err := p.hz.srv.RelayValues(signed); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if _, ok := p.hz.held(secrets.ID{Tool: "github", Name: "you"}); ok {
		t.Fatal("hetzner-workbench took a value that its policy does not let in")
	}
	if strings.Contains(p.hzLog.String(), "made-up") {
		t.Fatal("a refused value is in the log")
	}
}

func TestTheMacRefusesAnAskThatIsNotSignedByTheAsker(t *testing.T) {
	p := newPair(t, "")
	p.waitingSend(t)
	askKey, _, _ := box.GenerateKey(rand.Reader)
	ask := func(key gatewaykey.Key, from string) error {
		b, _ := json.Marshal(relayMessage{Kind: relayAskKind, From: from, To: "macbook-tds-1", Nonce: "n2", Time: time.Now(), Key: askKey[:]})
		return p.mac.srv.RelayAsk(key.Sign(b))
	}
	noKey, _ := json.Marshal(relayMessage{Kind: relayAskKind, From: "hetzner-workbench", To: "macbook-tds-1", Nonce: "n3", Time: time.Now()})
	if err := p.mac.srv.RelayAsk(p.hzKey.Sign(noKey)); err == nil {
		t.Fatal("the Mac took an ask with no ask key, so it could only send the values in plain text")
	}
	if err := ask(p.macKey, "hetzner-workbench"); err == nil {
		t.Fatal("an ask signed with the Mac's key in hetzner-workbench's name was taken")
	}
	if err := ask(p.macKey, "macbook-tds-1"); err == nil {
		t.Fatal("the Mac took an ask from itself, which gets its secrets from no one")
	}
	if err := ask(p.hzKey, "hetzner-workbench"); err != nil {
		t.Fatalf("a second ask of hetzner-workbench: %v", err)
	}
	if err := ask(p.hzKey, "hetzner-workbench"); err == nil {
		t.Fatal("the Mac took the same ask twice")
	}
	if n := len(p.mac.srv.Pending()); n != 1 {
		t.Fatalf("%d operations wait; one send for each gateway", n)
	}
}

func TestAStrangerWritesOnlyAShortNameInTheLog(t *testing.T) {
	p := newPairedPair(t)
	key, err := gatewaykey.LoadOrCreate(filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	long, err := json.Marshal(map[string]string{"kind": signedPolicyKind, "from": strings.Repeat("x", 1<<20)})
	if err != nil {
		t.Fatal(err)
	}
	if p.mac.srv.SignedPolicy(key.Sign(long)) == nil {
		t.Fatal("the message of a stranger was taken")
	}
	lines := auditLines(t, p.mac.state)
	if why, _ := lines[len(lines)-1]["reason"].(string); why == "" || len(why) > 300 {
		t.Errorf("the reason has %d bytes", len(why))
	}
}

func TestOwnerLoadRefusedKeepsTheOwnersValuesOut(t *testing.T) {
	p := newPair(t, "refused")
	s := p.hz.open(p.hz.owner, "secrets.load", LoadArgs{Values: ownerValues})
	if got := s.errorText(); !strings.Contains(got, "owner_load: refused") {
		t.Fatalf("secrets.load on hetzner-workbench: %q", got)
	}
}
