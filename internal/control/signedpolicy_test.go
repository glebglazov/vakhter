package control

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/prompt"
	"github.com/glebglazov/vakhter/internal/proof"
)

const passkeyAddress = "test.ts.net"

func pageOf(name string) string { return "https://" + name + "." + passkeyAddress + ":7843" }

// signedPolicyDoc is the policy of the two gateways before the change: an aws
// tool with a session policy and an aws tool with mfa.
func signedPolicyDoc(macKey, hzKey string) string {
	return "gateways:\n  macbook-tds-1: {key: " + macKey + "}\n  hetzner-workbench: {key: " + hzKey + "}\n" + `
sources:
  personal: {kind: 1password, account: my.1password.com, read_by: owner}
tools:
  aws-state:
    kind: aws
    secrets:
      agent:
        reference: op://TDS/aws/secret_access_key
        access_key_id: AKIAEXAMPLEKEYID0001
        gateways: [macbook-tds-1, hetzner-workbench]
        role_arn: arn:aws:iam::123456789012:role/agent
        duration: 1h
        session_policy:
          - Effect: Allow
            Action: s3:GetObject
            Resource: arn:aws:s3:::state/github/*
  aws-admin:
    kind: aws
    secrets:
      tds:
        reference: op://TDS/aws/secret access key
        access_key_id: AKIAEXAMPLEKEYID0002
        gateways: [macbook-tds-1, hetzner-workbench]
        mfa:
          serial: arn:aws:iam::412041701469:mfa/1Password
          reference: op://TDS/aws-mfa/one-time password
callers:
  gleb: {kind: human, grants: {aws-admin: tds}, ask: {aws-admin/tds: 15m}}
`
}

// signedPair is the Mac and hetzner-workbench with one passkey address, each
// with its approval page on a TLS socket, and one phone whose passkey both
// gateways hold.
type signedPair struct {
	t             *testing.T
	mac, hz       *rig
	macKey, hzKey gatewaykey.Key
	keys          string
	phone         authenticator
	spki          []byte
	count         atomic.Uint32
	client        *http.Client
	mu            sync.Mutex
	urls          map[string]string
	before, next  string // the policy files, and the change that adds a grant
}

func newSignedPair(t *testing.T) *signedPair {
	t.Helper()
	p := &signedPair{t: t, keys: t.TempDir(), urls: map[string]string{}}
	var err error
	if p.macKey, err = gatewaykey.LoadOrCreate(filepath.Join(p.keys, "macbook-tds-1.pem")); err != nil {
		t.Fatal(err)
	}
	if p.hzKey, err = gatewaykey.LoadOrCreate(filepath.Join(p.keys, "hetzner-workbench.pem")); err != nil {
		t.Fatal(err)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.phone = authenticator{priv: priv, id: []byte("shared-phone")}
	p.spki, _ = x509.MarshalPKIXPublicKey(&priv.PublicKey)
	p.before = signedPolicyDoc(p.macKey.Public().String(), p.hzKey.Public().String())
	p.next = p.before + "  coding: {kind: agent, session_ttl: 8h, grants: {aws-state: agent}}\n"
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	p.client = tmp.Client()
	tmp.Close()
	return p
}

// start runs one gateway of the pair. staged, when given, is in its staged
// folder before it starts, as a stage before a stop leaves it.
func (p *signedPair) start(name string, staged string, tweak ...func(*Config)) *rig {
	p.t.Helper()
	setup := func(c *Config) {
		c.Name = name
		c.Party = proof.Party{ID: passkeyAddress, Origin: pageOf(name)}
		c.CarryRetry = 20 * time.Millisecond
		c.RelayClient = p.client
		c.GatewayURL = func(n string) string {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.urls[n]
		}
		key, _ := os.ReadFile(filepath.Join(p.keys, name+".pem"))
		os.WriteFile(filepath.Join(c.State, "gateway-key.pem"), key, 0o600)
		keys := filepath.Join(c.State, "proof-keys.json")
		os.Remove(keys)
		if err := proof.OpenKeys(keys).Add(proof.Key{ID: p.phone.id, PublicKey: p.spki, Name: "phone", RPID: passkeyAddress, Added: time.Now()}); err != nil {
			p.t.Fatal(err)
		}
		if staged != "" {
			os.MkdirAll(filepath.Join(c.State, "staged"), 0o700)
			os.WriteFile(filepath.Join(c.State, "staged", "all.yaml"), []byte(staged), 0o600)
		}
	}
	r := newRig(p.t, map[string]string{"all.yaml": p.before}, append([]func(*Config){setup}, tweak...)...)
	page := approve.Handler(r.srv)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		req.RemoteAddr = "100.100.1.2:40000"
		page.ServeHTTP(w, req)
	}))
	p.t.Cleanup(srv.Close)
	p.mu.Lock()
	p.urls[name] = srv.URL
	p.mu.Unlock()
	return r
}

func newRunningPair(t *testing.T) *signedPair {
	p := newSignedPair(t)
	p.mac = p.start("macbook-tds-1", "")
	p.hz = p.start("hetzner-workbench", "")
	return p
}

// sign is the phone's assertion over challenge, made on the page at origin.
func (p *signedPair) sign(challenge []byte, origin string) proof.Assertion {
	p.t.Helper()
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": origin})
	rp := sha256.Sum256([]byte(passkeyAddress))
	ad := append(append(rp[:], 0x05), binary.BigEndian.AppendUint32(nil, p.count.Add(1))...)
	ch := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.phone.priv, digest[:])
	if err != nil {
		p.t.Fatal(err)
	}
	return proof.Assertion{ID: p.phone.id, ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig}
}

// approveOnMac runs policy approve on the Mac and taps the passkey on the
// Mac's page.
func (p *signedPair) approveOnMac() StageResult {
	p.t.Helper()
	s := p.mac.open(p.mac.owner, "policy.approve", nil)
	ch := s.challenge()
	nonce, _ := base64.RawURLEncoding.DecodeString(ch.Nonce)
	if err := p.mac.srv.Prove(ch.Nonce, p.sign(nonce, pageOf("macbook-tds-1"))); err != nil {
		p.t.Fatal(err)
	}
	return result[StageResult](p.t, s)
}

// carried is a signed policy message from the Mac to hetzner-workbench.
func (p *signedPair) carried(sp signedPolicy) gatewaykey.Signed {
	payload, _ := json.Marshal(relayMessage{Kind: signedPolicyKind, From: "macbook-tds-1", To: "hetzner-workbench", Time: time.Now(), Policy: &sp})
	return p.macKey.Sign(payload)
}

func hashOf(doc string) policy.FilesHash {
	return policy.HashFiles(map[string][]byte{"all.yaml": []byte(doc)})
}

func hasCaller(r *rig, name string) bool {
	_, ok := r.show().Running.Caller(name)
	return ok
}

func TestOneTapOnTheMacApprovesThePolicyChangeOnEachGateway(t *testing.T) {
	p := newRunningPair(t)
	p.mac.stage(map[string]string{"all.yaml": p.next})
	p.hz.stage(map[string]string{"all.yaml": p.next})
	if res := p.approveOnMac(); !res.Applied || res.Version != 1 {
		t.Fatalf("Mac: %+v", res)
	}
	eventually(t, "hetzner-workbench applies the signed policy", func() bool { return p.hz.show().Version.Runs == 1 })
	if !hasCaller(p.hz, "coding") {
		t.Fatal("hetzner-workbench runs version 1 without its change")
	}
	if v := p.hz.show().Version; v.Signed != 0 || v.StagedFiles != "" {
		t.Fatalf("hetzner-workbench: %+v", v)
	}
	var taken map[string]any
	for _, l := range auditLines(t, p.hz.state) {
		if l["op"] == "policy.signed" && l["outcome"] == "reloaded" {
			taken = l
		}
	}
	if taken == nil || !strings.Contains(taken["reason"].(string), "version 1, files "+hashOf(p.next).Short()+", from macbook-tds-1: applied") {
		t.Fatalf("audit: %v", auditLines(t, p.hz.state))
	}
}

func TestAGatewayWithOtherStagedFilesKeepsTheSignatureUntilTheSameFilesArrive(t *testing.T) {
	p := newRunningPair(t)
	other := strings.Replace(p.next, "Action: s3:GetObject", "Action: [s3:GetObject, s3:PutObject]", 1)
	p.mac.stage(map[string]string{"all.yaml": p.next})
	p.hz.stage(map[string]string{"all.yaml": other})
	p.approveOnMac()
	eventually(t, "hetzner-workbench keeps the signed policy", func() bool { return p.hz.show().Version.Signed == 1 })
	if v := p.hz.show().Version; v.Runs != 0 || v.SignedFiles != hashOf(p.next).Short() || v.StagedFiles != hashOf(other).Short() {
		t.Fatalf("hetzner-workbench: %+v", v)
	}
	if hasCaller(p.hz, "coding") {
		t.Fatal("hetzner-workbench applied files that the passkey did not sign")
	}
	if res := p.hz.stage(map[string]string{"all.yaml": p.next}); !res.Applied || res.Version != 1 {
		t.Fatalf("the stage of the signed files: %+v", res)
	}
	if !hasCaller(p.hz, "coding") || p.hz.show().Version.Runs != 1 {
		t.Fatal("the signed files did not apply with their stage")
	}
}

func TestAGatewayThatWasDownAppliesTheKeptSignatureWhenItComesBack(t *testing.T) {
	p := newSignedPair(t)
	p.mac = p.start("macbook-tds-1", "")
	p.mac.stage(map[string]string{"all.yaml": p.next})
	if res := p.approveOnMac(); res.Version != 1 {
		t.Fatalf("Mac: %+v", res)
	}
	// hetzner-workbench staged the change before it stopped, and starts only
	// now: the Mac sends the signature again until it takes it.
	p.hz = p.start("hetzner-workbench", p.next)
	eventually(t, "hetzner-workbench applies the signed policy", func() bool { return p.hz.show().Version.Runs == 1 })
	if !hasCaller(p.hz, "coding") {
		t.Fatal("hetzner-workbench runs version 1 without its change")
	}
}

func TestAKeptSignatureAppliesAtTheStartWhenItsFilesAreStaged(t *testing.T) {
	p := newRunningPair(t)
	p.mac.stage(map[string]string{"all.yaml": p.next})
	p.approveOnMac()
	eventually(t, "hetzner-workbench keeps the signed policy", func() bool { return p.hz.show().Version.Signed == 1 })
	os.MkdirAll(filepath.Join(p.hz.state, "staged"), 0o700)
	os.WriteFile(filepath.Join(p.hz.state, "staged", "all.yaml"), []byte(p.next), 0o600)
	if err := p.hz.srv.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v := p.hz.show().Version; v.Runs != 1 || v.Signed != 0 || !hasCaller(p.hz, "coding") {
		t.Fatalf("after the start: %+v", v)
	}
}

func TestASignedPolicyThatIsNotNewerIsRefused(t *testing.T) {
	p := newRunningPair(t)
	p.mac.stage(map[string]string{"all.yaml": p.next})
	p.hz.stage(map[string]string{"all.yaml": p.next})
	p.approveOnMac()
	eventually(t, "hetzner-workbench applies the signed policy", func() bool { return p.hz.show().Version.Runs == 1 })

	removed := strings.Replace(p.next, "  coding: {kind: agent, session_ttl: 8h, grants: {aws-state: agent}}\n", "", 1)
	larger := strings.Replace(p.next, "Action: s3:GetObject", "Action: [s3:GetObject, s3:PutObject]", 1)
	p.hz.stage(map[string]string{"all.yaml": larger})
	for _, version := range []uint64{0, 1} {
		h := hashOf(larger)
		sp := signedPolicy{Version: version, Hash: h, Assertion: p.sign(policyChallenge(version, h), pageOf("macbook-tds-1"))}
		if err := p.hz.srv.SignedPolicy(p.carried(sp)); err == nil || !strings.Contains(err.Error(), "is not higher than 1") {
			t.Fatalf("version %d: %v", version, err)
		}
	}
	if v := p.hz.show().Version; v.Runs != 1 || v.Signed != 0 {
		t.Fatalf("a refused signature changed the version: %+v", v)
	}
	if res := p.hz.stage(map[string]string{"all.yaml": removed}); !res.Applied || hasCaller(p.hz, "coding") {
		t.Fatalf("a removal did not apply at once: %+v", res)
	}
	if v := p.hz.show().Version; v.Runs != 1 {
		t.Fatalf("a removal moved the version: %+v", v)
	}
}

func TestASignatureFromAPageOutsideTheGatewaysIsRefused(t *testing.T) {
	p := newRunningPair(t)
	p.hz.stage(map[string]string{"all.yaml": p.next})
	h := hashOf(p.next)
	// The page of the Mac comes last: its signature applies version 1.
	for _, c := range []struct{ page, want string }{
		{pageOf("zavod"), "origin"},
		{"https://evil.example", "origin"},
		{pageOf("macbook-tds-1"), ""},
	} {
		page, want := c.page, c.want
		sp := signedPolicy{Version: 1, Hash: h, Assertion: p.sign(policyChallenge(1, h), page)}
		err := p.hz.srv.SignedPolicy(p.carried(sp))
		if want == "" {
			if err != nil {
				t.Fatalf("%s: %v", page, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", page, err)
		}
		if p.hz.show().Version.Signed != 0 || hasCaller(p.hz, "coding") {
			t.Fatalf("%s: the signature was kept", page)
		}
	}
	if !hasCaller(p.hz, "coding") {
		t.Fatal("the signature from the Mac's page did not apply")
	}
}

func TestASignatureOfOneKindCannotApproveTheOtherKind(t *testing.T) {
	p := newRunningPair(t)
	h := hashOf(p.next)
	policySig := p.sign(policyChallenge(1, h), pageOf("macbook-tds-1"))
	s := p.mac.open(p.mac.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	if err := p.mac.srv.Prove(ch.Nonce, policySig); err == nil {
		t.Fatal("a policy signature proved a token issue")
	}
	nonce, _ := base64.RawURLEncoding.DecodeString(ch.Nonce)
	issueSig := p.sign(nonce, pageOf("macbook-tds-1"))
	p.hz.stage(map[string]string{"all.yaml": p.next})
	if err := p.hz.srv.SignedPolicy(p.carried(signedPolicy{Version: 1, Hash: h, Assertion: issueSig})); err == nil {
		t.Fatal("the signature of a token issue approved a policy")
	}
	if hasCaller(p.hz, "coding") {
		t.Fatal("hetzner-workbench applied the change")
	}
}

func TestAProofThatIsNotAPasskeyApprovesTheMacAlone(t *testing.T) {
	p := newSignedPair(t)
	p.before = strings.Replace(p.before, "macbook-tds-1: {key: "+p.macKey.Public().String()+"}", "macbook-tds-1: {key: "+p.macKey.Public().String()+", proofs: [passkey, touch_id]}", 1)
	p.next = p.before + "  coding: {kind: agent, session_ttl: 8h, grants: {aws-state: agent}}\n"
	p.mac = p.start("macbook-tds-1", "", promptProgram(t))
	p.hz = p.start("hetzner-workbench", "")
	if got := p.hz.open(p.hz.owner, "status", nil); len(result[Status](t, got).Proofs) != 1 {
		t.Fatal("the Mac's proofs reached hetzner-workbench")
	}
	m := p.mac.attach(t, p.mac.enrollMac(t))
	p.mac.stage(map[string]string{"all.yaml": p.next})
	p.hz.stage(map[string]string{"all.yaml": p.next})
	s := p.mac.open(p.mac.owner, "policy.approve", nil)
	s.challenge()
	ask := m.next()
	m.send(m.signed(prompt.Proof, ask.Nonce, ask.Text))
	if res := result[StageResult](t, s); !res.Applied || res.Version != 0 {
		t.Fatalf("Mac: %+v", res)
	}
	if v := p.mac.show().Version; v.Runs != 0 || !hasCaller(p.mac, "coding") {
		t.Fatalf("Mac: %+v", v)
	}
	time.Sleep(100 * time.Millisecond)
	if hasCaller(p.hz, "coding") {
		t.Fatal("Touch ID approved hetzner-workbench")
	}
}
