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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/roster"
	"github.com/glebglazov/vakhter/internal/sharedpolicy"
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
  gleb: {kind: human, grants: {aws-admin/tds: 15m}}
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
	p.next = p.before + "  coding: {kind: agent, session_ttl: 8h, grants: {aws-state/agent: free}}\n"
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

// tapOnMac runs policy approve on the Mac and taps the passkey on the Mac's
// page.
func (p *signedPair) tapOnMac() StageResult {
	p.t.Helper()
	s := p.mac.open(p.mac.owner, "policy.approve", nil)
	ch := s.challenge()
	nonce, _ := base64.RawURLEncoding.DecodeString(ch.Nonce)
	if err := p.mac.srv.Prove(ch.Nonce, p.sign(nonce, pageOf("macbook-tds-1"))); err != nil {
		p.t.Fatal(err)
	}
	return result[StageResult](p.t, s)
}

func files(doc string) map[string][]byte { return map[string][]byte{"all.yaml": []byte(doc)} }

func hasCaller(r *rig, name string) bool {
	_, ok := r.show().Running.Caller(name)
	return ok
}

// pairedPair is the two gateways, both on the roster of one iPhone.
type pairedPair struct {
	*signedPair
	phone         *app
	macURL, hzURL string
}

func newPairedPair(t *testing.T, tweak ...func(*Config)) *pairedPair {
	t.Helper()
	p := &pairedPair{signedPair: newSignedPair(t)}
	tweak = append(tweak, func(c *Config) { c.PullWait = 300 * time.Millisecond })
	p.mac, p.macURL = p.startWithApps("macbook-tds-1", tweak...)
	p.hz, p.hzURL = p.startWithApps("hetzner-workbench", tweak...)
	p.phone = newApp(p.signedPair)
	p.phone.sign(p.listed("macbook-tds-1"))
	p.phone.pairWith(p.mac, p.macURL)
	p.phone.sign(p.listed("macbook-tds-1"), p.listed("hetzner-workbench"))
	p.phone.pairWith(p.hz, p.hzURL)
	eventually(t, "the Mac has both gateways", func() bool { return p.mac.srv.rosterNow().Version == 2 })
	return p
}

// version signs a policy version with these files.
func (a *app) version(n uint64, files map[string][]byte, prev ...approval.Signed) approval.Signed {
	b := sharedpolicy.Body{Version: n, Files: policy.HashFiles(files)}
	for _, p := range prev {
		b.Prev = append(b.Prev, p.Hash())
	}
	return a.approve.Sign(approval.KindPolicy, b)
}

// approvePolicy stages doc on the Mac, runs policy approve there, and gives the
// proof with the version that sign makes for the offered files.
func (p *pairedPair) approvePolicy(doc string, sign func(files map[string][]byte) approve.Approval) (StageResult, string) {
	p.t.Helper()
	p.mac.stage(map[string]string{"all.yaml": doc})
	s := p.mac.open(p.mac.owner, "policy.approve", nil)
	ch := s.challenge()
	got := p.phone.pull(p.macURL, p.macKey.Public(), approve.PullRequest{Roster: p.phone.now.Hash()})
	if len(got.Requests) != 1 || got.Requests[0].Nonce != ch.Nonce || got.Requests[0].Policy == nil || got.Policy == nil {
		p.t.Fatalf("the phone got %+v", got)
	}
	a := sign(got.Requests[0].Policy.Files)
	a.Nonce = ch.Nonce
	if ans, _ := p.phone.call(p.macURL, p.macKey.Public(), approve.AppApprove, a); ans.Error != "" {
		s.conn.Close()
		return StageResult{}, ans.Error
	}
	return result[StageResult](p.t, s), ""
}

// first is the policy of the first version: before, with another duration. An
// app signs nothing while no change waits.
func (p *pairedPair) first() string {
	return strings.Replace(p.before, "duration: 1h", "duration: 30m", 1)
}

// mustApprove approves doc as version n after prev, and waits until
// hetzner-workbench runs it.
func (p *pairedPair) mustApprove(n uint64, doc string, prev ...approval.Signed) approval.Signed {
	p.t.Helper()
	var signed approval.Signed
	res, refused := p.approvePolicy(doc, func(files map[string][]byte) approve.Approval {
		signed = p.phone.version(n, files, prev...)
		return approve.Approval{Signed: signed}
	})
	if refused != "" || !res.Applied || res.Version != n {
		p.t.Fatalf("version %d: %q %+v", n, refused, res)
	}
	eventually(p.t, fmt.Sprintf("hetzner-workbench runs version %d", n), func() bool { return p.hz.show().Version.Runs == n })
	return signed
}

func TestOneTouchInAnAppChangesThePolicyOfEachGateway(t *testing.T) {
	p := newPairedPair(t)
	one := p.mustApprove(1, p.next)
	if !hasCaller(p.mac, "coding") || !hasCaller(p.hz, "coding") {
		t.Fatal("a gateway runs version 1 without its change")
	}
	if taken := auditLine(t, p.hz.state, "policy.signed", audit.Reloaded); taken["reason"] != "version 1, files "+policy.HashFiles(files(p.next)).Short()+", from macbook-tds-1" {
		t.Fatalf("audit: %v", auditLines(t, p.hz.state))
	}

	// A change that only removes is signed as well, and until then it waits.
	p.mac.stage(map[string]string{"all.yaml": p.before})
	if !hasCaller(p.mac, "coding") {
		t.Fatal("a removal applied with no approval")
	}
	p.mustApprove(2, p.before, one)
	if hasCaller(p.mac, "coding") || hasCaller(p.hz, "coding") {
		t.Fatal("the removal did not apply on each gateway")
	}

	// The same files as before: the gateway says which version they are from.
	if res := p.mac.stage(map[string]string{"all.yaml": p.next}); res.Earlier != 1 || res.Version != 2 {
		t.Errorf("files of version 1 staged again: %+v", res)
	}
	if res := p.mac.stage(map[string]string{"all.yaml": p.before}); !res.Applied || res.Earlier != 0 {
		t.Errorf("the files that run: %+v", res)
	}
}

func TestAPolicyVersionThatDoesNotFitChangesNothing(t *testing.T) {
	p := newPairedPair(t)
	one := p.mustApprove(1, p.next)
	larger := strings.Replace(p.next, "Action: s3:GetObject", "Action: [s3:GetObject, s3:PutObject]", 1)
	stranger := newApp(p.signedPair)
	for _, c := range []struct {
		name, want string
		sign       func(files map[string][]byte) approve.Approval
	}{
		{"a stranger", "not an approver", func(f map[string][]byte) approve.Approval {
			return approve.Approval{Signed: stranger.version(2, f, one)}
		}},
		{"other files", "files are not those", func(map[string][]byte) approve.Approval {
			return approve.Approval{Signed: p.phone.version(2, files(p.before), one)}
		}},
		{"no version before it", "does not come after", func(f map[string][]byte) approve.Approval {
			return approve.Approval{Signed: p.phone.version(1, f)}
		}},
		{"a jump", "wrong number", func(f map[string][]byte) approve.Approval {
			return approve.Approval{Signed: p.phone.version(3, f, one)}
		}},
		{"the version that runs", "has the policy version already", func(map[string][]byte) approve.Approval {
			return approve.Approval{Signed: one}
		}},
	} {
		if _, got := p.approvePolicy(larger, c.sign); !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// The words of the gateway are not enough: an old app signs only those.
	s := p.mac.open(p.mac.owner, "policy.approve", nil)
	ch := s.challenge()
	ans, _ := p.phone.call(p.macURL, p.macKey.Public(), approve.AppApprove,
		p.phone.approve.Sign(approval.KindRequest, approval.Request{Gateway: p.macKey.Public(), Nonce: ch.Nonce, Text: ch.Text}))
	if !strings.Contains(ans.Error, "install its new version") {
		t.Errorf("a request signature approved a policy: %+v", ans)
	}
	if v := p.mac.show().Version; v.Runs != 1 || p.hz.show().Version.Runs != 1 {
		t.Errorf("the version moved: %+v", v)
	}
}

func TestATapOnTheApprovalPageCountsOnItsOwnGatewayOnly(t *testing.T) {
	p := newRunningPair(t)
	p.mac.stage(map[string]string{"all.yaml": p.next})
	if res := p.tapOnMac(); !res.Applied || res.Version != 0 || !hasCaller(p.mac, "coding") {
		t.Fatalf("Mac: %+v", res)
	}
	time.Sleep(100 * time.Millisecond)
	if hasCaller(p.hz, "coding") {
		t.Fatal("the tap counted on the other gateway")
	}
}

func TestTheNextVersionReplacesWhatRunsOnOneGatewayOnly(t *testing.T) {
	p := newPairedPair(t)
	one := p.mustApprove(1, p.next)
	remove := StageArgs{Files: files(p.before), RemovalsNow: true}
	if res := result[StageResult](t, p.mac.open(p.mac.owner, "policy.stage", remove)); len(res.Removals) == 0 {
		t.Fatalf("Mac: %+v", res)
	}
	v := p.mac.show().Version
	if hasCaller(p.mac, "coding") || v.Runs != 1 || !strings.Contains(strings.Join(v.Local, "\n"), "-  coding:") {
		t.Fatalf("Mac: %+v", v)
	}
	if !hasCaller(p.hz, "coding") {
		t.Fatal("the removal counted on the other gateway")
	}

	// The same files, staged again, wait for the app: they reach the others.
	if res := p.mac.stage(map[string]string{"all.yaml": p.before}); res.Applied {
		t.Fatalf("staged again: %+v", res)
	}
	s := p.mac.open(p.mac.owner, "policy.approve", nil)
	if ch := s.challenge(); !slices.Equal(ch.Accepts, []policy.ProofKind{policy.App}) {
		t.Errorf("a paired gateway accepts %v", ch.Accepts)
	}
	s.conn.Close()
	waitFor(t, func() bool { return len(p.mac.srv.appRequests()) == 0 })

	p.mustApprove(2, strings.Replace(p.next, "duration: 1h", "duration: 2h", 1), one)
	if v := p.mac.show().Version; !hasCaller(p.mac, "coding") || len(v.Local) != 0 {
		t.Fatalf("Mac: %+v", v)
	}
}

func TestAGatewayThatWasOffGetsTheVersionsThatItMissed(t *testing.T) {
	p := newPairedPair(t)
	one := p.mustApprove(1, p.next)
	p.hz.srv.cfg.Party.Origin = "" // it sends nothing now
	third := strings.Replace(p.next, "duration: 1h", "duration: 2h", 1)
	two := p.phone.version(2, files(p.before), one)
	three := p.phone.version(3, files(third), two)

	// The newest version alone does not show what came before.
	send := func(files map[string][]byte, versions ...approval.Signed) error {
		payload, _ := json.Marshal(relayMessage{Kind: signedPolicyKind, From: "macbook-tds-1", To: "hetzner-workbench", Time: time.Now(), Policy: &signedPolicy{versions, files}})
		return p.hz.srv.SignedPolicy(p.macKey.Sign(payload))
	}
	if err := send(files(third), three); !errors.Is(err, sharedpolicy.ErrSplit) {
		t.Fatalf("version 3 with a gap: %v", err)
	}
	if err := send(files(p.before), two, three); err == nil || !strings.Contains(err.Error(), "files are not those") {
		t.Fatalf("version 3 with the files of version 2: %v", err)
	}
	if v := p.hz.show().Version; v.Runs != 1 {
		t.Fatalf("a refused version moved it: %+v", v)
	}
	if err := send(files(third), one, two, three); err != nil {
		t.Fatal(err)
	}
	if v := p.hz.show().Version; v.Runs != 3 {
		t.Fatalf("%+v", v)
	}
	if err := send(files(third), one, two, three); err != nil {
		t.Errorf("the same versions again: %v", err)
	}
	if err := send(files(p.next), one); err != nil {
		t.Errorf("an old version: %v", err)
	}
	if v := p.hz.show().Version; v.Runs != 3 {
		t.Fatalf("an old version moved it back: %+v", v)
	}

	// All of it is there after a start.
	if err := p.hz.srv.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v := p.hz.show().Version; v.Runs != 3 || len(p.hz.srv.shared.Load().chain) != 3 {
		t.Fatalf("after a start: %+v", v)
	}
}

func TestOneVersionRepairsASplitOnEachGateway(t *testing.T) {
	p := newPairedPair(t)
	one := p.mustApprove(1, p.first())
	third := strings.Replace(p.before, "duration: 1h", "duration: 2h", 1)
	left, right := p.phone.version(2, files(p.next), one), p.phone.version(2, files(third), one)
	bring := func(url string, gw gatewaykey.PublicKey, a approve.Approval) string {
		ans, _ := p.phone.call(url, gw, approve.AppApprove, a)
		return ans.Error
	}
	// Neither gateway hears of the other for now.
	p.mu.Lock()
	urls := p.urls
	p.urls = map[string]string{}
	p.mu.Unlock()
	if e := bring(p.macURL, p.macKey.Public(), approve.Approval{Signed: left, Files: files(p.next)}); e != "" {
		t.Fatal(e)
	}
	if e := bring(p.hzURL, p.hzKey.Public(), approve.Approval{Signed: right, Files: files(third)}); e != "" {
		t.Fatal(e)
	}
	if e := bring(p.hzURL, p.hzKey.Public(), approve.Approval{Signed: left, Files: files(p.next)}); !strings.Contains(e, "does not come after") {
		t.Fatalf("the other side of a split: %q", e)
	}
	p.mu.Lock()
	p.urls = urls
	p.mu.Unlock()

	repair := p.phone.version(3, files(p.next), left, right)
	if e := bring(p.macURL, p.macKey.Public(), approve.Approval{Signed: repair, Before: []approval.Signed{left, right}, Files: files(p.next)}); e != "" {
		t.Fatal(e)
	}
	eventually(t, "hetzner-workbench runs version 3", func() bool { return p.hz.show().Version.Runs == 3 })
	if !hasCaller(p.hz, "coding") {
		t.Fatal("hetzner-workbench runs other files")
	}
}

func TestAVersionOfARemovedAppCountsOnlyWhenTheRosterNamesIt(t *testing.T) {
	p := newPairedPair(t)
	one := p.mustApprove(1, p.first())
	two := p.phone.version(2, files(p.next), one)

	// The iPhone is replaced: the new one signs a roster without the old one.
	next := newApp(p.signedPair)
	r := p.phone.now
	r.Version, r.Prev = r.Version+1, []approval.Hash{p.phone.now.Hash()}
	r.Policy = two.Hash()
	r.Approvers = []roster.Approver{{Name: "new iphone", Kind: roster.Phone, Approve: next.approve.Public(), Read: next.read.Public()}}
	if err := p.hz.srv.TakeRoster([]approval.Signed{p.phone.approve.Sign(approval.KindRoster, r)}); err != nil {
		t.Fatal(err)
	}
	late := p.phone.version(3, files(p.before), two)
	bring := func(versions []approval.Signed, f map[string][]byte) error {
		_, _, err := p.hz.srv.takeShared(context.Background(), versions, f)
		return err
	}
	if err := bring([]approval.Signed{two, late}, files(p.before)); err == nil || !strings.Contains(err.Error(), "not an approver") {
		t.Fatalf("a later version of the removed iPhone: %v", err)
	}
	if err := bring([]approval.Signed{two}, files(p.next)); err != nil {
		t.Fatalf("the version that the roster names: %v", err)
	}
	if !hasCaller(p.hz, "coding") {
		t.Fatal("version 2 does not run")
	}
}

// A gateway that was off gets a version that an older vakhter signed. Its files
// are in the form from before ADR 0100, and the signature covers their bytes.
func TestASignedVersionInTheOldFormStillApplies(t *testing.T) {
	p := newPairedPair(t)
	doc := strings.NewReplacer("grants: {aws-state/agent: free}", "grants: {aws-state: agent}").Replace(p.next)
	if doc == p.next {
		t.Fatal("the policy has no grant to write in the old form")
	}
	one := p.phone.version(1, files(doc))
	if _, _, err := p.hz.srv.takeShared(context.Background(), []approval.Signed{one}, files(doc)); err != nil {
		t.Fatal(err)
	}
	if !hasCaller(p.hz, "coding") || p.hz.policyFile(t) != doc {
		t.Fatalf("the approved file:\n%s", p.hz.policyFile(t))
	}
}

// T6: the owner lost each phone, resets the gateway, and pairs a new one.
func TestThePolicyRunsOnAfterAResetAndANewAppTakesItOver(t *testing.T) {
	p := newPairedPair(t)
	one := p.mustApprove(1, p.next)
	phone := newApp(p.signedPair)
	phone.sign(p.listed("macbook-tds-1"))
	result[ResetResult](t, p.mac.open(0, "reset", nil))
	if v := p.mac.show().Version; v.Runs != 1 || !hasCaller(p.mac, "coding") {
		t.Fatalf("the policy did not outlive the reset: %+v", v)
	}
	pair, err := p.mac.srv.startPairing()
	if err != nil {
		t.Fatal(err)
	}
	if status, body := phone.post(p.macURL+"/app/pair", welcome(pair.invite, phone.versions)); status != 200 {
		t.Fatalf("pair: %d %s", status, body)
	}
	if _, err := p.mac.srv.confirmPairing(pair, phone.now.Hash().Digits()); err != nil {
		t.Fatal(err)
	}
	if v := p.mac.show().Version; v.Runs != 1 || !hasCaller(p.mac, "coding") {
		t.Fatalf("the policy did not run on: %+v", v)
	}
	got := phone.pull(p.macURL, p.macKey.Public(), approve.PullRequest{}).Policy
	if got == nil || len(got.Versions) != 1 || !sameFiles(got.Files, files(p.next)) {
		t.Fatalf("the new app cannot show the policy that runs: %+v", got)
	}

	// The lost phone changes nothing any more.
	old := p.phone.version(2, files(p.before), one)
	if _, _, err := p.mac.srv.takeShared(context.Background(), []approval.Signed{old}, files(p.before)); err == nil {
		t.Fatal("the lost phone changed the policy")
	}
	two := phone.version(2, files(p.next), one)
	ans, _ := phone.call(p.macURL, p.macKey.Public(), approve.AppApprove, approve.Approval{Signed: two, Files: got.Files})
	if ans.Error != "" || p.mac.show().Version.Runs != 2 {
		t.Fatalf("the new app does not take the policy over: %+v", ans)
	}
}

func TestAPullEndsWhenThePolicyChanges(t *testing.T) {
	p := newPairedPair(t)
	has := approve.PullRequest{Roster: p.phone.now.Hash()}
	first := p.phone.pull(p.macURL, p.macKey.Public(), has) // an app that never says a tag waits as before
	if first.Policy == nil || len(first.Policy.Versions) != 0 || first.Policy.Tag == "" {
		t.Fatalf("%+v", first.Policy)
	}
	has.Policy = first.Policy.Tag
	if again := p.phone.pull(p.macURL, p.macKey.Public(), has); again.Policy != nil {
		t.Fatalf("the same policy again: %+v", again.Policy)
	}
	p.mustApprove(1, p.next)
	start := time.Now()
	got := p.phone.pull(p.macURL, p.macKey.Public(), has)
	if got.Policy == nil || got.Policy.Runs != 1 || len(got.Policy.Versions) != 1 || !sameFiles(got.Policy.Files, files(p.next)) || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("%+v after %s", got.Policy, time.Since(start))
	}
}
