package control

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

const baseTools = `
tools:
  github:
    hosts: [api.github.com]
    header: Authorization
    secrets:
      agent: op://Gateway/github-agent/token
      you: op://Gateway/github-you/token
`

const baseCallers = `
callers:
  gleb:
    kind: human
    grants: {github/you: free}
  coding:
    kind: agent
    session_ttl: 12h
    grants: {github/agent: free}
`

const basePolicy = baseTools + baseCallers

// phoneIP is the tailnet address that the rig's passkey was enrolled from.
var phoneIP = netip.MustParseAddr("100.64.0.7")

var party = proof.Party{ID: "mac.test.ts.net", Origin: "https://mac.test.ts.net:7843"}

// rig is a gateway on a real socket in a temp folder, with a passkey
// enrolled and a phone that can sign.
type rig struct {
	t      *testing.T
	state  string
	public string
	sock   string
	srv    *Server
	who    atomic.Int64 // the uid that the next connection comes from
	owner  int
	phone  authenticator
	count  uint32
}

type authenticator struct {
	priv *ecdsa.PrivateKey
	id   []byte
}

func newRig(t *testing.T, files map[string]string, tweak ...func(*Config)) *rig {
	t.Helper()
	dir, err := os.MkdirTemp("", "vk") // short: sun_path holds 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	r := &rig{t: t, state: filepath.Join(dir, "state"), public: filepath.Join(dir, "public"), sock: filepath.Join(dir, "s"), owner: 501}
	os.MkdirAll(filepath.Join(r.state, "policy.d"), 0o700)
	os.MkdirAll(r.public, 0o755)
	os.WriteFile(filepath.Join(r.state, "owner"), []byte("501\n"), 0o600)
	for name, body := range files {
		os.WriteFile(filepath.Join(r.state, "policy.d", name), []byte(body), 0o600)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r.phone = authenticator{priv: priv, id: []byte("phone-credential")}
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err := proof.OpenKeys(filepath.Join(r.state, "proof-keys.json")).Add(proof.Key{ID: r.phone.id, PublicKey: spki, Name: "phone", Added: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := proof.OpenApprovers(filepath.Join(r.state, "approvers.json")).Add(proof.Approver{Name: "phone", From: phoneIP, Added: time.Now()}); err != nil {
		t.Fatal(err)
	}

	log, err := audit.Open(filepath.Join(r.state, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	gw := &proxy.Gateway{Callers: callers.Open(filepath.Join(r.state, "tokens.json")), Audit: log}
	r.who.Store(int64(r.owner))
	cfg := Config{
		State: r.state, Public: r.public, Socket: r.sock, Gateway: gw, Audit: log, Party: party,
		Resolve: func(_ context.Context, at secrets.Location) (string, error) {
			return "s3cr3t-" + string(at.Reference), nil
		},
		Peer:      func(*net.UnixConn) (Peer, error) { return Peer{UID: int(r.who.Load()), PID: 4242}, nil },
		ProofWait: 300 * time.Millisecond, AskWait: 300 * time.Millisecond, PolicyWait: 300 * time.Millisecond, EnrollWait: 2 * time.Second,
	}
	for _, f := range tweak {
		f(&cfg)
	}
	r.srv, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := r.srv.Load(ctx); err != nil {
		t.Fatal(err)
	}
	ln, err := r.srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.srv.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return r
}

func (r *rig) policyFile(t *testing.T) string {
	data, err := os.ReadFile(filepath.Join(r.state, "policy.d", "all.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func defaultFiles() map[string]string { return map[string]string{"all.yaml": basePolicy} }

// session is one connection that the test drives by hand.
type session struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
}

// open connects as uid and sends one request.
func (r *rig) open(uid int, op string, args any) *session {
	r.t.Helper()
	r.who.Store(int64(uid))
	conn, err := net.Dial("unix", r.sock)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { conn.Close() })
	body, _ := json.Marshal(args)
	if args == nil {
		body = nil
	}
	// The server answers a refused peer before it reads the request and
	// closes, so this write can fail while the reply is already there to read.
	json.NewEncoder(conn).Encode(Request{Op: op, Args: body})
	return &session{t: r.t, conn: conn, br: bufio.NewReader(conn)}
}

func (s *session) next() Reply {
	s.t.Helper()
	s.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var rep Reply
	line, err := s.br.ReadBytes('\n')
	if err != nil {
		s.t.Fatalf("no reply: %v", err)
	}
	if err := json.Unmarshal(line, &rep); err != nil {
		s.t.Fatal(err)
	}
	return rep
}

func (s *session) challenge() Challenge {
	s.t.Helper()
	rep := s.next()
	if rep.Challenge == nil {
		s.t.Fatalf("want a challenge, got %+v", rep)
	}
	return *rep.Challenge
}

// result reads the reply that must be a result and decodes it.
func result[T any](t *testing.T, s *session) T {
	t.Helper()
	rep := s.next()
	var out T
	if rep.Error != "" || rep.Challenge != nil {
		t.Fatalf("want a result, got %+v", rep)
	}
	if err := json.Unmarshal(rep.Result, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (s *session) errorText() string {
	s.t.Helper()
	rep := s.next()
	if rep.Error == "" {
		s.t.Fatalf("want an error, got %+v", rep)
	}
	return rep.Error
}

// assertion is what the phone posts for a nonce.
func (r *rig) assertion(nonce string) proof.Assertion {
	r.t.Helper()
	challenge, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.phone.assert(r.t, challenge, atomic.AddUint32(&r.count, 1))
}

func (a authenticator) assert(t *testing.T, challenge []byte, count uint32) proof.Assertion {
	t.Helper()
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": party.Origin})
	rp := sha256.Sum256([]byte(party.ID))
	ad := append(append(rp[:], 0x05), binary.BigEndian.AppendUint32(nil, count)...)
	ch := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return proof.Assertion{ID: a.id, ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig}
}

func (r *rig) waitPendingEmpty() {
	r.t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if len(r.srv.Pending()) == 0 {
			return
		}
	}
	r.t.Fatal("the pending operation was not dropped")
}

func (r *rig) tokens() []TokenInfo {
	r.t.Helper()
	s := r.open(r.owner, "token.list", nil)
	return result[[]TokenInfo](r.t, s)
}

// removeNow stages files and applies what they remove on this gateway.
func (r *rig) removeNow(files map[string]string) StageResult {
	r.t.Helper()
	args := StageArgs{Files: map[string][]byte{}, RemovalsNow: true}
	for name, content := range files {
		args.Files[name] = []byte(content)
	}
	return result[StageResult](r.t, r.open(r.owner, "policy.stage", args))
}

func (r *rig) stage(files map[string]string) StageResult {
	r.t.Helper()
	in := map[string][]byte{}
	for k, v := range files {
		in[k] = []byte(v)
	}
	return result[StageResult](r.t, r.open(r.owner, "policy.stage", StageArgs{Files: in}))
}

func (r *rig) show() PolicyShow {
	return result[PolicyShow](r.t, r.open(r.owner, "policy.show", nil))
}

func TestAnotherUIDIsRefusedEveryOperation(t *testing.T) {
	r := newRig(t, defaultFiles())
	for op := range ops {
		s := r.open(r.owner+1, op, nil)
		if got := s.errorText(); got != "refused" {
			t.Errorf("%s: %q", op, got)
		}
	}
	if len(r.tokens()) != 0 {
		t.Fatal("a refused request changed something")
	}
	if got := auditLines(t, r.state); len(got) != len(ops)+1 || got[0]["outcome"] != "refused" || got[0]["peer"].(map[string]any)["uid"] != float64(r.owner+1) {
		t.Fatalf("audit %v", got)
	}
}

func TestOwnerAndRootAreAnswered(t *testing.T) {
	r := newRig(t, defaultFiles())
	for _, uid := range []int{r.owner, 0} {
		st := result[Status](t, r.open(uid, "status", nil))
		if !st.ApprovePage || st.Passkeys != 1 || len(st.Proofs) != 1 || st.Proofs[0] != policy.Passkey {
			t.Errorf("uid %d: %+v", uid, st)
		}
	}
}

func TestOnlyRootMaySetASource(t *testing.T) {
	r := newRig(t, defaultFiles())
	if got := r.open(r.owner, "source.set", map[string]string{"name": "work"}).errorText(); !strings.Contains(got, "root") {
		t.Errorf("%q", got)
	}
	zero := "ops_service_account_token_value"
	res := result[map[string][]string](t, r.open(0, "source.set", SourceSetArgs{Name: "work", Zero: []byte(zero)}))
	if len(res["not_loaded"]) != 0 {
		t.Fatalf("%v", res)
	}
	path := filepath.Join(r.state, "secret-zeros", "work")
	if data, _ := os.ReadFile(path); string(data) != zero {
		t.Fatalf("zero file: %q", data)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	for _, l := range auditLines(t, r.state) {
		if b, _ := json.Marshal(l); strings.Contains(string(b), zero) {
			t.Fatalf("the secret zero is in the audit log: %s", b)
		}
	}
}

// A proved operation, with its effect and what shows that it did not happen.
type provedOp struct {
	name   string
	op     string
	args   any
	uid    func(r *rig) int
	before func(t *testing.T, r *rig)
	undone func(t *testing.T, r *rig) bool
}

func ownerUID(r *rig) int { return r.owner }

// importable is the export line of a passkey that no rig has.
var importable = func() ExportedKey {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	b64 := base64.RawURLEncoding.EncodeToString
	return ExportedKey{Name: "ipad", ID: b64([]byte("ipad-credential")), PublicKey: b64(spki), RPID: party.ID}
}()

func provedOps() []provedOp {
	withStaged := func(t *testing.T, r *rig) {
		r.stage(map[string]string{"all.yaml": strings.Replace(basePolicy, "grants: {github/agent: free}", "grants: {github/agent: free, github/you: free}", 1)})
	}
	return []provedOp{
		{name: "token.issue for a human", op: "token.issue", args: IssueArgs{As: "gleb"}, uid: ownerUID,
			undone: func(t *testing.T, r *rig) bool { return len(r.tokens()) == 0 }},
		{name: "policy.approve", op: "policy.approve", uid: ownerUID, before: withStaged,
			undone: func(t *testing.T, r *rig) bool { return r.policyFile(t) == basePolicy }},
		{name: "policy.approve that makes a new gateway CA", op: "policy.approve", uid: ownerUID,
			before: func(t *testing.T, r *rig) { r.stage(map[string]string{"all.yaml": newHostPolicy}) },
			undone: func(t *testing.T, r *rig) bool {
				_, err := os.Stat(filepath.Join(r.state, "old-ca"))
				return r.policyFile(t) == basePolicy && os.IsNotExist(err)
			}},
		{name: "approval.test", op: "approval.test", uid: ownerUID, undone: func(*testing.T, *rig) bool { return true }},
		{name: "ca.renew", op: "ca.renew", uid: ownerUID,
			undone: func(t *testing.T, r *rig) bool {
				_, err := os.Stat(filepath.Join(r.state, "old-ca"))
				return os.IsNotExist(err)
			}},
		{name: "proof.remove", op: "proof.remove", args: RemoveArgs{Ref: "phone"}, uid: ownerUID,
			undone: func(t *testing.T, r *rig) bool {
				return len(result[[]PasskeyInfo](t, r.open(r.owner, "proof.list", nil))) == 1
			}},
		{name: "proof.enroll with a passkey enrolled", op: "proof.enroll", uid: func(*rig) int { return 0 },
			undone: func(t *testing.T, r *rig) bool { return len(r.srv.enrolls) == 0 }},
		{name: "device.add with an approver device", op: "device.add", args: DeviceArgs{Name: "ipad"}, uid: func(*rig) int { return 0 },
			undone: func(t *testing.T, r *rig) bool { return len(r.srv.links) == 0 }},
		{name: "device.remove", op: "device.remove", args: DeviceArgs{Name: "phone"}, uid: ownerUID,
			undone: func(t *testing.T, r *rig) bool { return r.srv.MayApprove(phoneIP) }},
		{name: "proof.import with a passkey enrolled", op: "proof.import", uid: func(*rig) int { return 0 },
			args: ImportArgs{Keys: []ExportedKey{importable}},
			undone: func(t *testing.T, r *rig) bool {
				return len(result[[]PasskeyInfo](t, r.open(r.owner, "proof.list", nil))) == 1
			}},
	}
}

func TestEachProvedOperationIsRefusedWithNoProof(t *testing.T) {
	for _, tc := range provedOps() {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, defaultFiles())
			if tc.before != nil {
				tc.before(t, r)
			}
			s := r.open(tc.uid(r), tc.op, tc.args)
			ch := s.challenge()
			if ch.Text == "" || ch.Nonce == "" || ch.Link != party.Origin+"/op/"+ch.Nonce || len(ch.Accepts) != 1 || ch.Accepts[0] != policy.Passkey {
				t.Fatalf("challenge %+v", ch)
			}
			if got := s.errorText(); !strings.Contains(got, "no proof came in time") {
				t.Fatalf("error %q", got)
			}
			if !tc.undone(t, r) {
				t.Fatal("the operation ran with no proof")
			}
			// A proof that comes after the expiry finds nothing to prove.
			if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err == nil {
				t.Fatal("a proof after the expiry was accepted")
			}
			if !tc.undone(t, r) {
				t.Fatal("the operation ran after an expired proof")
			}
		})
	}
}

func TestAPasskeyProofRunsTheOperationOnItsOwnConnectionOnly(t *testing.T) {
	r := newRig(t, defaultFiles())
	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	if p := r.srv.Pending(); len(p) != 1 || p[0].Nonce != ch.Nonce || !strings.Contains(p[0].Text, "gleb") {
		t.Fatalf("pending %+v", p)
	}
	other := r.open(r.owner, "token.list", nil) // another connection sees no token
	if got := result[[]TokenInfo](t, other); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	res := result[IssueResult](t, s)
	if !strings.HasPrefix(res.Token, "vkt_") {
		t.Fatalf("%+v", res)
	}
	toks := r.tokens()
	if len(toks) != 1 || toks[0].Name != "gleb" || toks[0].ID != callers.TokenID(res.Token) {
		t.Fatalf("%+v", toks)
	}
	for _, l := range auditLines(t, r.state) {
		if b, _ := json.Marshal(l); strings.Contains(string(b), res.Token) {
			t.Fatalf("the token is in the audit log: %s", b)
		}
	}
}

func TestATestRequestTakesTheWayOfARealOneAndChangesNothing(t *testing.T) {
	r := newRig(t, defaultFiles())
	s := r.open(r.owner, "approval.test", nil)
	ch := s.challenge()
	if first, _, _ := strings.Cut(ch.Text, "\n"); !strings.Contains(first, "Test") || !strings.Contains(ch.Text, "Asked-by: ") {
		t.Errorf("the owner reads %q", ch.Text)
	}
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	if res := result[ApprovalTestResult](t, s); res.By != "passkey phone" {
		t.Errorf("approved by %q", res.By)
	}
	if past := r.srv.pastAnswer().Past; len(past) != 1 || past[0].By != "passkey phone" {
		t.Errorf("the history has %+v", past)
	}
	if len(r.tokens()) != 0 || r.policyFile(t) != basePolicy {
		t.Error("a test request changed something")
	}
}

func TestANonceIsProvenOnce(t *testing.T) {
	r := newRig(t, defaultFiles())
	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	first := r.assertion(ch.Nonce)
	if err := r.srv.Prove(ch.Nonce, first); err != nil {
		t.Fatal(err)
	}
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err == nil {
		t.Fatal("a nonce was proven twice")
	}
	if err := r.srv.Prove(ch.Nonce, first); err == nil {
		t.Fatal("a replayed assertion was accepted")
	}
	result[IssueResult](t, s)
	if n := len(r.tokens()); n != 1 {
		t.Fatalf("%d tokens", n)
	}
}

func TestAnAssertionForAnotherNonceProvesNothing(t *testing.T) {
	r := newRig(t, defaultFiles())
	a := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	b := r.open(r.owner, "proof.remove", RemoveArgs{Ref: "phone"})
	chA, chB := a.challenge(), b.challenge()
	if err := r.srv.Prove(chA.Nonce, r.assertion(chB.Nonce)); err == nil {
		t.Fatal("an assertion for another nonce proved an operation")
	}
	if err := r.srv.Prove(chB.Nonce, r.assertion(chA.Nonce)); err == nil {
		t.Fatal("an assertion for another nonce proved an operation")
	}
	a.errorText()
	b.errorText()
	if len(r.tokens()) != 0 {
		t.Fatal("an operation ran")
	}
}

func TestAClientThatLeavesBeforeTheProofCancelsTheOperation(t *testing.T) {
	r := newRig(t, defaultFiles())
	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	s.conn.Close()
	r.waitPendingEmpty()
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err == nil {
		t.Fatal("a cancelled operation was proven")
	}
	if len(r.tokens()) != 0 {
		t.Fatal("a cancelled operation ran")
	}
	var found bool
	for deadline := time.Now().Add(3 * time.Second); !found && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		for _, l := range auditLines(t, r.state) {
			found = found || l["outcome"] == "cancelled"
		}
	}
	if !found {
		t.Fatal("no cancelled entry in the audit log")
	}
}

func TestAnAgentTokenNeedsNoProofAndARevokeNeedsNone(t *testing.T) {
	r := newRig(t, defaultFiles())
	before := time.Now()
	res := result[IssueResult](t, r.open(r.owner, "token.issue", IssueArgs{As: "coding"}))
	if !strings.HasPrefix(res.Token, "vkt_") || res.Expires.Sub(before) < 12*time.Hour-time.Minute || res.Expires.Sub(before) > 12*time.Hour+time.Minute {
		t.Fatalf("%+v", res)
	}
	if got := r.open(r.owner, "token.issue", IssueArgs{As: "coding", TTL: 13 * time.Hour}).errorText(); !strings.Contains(got, "session_ttl") {
		t.Fatalf("%q", got)
	}
	if got := r.open(r.owner, "token.issue", IssueArgs{As: "nobody"}).errorText(); !strings.Contains(got, "no caller") {
		t.Fatalf("%q", got)
	}
	revoked := result[[]TokenInfo](t, r.open(r.owner, "token.revoke", RevokeArgs{As: "coding"}))
	if len(revoked) != 1 || len(r.tokens()) != 0 {
		t.Fatalf("%v", revoked)
	}
	if got := r.open(r.owner, "token.revoke", RevokeArgs{As: "coding"}).errorText(); !strings.Contains(got, "no token") {
		t.Fatalf("%q", got)
	}
}

func TestStageAppliesARemovalAtOnceOnlyWhenTheOwnerAsks(t *testing.T) {
	r := newRig(t, defaultFiles())
	next := strings.Replace(basePolicy, "    grants: {github/you: free}\n", "    grants: {github/you: free}\n  guest:\n    kind: human\n    grants: {github/you: free}\n", 1)
	if res := r.stage(map[string]string{"all.yaml": next}); res.Applied || len(res.Additions) == 0 {
		t.Fatalf("%+v", res)
	}
	// Now remove gleb's grant and the new caller: the removal waits like an addition.
	removed := strings.Replace(basePolicy, "    grants: {github/you: free}\n", "    grants: {}\n", 1)
	if res := r.stage(map[string]string{"all.yaml": removed}); res.Applied || !hasLines(res.Additions, "-      github/you: free") || r.policyFile(t) != basePolicy {
		t.Fatalf("%+v", res)
	}
	res := r.removeNow(map[string]string{"all.yaml": removed})
	if !res.Applied || !hasLines(res.Removals, "-    grants:", "-      github/you: free") || hasPlus(res.Removals) {
		t.Fatalf("%+v", res)
	}
	if r.policyFile(t) != removed {
		t.Fatal("the approved folder does not hold the removal")
	}
	got := r.show().Running
	gleb, _ := got.Caller("gleb")
	if len(gleb.Grants) != 0 {
		t.Fatalf("the grant still runs: %+v", gleb.Grants)
	}
}

func TestStageHoldsBackEachAdditionAndRemovalsNowAppliesTheRemovalsAmongThem(t *testing.T) {
	additions := map[string]string{
		"a grant":     strings.Replace(basePolicy, "grants: {github/agent: free}", "grants: {github/agent: free, github/you: free}", 1),
		"a host":      strings.Replace(basePolicy, "hosts: [api.github.com]", "hosts: [api.github.com, uploads.github.com]", 1),
		"a reference": strings.Replace(basePolicy, "agent: op://Gateway/github-agent/token", "agent: op://Gateway/github-you/token", 1),
	}
	for name, next := range additions {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, defaultFiles())
			res := r.stage(map[string]string{"all.yaml": next})
			if res.Applied || len(res.Additions) == 0 {
				t.Fatalf("%+v", res)
			}
			if r.policyFile(t) != basePolicy {
				t.Fatal("an addition reached the approved folder")
			}
			show := r.show()
			if !policy.Equal(show.Running, mustLoad(t, basePolicy)) || len(show.Waiting) == 0 {
				t.Fatalf("running %+v waiting %v", show.Running, show.Waiting)
			}
		})
	}
	t.Run("with a removal in the same stage", func(t *testing.T) {
		r := newRig(t, defaultFiles())
		next := strings.Replace(basePolicy, "grants: {github/you: free}", "grants: {}", 1)
		next = strings.Replace(next, "grants: {github/agent: free}", "grants: {github/agent: free, github/you: free}", 1)
		res := r.removeNow(map[string]string{"all.yaml": next})
		if res.Applied || !hasLines(res.Removals, "-      github/you: free") || hasPlus(res.Removals) || !hasLines(res.Additions, "+      github/you: free") {
			t.Fatalf("%+v", res)
		}
		gleb, _ := r.show().Running.Caller("gleb")
		coding, _ := r.show().Running.Caller("coding")
		if len(gleb.Grants) != 0 || len(coding.SecretNames("github")) != 1 {
			t.Fatalf("gleb %+v coding %+v", gleb.Grants, coding.Grants)
		}
	})
}

func mustLoad(t *testing.T, body string) policy.Policy {
	t.Helper()
	p, err := policy.LoadFiles(map[string][]byte{"all.yaml": []byte(body)})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStageRefusesAnInvalidPolicyAndPathsOutsideTheFolder(t *testing.T) {
	r := newRig(t, defaultFiles())
	for name, files := range map[string]map[string][]byte{
		"bad yaml":            {"all.yaml": []byte("tools: [")},
		"no files":            {"all.txt": []byte(basePolicy)},
		"a grant for nothing": {"all.yaml": []byte(strings.Replace(basePolicy, "github/you", "github/nobody", 1))},
		"outside":             {"../all.yaml": []byte(basePolicy)},
		"absolute":            {"/etc/all.yaml": []byte(basePolicy)},
	} {
		got := r.open(r.owner, "policy.stage", StageArgs{Files: files}).errorText()
		if got == "" {
			t.Errorf("%s: no error", name)
		}
	}
	if r.policyFile(t) != basePolicy || len(r.show().Waiting) != 0 {
		t.Fatal("a refused stage changed the policy")
	}
}

func TestASecondStageReplacesTheWaitingAdditions(t *testing.T) {
	r := newRig(t, defaultFiles())
	first := strings.Replace(basePolicy, "grants: {github/agent: free}", "grants: {github/agent: free, github/you: free}", 1)
	second := strings.Replace(basePolicy, "hosts: [api.github.com]", "hosts: [api.github.com, uploads.github.com]", 1)
	r.stage(map[string]string{"all.yaml": first})
	res := r.stage(map[string]string{"all.yaml": second})
	if !slices.Equal(plusLines(res.Additions), []string{"+      - uploads.github.com"}) {
		t.Fatalf("%+v", res)
	}
	if w := r.show().Waiting; !slices.Equal(plusLines(w), []string{"+      - uploads.github.com"}) {
		t.Fatalf("%v", w)
	}
	// Staging the approved policy again clears what waits.
	if res := r.stage(map[string]string{"all.yaml": basePolicy}); !res.Applied {
		t.Fatalf("%+v", res)
	}
	if len(r.show().Waiting) != 0 {
		t.Fatal("an addition still waits")
	}
	if _, err := os.Stat(filepath.Join(r.state, "staged")); !os.IsNotExist(err) {
		t.Fatalf("staged folder stays: %v", err)
	}
}

func TestApproveAppliesTheBytesReadAtPrepare(t *testing.T) {
	r := newRig(t, defaultFiles())
	first := strings.Replace(basePolicy, "grants: {github/agent: free}", "grants: {github/agent: free, github/you: free}", 1)
	second := strings.Replace(first, "session_ttl: 12h", "session_ttl: 24h", 1)
	r.stage(map[string]string{"all.yaml": first})
	s := r.open(r.owner, "policy.approve", nil)
	ch := s.challenge()
	if !strings.Contains(ch.Text, "       github/agent: free\n+      github/you: free\n") {
		t.Fatalf("the text does not list the addition: %q", ch.Text)
	}
	// The staged folder changes after the prepare step.
	r.stage(map[string]string{"all.yaml": second})
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	res := result[StageResult](t, s)
	if r.policyFile(t) != first {
		t.Fatalf("the approved folder holds %q", r.policyFile(t))
	}
	coding, _ := r.show().Running.Caller("coding")
	if len(coding.SecretNames("github")) != 2 {
		t.Fatalf("the approved grant does not run: %+v (%+v)", coding.Grants, res)
	}
	// What was staged later waits, as it did before.
	if res.Applied || !hasLines(r.show().Waiting, "-    session_ttl: 12h", "+    session_ttl: 24h") {
		t.Fatalf("%+v %v", res, r.show().Waiting)
	}
}

func TestApproveWithNothingStagedIsRefused(t *testing.T) {
	r := newRig(t, defaultFiles())
	if got := r.open(r.owner, "policy.approve", nil).errorText(); !strings.Contains(got, "no policy change") {
		t.Fatalf("%q", got)
	}
}

func TestEnrollingWithRootWhenNoPasskeyIsEnrolled(t *testing.T) {
	r := newRig(t, defaultFiles())
	os.Remove(filepath.Join(r.state, "proof-keys.json"))
	os.Remove(filepath.Join(r.state, "approvers.json"))
	s := r.open(0, "proof.enroll", EnrollArgs{Name: "iphone"})
	ch := s.challenge() // the link of the registration, not a proof challenge
	if ch.Nonce != "" || !strings.HasPrefix(ch.Link, party.Origin+"/enroll/") {
		t.Fatalf("%+v", ch)
	}
	id := strings.TrimPrefix(ch.Link, party.Origin+"/enroll/")
	e, ok := r.srv.Enrollment(id)
	if !ok || len(e.Challenge) == 0 || len(e.Exclude) != 0 {
		t.Fatalf("%+v %v", e, ok)
	}
	if err := r.srv.Enroll(id, phoneIP, proof.Registration{}); err == nil {
		t.Fatal("an empty registration was accepted")
	}
	if err := r.srv.Enroll(id, phoneIP, r.registration(e.Challenge)); err != nil {
		t.Fatal(err)
	}
	res := result[EnrollResult](t, s)
	if res.Name != "iphone" || res.From != phoneIP.String() || res.Confirm == "" {
		t.Fatalf("%+v", res)
	}
	if list := result[[]PasskeyInfo](t, r.open(r.owner, "proof.list", nil)); len(list) != 0 {
		t.Fatalf("a passkey counts before it is confirmed: %+v", list)
	}
	if r.srv.MayApprove(phoneIP) {
		t.Fatal("an address may approve before its passkey is confirmed")
	}
	if err := r.srv.Enroll(id, phoneIP, r.registration(e.Challenge)); err == nil {
		t.Fatal("a registration finished twice")
	}
	// Root alone still enrolls: no passkey can approve yet.
	if ch := r.open(0, "proof.enroll", nil).challenge(); ch.Nonce != "" {
		t.Fatalf("%+v", ch)
	}

	// Only the uid that enrolled, or root, confirms. A stranger's token is no use.
	if got := r.open(r.owner, "proof.confirm", ConfirmArgs{Confirm: res.Confirm}).errorText(); !strings.Contains(got, "must confirm") {
		t.Fatalf("%q", got)
	}
	if got := r.open(0, "proof.confirm", ConfirmArgs{Confirm: "nope"}).errorText(); !strings.Contains(got, "no registration waits") {
		t.Fatalf("%q", got)
	}
	if got := result[ConfirmResult](t, r.open(0, "proof.confirm", ConfirmArgs{Confirm: res.Confirm})); got.Passkey != "iphone" || got.Device != "iphone" || got.From != phoneIP.String() {
		t.Fatalf("%+v", got)
	}
	if list := result[[]PasskeyInfo](t, r.open(r.owner, "proof.list", nil)); len(list) != 1 {
		t.Fatalf("%+v", list)
	}
	if !r.srv.MayApprove(phoneIP) || r.srv.MayApprove(netip.MustParseAddr("100.64.0.8")) {
		t.Fatal("the address of the confirmed passkey, and no other, may approve")
	}
	if got := r.open(0, "proof.confirm", ConfirmArgs{Confirm: res.Confirm}).errorText(); !strings.Contains(got, "no registration waits") {
		t.Fatalf("a confirmation worked twice: %q", got)
	}
	// A second passkey needs a proof, and root alone is not enough any more.
	if ch := r.open(0, "proof.enroll", nil).challenge(); ch.Nonce == "" {
		t.Fatalf("%+v", ch)
	}
}

func TestARegistrationNobodyConfirmsExpiresWithTheEnrollment(t *testing.T) {
	var now atomic.Int64
	now.Store(time.Now().UnixNano())
	clock := func() time.Time { return time.Unix(0, now.Load()) }
	r := newRig(t, defaultFiles(), func(c *Config) { c.Now = clock })
	os.Remove(filepath.Join(r.state, "proof-keys.json"))
	os.Remove(filepath.Join(r.state, "approvers.json"))
	s := r.open(0, "proof.enroll", EnrollArgs{Name: "iphone"})
	id := strings.TrimPrefix(s.challenge().Link, party.Origin+"/enroll/")
	e, _ := r.srv.Enrollment(id)
	if err := r.srv.Enroll(id, phoneIP, r.registration(e.Challenge)); err != nil {
		t.Fatal(err)
	}
	res := result[EnrollResult](t, s)
	now.Add(int64(3 * time.Second)) // the rig's enrollment lasts 2 s
	if got := r.open(0, "proof.confirm", ConfirmArgs{Confirm: res.Confirm}).errorText(); !strings.Contains(got, "expired") {
		t.Fatalf("%q", got)
	}
	if list := result[[]PasskeyInfo](t, r.open(r.owner, "proof.list", nil)); len(list) != 0 {
		t.Fatalf("%+v", list)
	}
}

func (r *rig) registration(challenge []byte) proof.Registration {
	r.t.Helper()
	spki, _ := x509.MarshalPKIXPublicKey(&r.phone.priv.PublicKey)
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": party.Origin})
	rp := sha256.Sum256([]byte(party.ID))
	attested := append(make([]byte, 16), binary.BigEndian.AppendUint16(nil, uint16(len(r.phone.id)))...)
	attested = append(append(attested, r.phone.id...), 0xa5, 0x01, 0x02)
	ad := append(append(rp[:], 0x45), binary.BigEndian.AppendUint32(nil, 0)...)
	return proof.Registration{ID: r.phone.id, ClientDataJSON: cd, AuthenticatorData: append(ad, attested...), PublicKey: spki, Algorithm: -7}
}

func TestAProofOperationFailsAtOnceWhenNoProofCanHappen(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.Party = proof.Party{} }) // the approval page does not run
	if got := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"}).errorText(); !strings.Contains(got, "approval page does not run") {
		t.Fatalf("%q", got)
	}
	if got := r.open(0, "proof.enroll", nil).errorText(); !strings.Contains(got, "approval page does not run") {
		t.Fatalf("%q", got)
	}
}

func TestAStaleSocketFileIsRemovedAndAnotherFileIsNot(t *testing.T) {
	r := newRig(t, defaultFiles())
	dir := filepath.Dir(r.sock)
	listen := func(path string) (*net.UnixListener, error) {
		cfg := r.srv.cfg
		cfg.Socket = path
		srv, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return srv.Listen()
	}
	stale := filepath.Join(dir, "stale")
	old, _ := net.Listen("unix", stale)
	old.(*net.UnixListener).SetUnlinkOnClose(false)
	old.Close() // leaves the socket file, as a crash does
	if _, err := os.Stat(stale); err != nil {
		t.Fatal(err)
	}
	ln, err := listen(stale)
	if err != nil {
		t.Fatalf("a stale socket blocks the start: %v", err)
	}
	defer ln.Close()
	if fi, _ := os.Stat(stale); fi.Mode().Perm() != 0o666 {
		t.Fatalf("mode %v", fi.Mode())
	}
	plain := filepath.Join(dir, "plain")
	os.WriteFile(plain, []byte("x"), 0o600)
	if _, err := listen(plain); err == nil {
		t.Fatal("a regular file was removed")
	}
}

func TestAuditRecordsPeerAndOpButNoArguments(t *testing.T) {
	r := newRig(t, defaultFiles())
	secret := "do-not-log-this-zero"
	result[map[string][]string](t, r.open(0, "source.set", SourceSetArgs{Name: "work", Zero: []byte(secret)}))
	lines := result[[]json.RawMessage](t, r.open(r.owner, "audit.read", AuditArgs{Last: 5}))
	var found bool
	for _, l := range lines {
		if strings.Contains(string(l), `"op":"source.set"`) && strings.Contains(string(l), `"uid":0`) && strings.Contains(string(l), `"pid":4242`) {
			found = true
		}
		if strings.Contains(string(l), secret) {
			t.Fatalf("argument value in the audit log: %s", l)
		}
	}
	if !found {
		t.Fatalf("no source.set entry in %s", lines)
	}
}

func auditLines(t *testing.T, state string) []map[string]any {
	t.Helper()
	f, err := os.Open(filepath.Join(state, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

// auditLine waits for the newest line of op with outcome. A job with no caller,
// such as a policy from another gateway, writes its line after its work shows.
func auditLine(t *testing.T, state, op string, outcome audit.Outcome) map[string]any {
	t.Helper()
	var found map[string]any
	eventually(t, "an audit line of "+op+" with "+string(outcome), func() bool {
		for _, l := range auditLines(t, state) {
			if l["op"] == op && l["outcome"] == string(outcome) {
				found = l
			}
		}
		return found != nil
	})
	return found
}

func TestASecretThatDoesNotLoadLeavesTheGatewayUpAndSourceSetRetriesIt(t *testing.T) {
	r := newRig(t, defaultFiles())
	var fail atomic.Bool
	fail.Store(true)
	r.srv.cfg.Resolve = func(_ context.Context, at secrets.Location) (string, error) {
		if fail.Load() {
			return "", os.ErrNotExist
		}
		return "v", nil
	}
	// A new reference needs a new load, which fails.
	next := strings.Replace(basePolicy, "agent: op://Gateway/github-agent/token", "agent: op://Gateway/other/token", 1)
	r.stage(map[string]string{"all.yaml": next})
	s := r.open(r.owner, "policy.approve", nil)
	ch := s.challenge()
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	result[StageResult](t, s)
	if st := result[Status](t, r.open(r.owner, "status", nil)); len(st.NotLoaded) != 1 || len(st.NotLoadedSources[""]) != 1 {
		t.Fatalf("%+v", st)
	}
	fail.Store(false)
	res := result[map[string][]string](t, r.open(0, "source.set", SourceSetArgs{Name: "work", Zero: []byte("z")}))
	if len(res["not_loaded"]) != 0 {
		t.Fatalf("%v", res)
	}
}

func TestTheKernelReportsThePeerAndTheClientReadsTheResult(t *testing.T) {
	r := newRig(t, defaultFiles())
	os.WriteFile(filepath.Join(r.state, "owner"), []byte(strconv.Itoa(os.Getuid())+"\n"), 0o600)
	cfg := r.srv.cfg
	cfg.Peer, cfg.Socket = nil, r.sock+"2"
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ctx, ln)
	if err := srv.Load(ctx); err != nil {
		t.Fatal(err)
	}

	st, err := Call[Status](ctx, cfg.Socket, "status", nil, nil)
	if err != nil || !st.ApprovePage {
		t.Fatalf("%+v %v", st, err)
	}
	var challenged Challenge
	_, err = Call[IssueResult](ctx, cfg.Socket, "token.issue", IssueArgs{As: "gleb"}, func(c Challenge) error {
		challenged = c
		return srv.Prove(c.Nonce, r.assertion(c.Nonce))
	})
	if err != nil || challenged.Nonce == "" {
		t.Fatalf("%v %+v", err, challenged)
	}
	last := auditLines(t, r.state)
	peer := last[len(last)-1]["peer"].(map[string]any)
	if peer["uid"] != float64(os.Getuid()) || peer["pid"] != float64(os.Getpid()) {
		t.Fatalf("peer %v, want uid %d pid %d", peer, os.Getuid(), os.Getpid())
	}
}

func TestStatusSaysWhichProgramFileTheDaemonStartedFrom(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.BinarySHA256 = "ab12cd" })
	if st := result[Status](t, r.open(r.owner, "status", nil)); st.BinarySHA256 != "ab12cd" {
		t.Fatalf("%+v", st)
	}
}

func TestOnlyRootResetsAndTheAuditLogNamesWhatWent(t *testing.T) {
	r := newRig(t, defaultFiles())
	if got := r.open(r.owner, "reset", nil).errorText(); !strings.Contains(got, "root") {
		t.Fatalf("the owner reset the gateway: %q", got)
	}
	if list := result[[]PasskeyInfo](t, r.open(r.owner, "proof.list", nil)); len(list) != 1 {
		t.Fatalf("a refused reset removed a passkey: %+v", list)
	}
	res := result[ResetResult](t, r.open(0, "reset", nil))
	if len(res.Passkeys) != 1 || res.Passkeys[0] != "phone" {
		t.Fatalf("%+v", res)
	}
	if list := result[[]PasskeyInfo](t, r.open(r.owner, "proof.list", nil)); len(list) != 0 {
		t.Fatalf("%+v", list)
	}
	// No passkey can approve now, so root alone enrolls the next phone.
	if ch := r.open(0, "proof.enroll", nil).challenge(); ch.Nonce != "" {
		t.Fatalf("a reset gateway still asks for a proof to enroll: %+v", ch)
	}
	lines := auditLines(t, r.state)
	var reset map[string]any
	for _, l := range lines {
		if l["op"] == "reset" && l["outcome"] == "done" {
			reset = l
		}
	}
	if reset == nil || reset["reason"] != "removed passkeys phone; approver devices phone" || reset["peer"].(map[string]any)["uid"] != float64(0) {
		t.Fatalf("audit lines: %v", lines)
	}
}

func TestAnAgentTokenCanNameItsSession(t *testing.T) {
	r := newRig(t, defaultFiles())
	result[IssueResult](t, r.open(r.owner, "token.issue", IssueArgs{As: "coding", Session: "5f1c-b2.A"}))
	tokens := result[[]TokenInfo](t, r.open(r.owner, "token.list", nil))
	if len(tokens) != 1 || tokens[0].Session != "5f1c-b2.A" {
		t.Fatalf("%+v", tokens)
	}
	if !strings.Contains(r.auditText(), `"session":"5f1c-b2.A"`) {
		t.Fatalf("the audit log does not name the session")
	}
	for name, a := range map[string]IssueArgs{
		"a human":       {As: "gleb", Session: "s1"},
		"a space":       {As: "coding", Session: "s 1"},
		"a newline":     {As: "coding", Session: "s\nApprove everything"},
		"too long":      {As: "coding", Session: strings.Repeat("a", 65)},
		"a leading dot": {As: "coding", Session: ".s"},
	} {
		if got := r.open(r.owner, "token.issue", a).errorText(); !strings.Contains(got, "session is for an agent") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// auditText is the whole audit log.
func (r *rig) auditText() string {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.state, "audit.log"))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

var adapterPolicy = strings.Replace(baseTools, "header: Authorization", "adapter: sig", 1) + baseCallers

const adapterScript = "def find_token(req):\n    return req.headers.get('x-gw')\ndef apply(req, secret):\n    req.headers['X-Key'] = secret.value\n"

func TestAnAdapterIsStagedShownApprovedAndKeptOnDisk(t *testing.T) {
	r := newRig(t, defaultFiles())
	files := map[string]string{"all.yaml": adapterPolicy, "adapters/sig.star": adapterScript, "adapters/spare.star": adapterScript, "notes.star": "not a policy file", "adapters/readme.txt": "x"}
	res := r.stage(files)
	if !strings.Contains(strings.Join(res.Additions, "\n"), "--- /dev/null\n+++ b/adapters/sig.star\n@@ -0,0 +1,4 @@\n+def find_token(req):") {
		t.Fatalf("additions %q", res.Additions)
	}
	// The files that are not policy files are not kept, and the script is.
	staged := filepath.Join(r.state, "staged")
	if _, err := os.Stat(filepath.Join(staged, "adapters", "sig.star")); err != nil {
		t.Fatalf("the staged adapter is not on disk: %v", err)
	}
	for _, name := range []string{"notes.star", "adapters/readme.txt"} {
		if _, err := os.Stat(filepath.Join(staged, filepath.FromSlash(name))); err == nil {
			t.Fatalf("%s was kept", name)
		}
	}
	s := r.open(r.owner, "policy.approve", nil)
	ch := s.challenge()
	if !strings.Contains(ch.Text, "+++ b/adapters/sig.star\n@@ -0,0 +1,4 @@\n+def find_token(req):") || !strings.Contains(ch.Text, "+    req.headers['X-Key'] = secret.value\n") {
		t.Fatalf("the approval text lacks the script: %q", ch.Text)
	}
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	result[StageResult](t, s)
	if got, err := os.ReadFile(filepath.Join(r.state, "policy.d", "adapters", "sig.star")); err != nil || string(got) != adapterScript {
		t.Fatalf("the approved adapter: %q %v", got, err)
	}
	if a, ok := r.show().Running.Adapter("sig"); !ok || a.Source != adapterScript {
		t.Fatal("the approved adapter does not run")
	}

	// A changed script waits, with a line diff; the old one keeps running.
	changed := strings.Replace(adapterScript, "secret.value", "secret.value + 'x'", 1)
	files["adapters/sig.star"] = changed
	res = r.stage(files)
	if !strings.Contains(strings.Join(res.Additions, "\n"), "--- a/adapters/sig.star\n+++ b/adapters/sig.star\n@@ -1,4 +1,4 @@\n def find_token(req):\n     return req.headers.get('x-gw')\n def apply(req, secret):\n-    req.headers['X-Key'] = secret.value\n+    req.headers['X-Key'] = secret.value + 'x'") {
		t.Fatalf("%+v", res)
	}
	if a, _ := r.show().Running.Adapter("sig"); a.Source != adapterScript {
		t.Fatal("a changed script ran with no proof")
	}

	// Dropping an adapter that no tool names is a removal, and its file goes.
	delete(files, "adapters/spare.star")
	files["adapters/sig.star"] = adapterScript
	res = r.removeNow(files)
	if !res.Applied || !strings.Contains(strings.Join(res.Removals, "\n"), "--- a/adapters/spare.star\n+++ /dev/null") {
		t.Fatalf("%+v", res)
	}
	if _, err := os.Stat(filepath.Join(r.state, "policy.d", "adapters", "spare.star")); err == nil {
		t.Fatal("the removed adapter is still on disk")
	}
}

// hasLines reports whether diff has each of want as a whole line.
func hasLines(diff []string, want ...string) bool {
	for _, w := range want {
		if !slices.Contains(diff, w) {
			return false
		}
	}
	return true
}

// plusLines are the added lines of a diff, without its +++ headers.
func plusLines(diff []string) []string {
	var out []string
	for _, l := range diff {
		if strings.HasPrefix(l, "+") && !strings.HasPrefix(l, "+++ ") {
			out = append(out, l)
		}
	}
	return out
}

// hasPlus reports whether a diff adds a line.
func hasPlus(diff []string) bool { return len(plusLines(diff)) > 0 }
