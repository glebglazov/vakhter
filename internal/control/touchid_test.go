package control

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/codeid"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/prompt"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/webpush/webpushtest"
)

const pinnedHash = "0123456789abcdef0123456789abcdef01234567"

// mac is the prompt program, driven by the test.
type mac struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
	priv *ecdsa.PrivateKey
}

// promptProgram installs the prompt program where the gateway looks for it
// and pins its code. The files belong to the test's user, who stands in for
// root.
func promptProgram(t *testing.T) func(*Config) {
	t.Helper()
	dir := t.TempDir()
	os.Chmod(dir, 0o755) // the gateway refuses a folder that others may write, as a umask of 002 makes it
	binary, plist := filepath.Join(dir, "vakhter-prompt"), filepath.Join(dir, "prompt.plist")
	os.WriteFile(binary, []byte("program"), 0o755)
	os.WriteFile(plist, []byte("plist"), 0o644)
	return func(c *Config) {
		c.PromptBinary, c.PromptPlist, c.RootUID = binary, plist, os.Getuid()
		c.Code = func(*net.UnixConn) (codeid.Identity, error) {
			return codeid.Identity{CDHash: pinnedHash, Path: binary, Runtime: true}, nil
		}
		c.ProofWait = 5 * time.Second
		if err := os.WriteFile(filepath.Join(c.State, promptPinFile), []byte(pinnedHash+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// macRig is a gateway whose policy accepts a passkey and Touch ID, with the
// prompt program installed.
func macRig(t *testing.T, tweak ...func(*Config)) *rig {
	t.Helper()
	files := map[string]string{"all.yaml": "gateway: {proofs: [passkey, touch_id]}\n" + basePolicy}
	return newRig(t, files, append([]func(*Config){promptProgram(t)}, tweak...)...)
}

// enrollMac gives the gateway the public key of a new software key.
func (r *rig) enrollMac(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err := r.srv.touch.keys.Set(proof.TouchIDKey{PublicKey: spki, Added: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return priv
}

// attach opens the program's connection and waits until the gateway holds it.
func (r *rig) attach(t *testing.T, priv *ecdsa.PrivateKey) *mac {
	t.Helper()
	m := r.tryAttach(t, r.owner)
	m.priv = priv
	waitFor(t, func() bool { return r.srv.touch.current() != nil })
	return m
}

func (r *rig) tryAttach(t *testing.T, uid int) *mac {
	t.Helper()
	r.who.Store(int64(uid))
	conn, err := net.Dial("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	args, _ := json.Marshal(prompt.AttachArgs{HasKey: true})
	json.NewEncoder(conn).Encode(Request{Op: prompt.AttachOp, Args: args})
	return &mac{t: t, conn: conn, br: bufio.NewReader(conn)}
}

func (m *mac) next() prompt.Message {
	m.t.Helper()
	m.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := m.br.ReadBytes('\n')
	if err != nil {
		m.t.Fatalf("the program got nothing: %v", err)
	}
	var msg prompt.Message
	if err := json.Unmarshal(line, &msg); err != nil {
		m.t.Fatalf("%s: %v", line, err)
	}
	return msg
}

func (m *mac) send(msg prompt.Message) {
	m.t.Helper()
	if err := json.NewEncoder(m.conn).Encode(msg); err != nil {
		m.t.Fatal(err)
	}
}

// signed is the proof that the program sends for an ask, as the Secure Enclave would sign it.
func (m *mac) signed(typ, nonce, text string) prompt.Message {
	digest := sha256.Sum256(proof.TouchIDMessage(nonce, text))
	sig, err := ecdsa.SignASN1(rand.Reader, m.priv, digest[:])
	if err != nil {
		m.t.Fatal(err)
	}
	return prompt.Message{Type: typ, Nonce: nonce, Signature: sig}
}

func TestTheFirstProofWinsTouchIDAtTheMacClosesTheNoticeOnThePhone(t *testing.T) {
	svc := newPushService()
	r := macRig(t, func(c *Config) { c.PushClient = svc.client() })
	phone := webpushtest.NewPhone()
	r.srv.Subscribe(phone.Subscription("https://push.example/phone"))
	m := r.attach(t, r.enrollMac(t))

	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	if len(ch.Accepts) != 2 || ch.Link == "" {
		t.Fatalf("both proofs are asked at once: %+v", ch)
	}
	ask := m.next()
	if ask.Type != prompt.Ask || ask.Nonce != ch.Nonce || ask.Text != ch.Text || !strings.HasPrefix(ask.Text, "Issue a gateway token for the human caller gleb") {
		t.Fatalf("the program gets the gateway's own text and nonce: %+v", ask)
	}
	if time.UnixMilli(ask.ExpiresMS).Before(time.Now()) {
		t.Fatal("the ask is over already")
	}
	notice, _ := phone.Decrypt(svc.next(t).body)
	if !strings.Contains(string(notice), ch.Nonce) {
		t.Fatalf("the phone gets a notice as well: %s", notice)
	}

	m.send(m.signed(prompt.Proof, ask.Nonce, ask.Text))
	if res := result[IssueResult](t, s); res.Token == "" {
		t.Fatal("the proof did not run the operation")
	}
	closed, _ := phone.Decrypt(svc.next(t).body)
	var msg map[string]string
	json.Unmarshal(closed, &msg)
	if msg["close"] != ch.Nonce || len(msg) != 1 {
		t.Fatalf("the phone must be told to remove the notice of the operation: %s", closed)
	}
}

func TestThePhoneFirstClosesTheDialogOnTheMac(t *testing.T) {
	r := macRig(t)
	m := r.attach(t, r.enrollMac(t))
	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	ask := m.next()
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	result[IssueResult](t, s)
	if closed := m.next(); closed.Type != prompt.Close || closed.Nonce != ask.Nonce {
		t.Fatalf("the program must close its dialog: %+v", closed)
	}
	// A late signature of the program proves nothing and breaks nothing.
	m.send(m.signed(prompt.Proof, ask.Nonce, ask.Text))
}

func TestASignatureForOtherTextOrByAnotherKeyIsNoProof(t *testing.T) {
	r := macRig(t, func(c *Config) { c.ProofWait = 600 * time.Millisecond })
	m := r.attach(t, r.enrollMac(t))
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	ask := m.next()
	m.send(m.signed(prompt.Proof, ask.Nonce, "Approve something harmless")) // the program was shown other text
	forged := &mac{t: t, priv: other}
	m.send(forged.signed(prompt.Proof, ask.Nonce, ask.Text)) // not the enrolled key
	m.send(prompt.Message{Type: prompt.Proof, Nonce: ask.Nonce, Signature: []byte("not a signature")})
	m.send(m.signed(prompt.Proof, "unknown-nonce", ask.Text))
	if got := s.errorText(); !strings.Contains(got, "no proof came in time") {
		t.Fatalf("%q, nonce %s", got, ch.Nonce)
	}
	if len(r.tokens()) != 0 {
		t.Fatal("a bad signature issued a token")
	}
}

func TestTouchIDIsNotAskedWithoutAnEnrolledKeyOrAConnectedProgram(t *testing.T) {
	r := macRig(t)
	for name, prep := range map[string]func(){
		"no program, no key": func() {},
		"a program, no key":  func() { r.attach(t, nil) },
	} {
		prep()
		s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
		ch := s.challenge()
		if len(ch.Accepts) != 1 || ch.Accepts[0] != policy.Passkey {
			t.Fatalf("%s: %+v", name, ch.Accepts)
		}
		r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce))
		result[IssueResult](t, s)
	}
	r.enrollMac(t)
	// A key but no program: only the phone asks.
	r2 := macRig(t)
	r2.enrollMac(t)
	ch := r2.open(r2.owner, "token.issue", IssueArgs{As: "gleb"}).challenge()
	if len(ch.Accepts) != 1 {
		t.Fatalf("%+v", ch.Accepts)
	}
}

func TestAPolicyOfTouchIDAloneSaysWhyNoProofCanHappen(t *testing.T) {
	r := newRig(t, map[string]string{"all.yaml": "gateway: {proofs: [touch_id]}\n" + basePolicy})
	got := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"}).errorText()
	if !strings.Contains(got, "prompt program") || !strings.Contains(got, "vakhter doctor") {
		t.Fatalf("%q", got)
	}
}

func TestTheGatewayTakesTheProgramOnlyWhenItsCodeAndFilesAreRight(t *testing.T) {
	cases := map[string]struct {
		tweak func(c *Config, binary string)
		after func(r *rig, binary string)
		uid   *int
		why   string
	}{
		"another code hash": {
			tweak: func(c *Config, binary string) {
				c.Code = func(*net.UnixConn) (codeid.Identity, error) {
					return codeid.Identity{CDHash: "ffff", Path: binary, Runtime: true}, nil
				}
			}, why: "not the pinned code"},
		"no hardened runtime": {
			tweak: func(c *Config, binary string) {
				c.Code = func(*net.UnixConn) (codeid.Identity, error) {
					return codeid.Identity{CDHash: pinnedHash, Path: binary}, nil
				}
			}, why: "hardened runtime"},
		"a copy of the right code at another path": {
			tweak: func(c *Config, binary string) {
				c.Code = func(*net.UnixConn) (codeid.Identity, error) {
					return codeid.Identity{CDHash: pinnedHash, Path: "/tmp/copy-of-the-program", Runtime: true}, nil
				}
			}, why: "not from the installed path"},
		"a signature that does not verify": {
			tweak: func(c *Config, binary string) {
				c.Code = func(*net.UnixConn) (codeid.Identity, error) { return codeid.Identity{}, os.ErrInvalid }
			}, why: "invalid argument"},
		"the program file is writable by others": {
			after: func(r *rig, binary string) { os.Chmod(binary, 0o757) }, why: "others may write it"},
		"the plist is writable by others": {
			after: func(r *rig, binary string) {
				os.Chmod(strings.Replace(binary, "vakhter-prompt", "prompt.plist", 1), 0o666)
			}, why: "others may write it"},
		"the files are not root's": {
			tweak: func(c *Config, binary string) { c.RootUID = os.Getuid() + 1 }, why: "not owned by root"},
		"no pin": {
			after: func(r *rig, binary string) { os.Remove(filepath.Join(r.state, promptPinFile)) }, why: "no prompt program is pinned"},
		"a user that is not the owner": {uid: ptr(502)}, // refused before the request is read, with no reason
		"root, which is not the owner": {uid: ptr(0), why: "not the owner"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var binary string
			r := macRig(t, func(cfg *Config) {
				binary = cfg.PromptBinary
				if c.tweak != nil {
					c.tweak(cfg, binary)
				}
			})
			if c.after != nil {
				c.after(r, binary)
			}
			uid := r.owner
			if c.uid != nil {
				uid = *c.uid
			}
			m := r.tryAttach(t, uid)
			m.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			line, _ := m.br.ReadBytes('\n')
			var rep Reply
			json.Unmarshal(line, &rep)
			if rep.Error != "refused" || strings.Contains(string(line), "pin") {
				t.Fatalf("the program is told only that it is refused: %s", line)
			}
			if r.srv.touch.current() != nil {
				t.Fatal("a refused program is attached")
			}
			// The refusal reaches the program before the gateway writes its audit line.
			waitFor(t, func() bool {
				for _, l := range auditLines(t, r.state) {
					if reason, _ := l["reason"].(string); l["outcome"] == "refused" && strings.Contains(reason, c.why) {
						return true
					}
				}
				return c.why == ""
			})
		})
	}
}

func ptr(n int) *int { return &n }

func TestTheProgramThatConnectsWhileAnotherHoldsTheSocketReplacesIt(t *testing.T) {
	r := macRig(t)
	priv := r.enrollMac(t)
	first := r.attach(t, priv)
	second := r.tryAttach(t, r.owner)
	second.priv = priv
	waitFor(t, func() bool {
		first.conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, err := first.br.ReadByte()
		return err != nil && !isTimeout(err)
	})
	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	s.challenge()
	if ask := second.next(); ask.Type != prompt.Ask {
		t.Fatalf("%+v", ask)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

func TestEnrollingTouchIDNeedsAPasskeyProofAndTheNewKeySignsTheEnrollment(t *testing.T) {
	r := macRig(t)
	r.attach(t, nil) // a connected program with no key
	m := r.attach(t, nil)
	s := r.open(r.owner, "touchid.enroll", nil)
	ch := s.challenge()
	if len(ch.Accepts) != 1 || ch.Accepts[0] != policy.Passkey {
		t.Fatalf("a Touch ID proof cannot approve making a Touch ID key: %+v", ch.Accepts)
	}
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	ask := m.next()
	if ask.Type != prompt.Enroll || ask.Text == "" {
		t.Fatalf("%+v", ask)
	}
	newKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&newKey.PublicKey)
	signer := &mac{t: t, priv: newKey}
	reply := signer.signed(prompt.Enrolled, ask.Nonce, ask.Text)
	reply.PublicKey = spki
	m.send(reply)
	result[TouchIDEnrolled](t, s)
	if key, _ := r.srv.touch.keys.Load(); key == nil || string(key.PublicKey) != string(spki) {
		t.Fatal("the new key is not kept")
	}
	st := result[Status](t, r.open(r.owner, "status", nil))
	if !st.TouchID.Enrolled || !st.TouchID.Attached || !st.TouchID.Pinned {
		t.Fatalf("%+v", st.TouchID)
	}
}

func TestAKeyThatDidNotSignTheEnrollmentIsNotKept(t *testing.T) {
	r := macRig(t)
	m := r.attach(t, nil)
	s := r.open(r.owner, "touchid.enroll", nil)
	ch := s.challenge()
	r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce))
	ask := m.next()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	reply := (&mac{t: t, priv: other}).signed(prompt.Enrolled, ask.Nonce, ask.Text) // a key that signs, but not the one it offers
	reply.PublicKey = spki
	m.send(reply)
	if got := s.errorText(); !strings.Contains(got, "did not sign the enrollment") {
		t.Fatalf("%q", got)
	}
	if k, _ := r.srv.touch.keys.Load(); k != nil {
		t.Fatal("a key that did not sign was kept")
	}
}

func TestTheProgramsReportOfAKeyThatDoesNotWorkReachesStatusAndAProofClearsIt(t *testing.T) {
	r := macRig(t)
	m := r.attach(t, r.enrollMac(t))
	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	ask := m.next()
	m.send(prompt.Message{Type: prompt.Failed, Nonce: ask.Nonce, Kind: prompt.Ask, Reason: prompt.KeyUnusable})
	waitFor(t, func() bool { return r.srv.touchIDStatus().Failure == prompt.KeyUnusable })
	m.send(m.signed(prompt.Proof, ask.Nonce, ask.Text))
	result[IssueResult](t, s)
	waitFor(t, func() bool { return r.srv.touchIDStatus().Failure == "" })
	_ = ch
}

// A gateway with no prompt program, a Linux one, refuses at stage a policy
// that wants Touch ID, and says why. The same policy stages where a program is installed.
func TestStageRefusesTouchIDOnAGatewayWithNoPromptProgram(t *testing.T) {
	wantsTouchID := map[string][]byte{"all.yaml": []byte("gateway: {proofs: [passkey, touch_id]}\n" + basePolicy)}

	r := newRig(t, defaultFiles())
	got := r.open(r.owner, "policy.stage", StageArgs{Files: wantsTouchID}).errorText()
	if !strings.Contains(got, "no Touch ID prompt program") {
		t.Fatalf("error %q", got)
	}
	if r.policyFile(t) != basePolicy || len(r.show().Waiting) != 0 {
		t.Fatal("a refused stage changed the policy")
	}

	m := macRig(t)
	if res := m.stage(map[string]string{"all.yaml": "gateway: {proofs: [passkey, touch_id]}\n" + basePolicy}); !res.Applied {
		t.Fatalf("%+v", res)
	}
}
