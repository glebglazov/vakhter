package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
	"golang.org/x/crypto/ssh"
)

// sshTestKey is an ed25519 key from one seed byte: a signer, its public key
// as the policy writes it, and its private key as 1Password gives it.
func sshTestKey(t *testing.T, seed byte) (ssh.Signer, string, string) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(append(make([]byte, 31), seed))
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

type sshRig struct {
	url         string
	auditLog    string
	tokens      *callers.Store
	gw          *Gateway
	user        ssh.Signer // ssh/github: logins to github.com
	signing     ssh.Signer // ssh/signing: sshsig in namespace git
	botKey      ssh.Signer // ssh/bot: any use
	github      ssh.Signer // the host key of github.com
	other       ssh.Signer // the host key of another server
	privates    []string
	gleb, agent string // gateway tokens
}

const sshRigCallers = `
callers:
  gleb: {kind: human, grants: {ssh/github: free, ssh/signing: 15m}}
  coding: {kind: agent, grants: {ssh/bot: free}}
`

func newSSHRig(t *testing.T) *sshRig { return newSSHRigWith(t, sshRigCallers) }

// newSSHRigWith builds the rig with these callers. Besides github, signing and
// bot, the policy has two secrets with github's key that no default caller
// holds: hetzner (logins to the other host) and wide (any use).
func newSSHRigWith(t *testing.T, callersDoc string) *sshRig {
	t.Helper()
	r := &sshRig{}
	var userPub, signingPub, botPub, githubPub, otherPub string
	var userPriv, signingPriv, botPriv string
	r.user, userPub, userPriv = sshTestKey(t, 1)
	r.signing, signingPub, signingPriv = sshTestKey(t, 2)
	r.botKey, botPub, botPriv = sshTestKey(t, 3)
	r.github, githubPub, _ = sshTestKey(t, 10)
	r.other, otherPub, _ = sshTestKey(t, 11)
	r.privates = []string{userPriv, signingPriv, botPriv}
	doc := `
tools:
  ssh:
    kind: ssh
    secrets:
      github:
        reference: op://Private/github/private_key
        public_key: ` + userPub + `
        hosts: {github.com: ["` + githubPub + `"]}
      signing:
        reference: op://Private/signing/private_key
        public_key: ` + signingPub + `
        namespaces: [git]
      bot:
        reference: op://Private/bot/private_key
        public_key: ` + botPub + `
      hetzner:
        reference: op://Private/github/private_key
        public_key: ` + userPub + `
        hosts: {hetzner: ["` + otherPub + `"]}
      wide:
        reference: op://Private/github/private_key
        public_key: ` + userPub + `
` + callersDoc
	pol, err := policy.LoadFiles(map[string][]byte{"p.yaml": []byte(doc)})
	if err != nil {
		t.Fatal(err)
	}
	values := map[secrets.Reference]string{
		"op://Private/github/private_key": userPriv, "op://Private/signing/private_key": signingPriv, "op://Private/bot/private_key": botPriv,
	}
	vault, err := secrets.Load(t.Context(), pol.GrantedLocations(), func(_ context.Context, at secrets.Location) (string, error) {
		return values[at.Reference], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	r.tokens = callers.Open(filepath.Join(home, "tokens.json"))
	if r.gleb, err = r.tokens.Issue("gleb", "", "", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	if r.agent, err = r.tokens.Issue("coding", "s-1", "", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	r.auditLog = filepath.Join(home, "audit.log")
	log, err := audit.Open(r.auditLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	r.gw = &Gateway{Callers: r.tokens, Audit: log, Approver: &fakeApprover{}}
	r.gw.Use(State{Policy: pol, Vault: vault})
	srv := httptest.NewServer(r.gw)
	t.Cleanup(srv.Close)
	r.url = srv.URL
	return r
}

func (r *sshRig) list(t *testing.T, token string) []string {
	t.Helper()
	req, _ := http.NewRequest("GET", r.url+SSHKeysPath, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var list SSHKeyList
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatalf("list: %d %v", resp.StatusCode, err)
	}
	var out []string
	for _, k := range list.Keys {
		out = append(out, k.Comment)
	}
	return out
}

// sign sends a sign request, and checks a signature that comes back.
func (r *sshRig) sign(t *testing.T, token string, key ssh.Signer, data []byte, binds ...[]byte) (int, string) {
	t.Helper()
	body, _ := json.Marshal(SSHSignRequest{Blob: key.PublicKey().Marshal(), Data: data, Binds: binds})
	req, _ := http.NewRequest("POST", r.url+SSHSignPath, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusOK {
		var answer SSHSignAnswer
		var sig ssh.Signature
		if err := json.Unmarshal(raw, &answer); err != nil || ssh.Unmarshal(answer.Signature, &sig) != nil || key.PublicKey().Verify(data, &sig) != nil {
			t.Fatalf("the signature does not verify: %s", raw)
		}
	}
	return resp.StatusCode, string(raw)
}

// bind is a session-bind@openssh.com message of a session with this host,
// signed as the server signs the exchange hash.
func bind(t *testing.T, host ssh.Signer, sessionID []byte, forwarding bool) []byte {
	t.Helper()
	sig, err := host.Sign(rand.Reader, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(sessionBind{HostKey: host.PublicKey().Marshal(), SessionID: sessionID, Signature: ssh.Marshal(sig), Forwarding: forwarding})
}

// login is the data that a client signs to log in with key in the session.
func login(key ssh.Signer, sessionID []byte) []byte {
	return ssh.Marshal(userauthRequest{
		SessionID: sessionID, Type: msgUserauthRequest, User: "git", Service: "ssh-connection",
		Method: "publickey", HasSig: true, Algorithm: key.PublicKey().Type(), PublicKey: key.PublicKey().Marshal(),
	})
}

// sshsig is the data that ssh-keygen -Y sign signs for a message.
func sshsig(namespace, message string) []byte {
	h := sha512.Sum512([]byte(message))
	return append([]byte(sshsigMagic), ssh.Marshal(sshsigData{Namespace: namespace, HashAlg: "sha512", Hash: h[:]})...)
}

// forged is a signature of the session ID by another key than the bound one.
func forged(t *testing.T, by ssh.Signer, sessionID []byte) []byte {
	sig, err := by.Sign(rand.Reader, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(sig)
}

func session(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestACallerListsOnlyItsGrantedSSHKeys(t *testing.T) {
	r := newSSHRig(t)
	if got := r.list(t, r.gleb); strings.Join(got, ",") != "vakhter ssh/github,vakhter ssh/signing" {
		t.Fatalf("gleb lists %v", got)
	}
	if got := r.list(t, r.agent); strings.Join(got, ",") != "vakhter ssh/bot" {
		t.Fatalf("the agent lists %v", got)
	}
	if code, body := r.sign(t, r.agent, r.user, login(r.user, session(1)), bind(t, r.github, session(1), false)); code != 403 || !strings.Contains(body, "no grant for this key") {
		t.Fatalf("the agent signs with gleb's key: %d %s", code, body)
	}
	if code, _ := r.sign(t, "not-a-token", r.user, login(r.user, session(1))); code != 401 {
		t.Fatalf("an unknown token gets %d", code)
	}
}

func TestAKeyLimitedToAHostSignsOnlyABoundLoginToIt(t *testing.T) {
	r := newSSHRig(t)
	sid := session(7)
	for name, c := range map[string]struct {
		data  []byte
		binds [][]byte
		code  int
		want  string
	}{
		"github.com":          {login(r.user, sid), [][]byte{bind(t, r.github, sid, false)}, 200, ""},
		"another host":        {login(r.user, sid), [][]byte{bind(t, r.other, sid, false)}, 403, "is not a key of a host that the key may log in to"},
		"no session-bind":     {login(r.user, sid), nil, 403, "has no session-bind"},
		"another session":     {login(r.user, session(8)), [][]byte{bind(t, r.github, sid, false)}, 403, "not for the session"},
		"a forged bind":       {login(r.user, sid), [][]byte{ssh.Marshal(sessionBind{HostKey: r.github.PublicKey().Marshal(), SessionID: sid, Signature: forged(t, r.other, sid)})}, 403, "no valid signature"},
		"forwarded":           {login(r.user, sid), [][]byte{bind(t, r.other, session(9), true), bind(t, r.github, sid, false)}, 403, "forwarded"},
		"an sshsig":           {sshsig("git", "commit"), [][]byte{bind(t, r.github, sid, false)}, 403, "does not sign in namespace \"git\""},
		"another key's login": {login(r.signing, sid), [][]byte{bind(t, r.github, sid, false)}, 403, "names another key"},
		"not a login":         {[]byte("arbitrary bytes to sign"), nil, 403, "neither a login nor an sshsig"},
	} {
		t.Run(name, func(t *testing.T) {
			code, body := r.sign(t, r.gleb, r.user, c.data, c.binds...)
			if code != c.code || !strings.Contains(body, c.want) {
				t.Fatalf("%d %s", code, body)
			}
		})
	}
}

func TestAGitNamespaceLimitRefusesALoginSignature(t *testing.T) {
	r := newSSHRig(t)
	if code, body := r.sign(t, r.gleb, r.signing, login(r.signing, session(1)), bind(t, r.github, session(1), false)); code != 403 || !strings.Contains(body, "signs no login") {
		t.Fatalf("login: %d %s", code, body)
	}
	if code, body := r.sign(t, r.gleb, r.signing, sshsig("file", "x")); code != 403 || !strings.Contains(body, "namespace \"file\"") {
		t.Fatalf("namespace file: %d %s", code, body)
	}
	if code, body := r.sign(t, r.gleb, r.signing, sshsig("git", "tree 4b825dc6")); code != 200 {
		t.Fatalf("namespace git: %d %s", code, body)
	}
	if code, body := r.sign(t, r.gleb, r.signing, sshsig("git", "x"), bind(t, r.other, session(3), true)); code != 403 || !strings.Contains(body, "forwarded") {
		t.Fatalf("a forwarded sshsig: %d %s", code, body)
	}
}

func TestAKeyWithNoLimitsSignsAnyLoginButNoForwardedOne(t *testing.T) {
	r := newSSHRig(t)
	if code, body := r.sign(t, r.agent, r.botKey, login(r.botKey, session(1))); code != 200 {
		t.Fatalf("an unbound login: %d %s", code, body)
	}
	if code, body := r.sign(t, r.agent, r.botKey, login(r.botKey, session(2)), bind(t, r.other, session(2), false)); code != 200 {
		t.Fatalf("a bound login: %d %s", code, body)
	}
	if code, body := r.sign(t, r.agent, r.botKey, sshsig("file", "x")); code != 200 {
		t.Fatalf("an sshsig: %d %s", code, body)
	}
	if code, body := r.sign(t, r.agent, r.botKey, login(r.botKey, session(2)), bind(t, r.other, session(2), true)); code != 403 || !strings.Contains(body, "forwarded") {
		t.Fatalf("a forwarded login: %d %s", code, body)
	}
}

func TestASignatureUnderAnApprovalOnUseNamesItsCommandInTheAuditLog(t *testing.T) {
	r := newSSHRig(t)
	r.gw.Approver = &fakeApprover{use: Use{Command: "git commit -S", Reason: "sign the release"}}
	if code, body := r.sign(t, r.gleb, r.signing, sshsig("git", "x")); code != 200 {
		t.Fatalf("the marked grant: %d %s", code, body)
	}
	if code, body := r.sign(t, r.agent, r.botKey, login(r.botKey, session(1))); code != 200 {
		t.Fatalf("the unmarked grant: %d %s", code, body)
	}
	log := readAudit(t, r.auditLog)
	if e := log[0]; e["outcome"] != "signed" || e["secret"] != "signing" || e["command"] != "git commit -S" || e["because"] != "sign the release" {
		t.Errorf("the marked grant: %v", e)
	}
	if e := log[1]; e["outcome"] != "signed" || e["command"] != nil || e["because"] != nil {
		t.Errorf("the unmarked grant: %v", e)
	}
}

func TestAMarkedSSHGrantAsksTheApproverAfterTheLimits(t *testing.T) {
	r := newSSHRig(t)
	ap := &fakeApprover{err: ErrWaiting}
	r.gw.Approver = ap
	if code, _ := r.sign(t, r.gleb, r.signing, sshsig("file", "x")); code != 403 || len(ap.seen) != 0 {
		t.Fatalf("a refused use asked the approver: %d %d", code, len(ap.seen))
	}
	if code, body := r.sign(t, r.gleb, r.signing, sshsig("git", "x")); code != 403 || !strings.Contains(body, "needs an approval") {
		t.Fatalf("waiting: %d %s", code, body)
	}
	if len(ap.seen) != 1 || ap.seen[0].Secret.String() != "ssh/signing" || ap.seen[0].Method != "sshsig" || ap.seen[0].Path != "git" {
		t.Fatalf("asked %+v", ap.seen)
	}
	ap.err = nil
	if code, body := r.sign(t, r.gleb, r.signing, sshsig("git", "x")); code != 200 {
		t.Fatalf("approved: %d %s", code, body)
	}
	if code, _ := r.sign(t, r.gleb, r.user, login(r.user, session(1)), bind(t, r.github, session(1), false)); code != 200 || len(ap.seen) != 2 {
		t.Fatalf("an unmarked grant asked the approver: %d", len(ap.seen))
	}
}

func TestEachSSHSignatureHasOneAuditLineWithNoKeyNoDataAndNoToken(t *testing.T) {
	r := newSSHRig(t)
	data := login(r.user, session(5))
	r.sign(t, r.gleb, r.user, data, bind(t, r.github, session(5), false))
	r.sign(t, r.gleb, r.user, login(r.user, session(6)), bind(t, r.other, session(6), false))
	commit := sshsig("git", "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904")
	r.sign(t, r.gleb, r.signing, commit)
	r.list(t, r.gleb)

	entries := readAudit(t, r.auditLog)
	if len(entries) != 3 {
		t.Fatalf("%d entries: %v", len(entries), entries)
	}
	login, refused, sig := entries[0], entries[1], entries[2]
	if login["outcome"] != "signed" || login["caller"] != "gleb" || login["tool"] != "ssh" || login["secret"] != "github" ||
		login["host"] != "github.com" || login["method"] != "ssh-login" || login["status"] != float64(200) {
		t.Fatalf("login %v", login)
	}
	if refused["outcome"] != "refused" || refused["host"] != ssh.FingerprintSHA256(r.other.PublicKey()) || refused["reason"] == "" {
		t.Fatalf("refused %v", refused)
	}
	if sig["outcome"] != "signed" || sig["secret"] != "signing" || sig["namespace"] != "git" || sig["method"] != "sshsig" || sig["reason"] != "approval on use" {
		t.Fatalf("sshsig %v", sig)
	}
	raw, _ := os.ReadFile(r.auditLog)
	leaks := []string{r.gleb, r.agent, encode(data), encode(commit), encode(r.user.PublicKey().Marshal())}
	for _, priv := range r.privates {
		lines := strings.Split(strings.TrimSpace(priv), "\n")
		leaks = append(leaks, lines[1:len(lines)-1]...)
	}
	for _, leak := range leaks {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("the audit log holds %q", leak)
		}
	}
}

func encode(b []byte) string {
	out, _ := json.Marshal(b)
	return strings.Trim(string(out), `"`)
}

func TestTheGatewaySignsWhenAnyGrantOfTheKeyAllowsIt(t *testing.T) {
	r := newSSHRigWith(t, `
callers:
  gleb: {kind: human, grants: {ssh/github: free, ssh/hetzner: free, ssh/wide: 15m}}
`)
	ap := &fakeApprover{err: ErrWaiting}
	r.gw.Approver = ap
	if got := r.list(t, r.gleb); strings.Join(got, ",") != "vakhter ssh/github, ssh/hetzner, ssh/wide" {
		t.Fatalf("the shared key is not listed once: %v", got)
	}

	if code, body := r.sign(t, r.gleb, r.user, login(r.user, session(1)), bind(t, r.github, session(1), false)); code != 200 {
		t.Fatalf("github.com: %d %s", code, body)
	}
	if code, body := r.sign(t, r.gleb, r.user, login(r.user, session(2)), bind(t, r.other, session(2), false)); code != 200 {
		t.Fatalf("the other host: %d %s", code, body)
	}
	if len(ap.seen) != 0 {
		t.Fatalf("a login that an unmarked grant allows asked the approver: %+v", ap.seen)
	}
	// Only wide allows an sshsig, and its use waits for the phone.
	if code, body := r.sign(t, r.gleb, r.user, sshsig("file", "x")); code != 403 || !strings.Contains(body, "needs an approval") {
		t.Fatalf("sshsig: %d %s", code, body)
	}
	if len(ap.seen) != 1 || ap.seen[0].Secret.String() != "ssh/wide" {
		t.Fatalf("asked %+v", ap.seen)
	}

	entries := readAudit(t, r.auditLog)
	if len(entries) != 3 || entries[0]["secret"] != "github" || entries[0]["host"] != "github.com" ||
		entries[1]["secret"] != "hetzner" || entries[1]["host"] != "hetzner" || entries[2]["secret"] != "wide" {
		t.Fatalf("the audit does not name the secret that allowed each use: %v", entries)
	}
}

func TestARefusalNamesEachGrantOfTheKeyAndItsReason(t *testing.T) {
	r := newSSHRigWith(t, `
callers:
  gleb: {kind: human, grants: {ssh/github: free, ssh/hetzner: free}}
`)
	third, _, _ := sshTestKey(t, 12)
	code, body := r.sign(t, r.gleb, r.user, login(r.user, session(1)), bind(t, third, session(1), false))
	if code != 403 || !strings.Contains(body, "ssh/github: host key") || !strings.Contains(body, "ssh/hetzner: host key") {
		t.Fatalf("%d %s", code, body)
	}
}
