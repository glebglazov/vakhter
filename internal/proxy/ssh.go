package proxy

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/policy"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// SSHKeysPath and SSHSignPath are where an SSH agent (vakhter ssh-agent) asks
// the gateway for the keys of its caller and for a signature, with the
// caller's gateway token as a Bearer token. The private key never leaves the
// gateway.
const (
	SSHKeysPath = "/ssh/keys"
	SSHSignPath = "/ssh/sign"
)

// SSHKeyList is the answer at SSHKeysPath: the public keys of each secret of
// an ssh tool that the caller has a grant for.
type SSHKeyList struct {
	Keys []SSHListedKey `json:"keys"`
}

type SSHListedKey struct {
	Blob    []byte `json:"blob"`    // the public key in SSH wire form
	Comment string `json:"comment"` // "vakhter tool/secret"
}

// SSHSignRequest is one sign request of the agent protocol, with the
// session-bind@openssh.com messages that came before it on the same agent
// connection. The agent sends the binds as it got them, and the gateway checks
// them: the agent runs as the caller, so the gateway trusts nothing it says.
type SSHSignRequest struct {
	Blob  []byte   `json:"blob"`
	Data  []byte   `json:"data"`
	Flags uint32   `json:"flags"`
	Binds [][]byte `json:"binds"` // the contents of each session-bind, in order
}

// SSHSignAnswer holds the signature in the wire form of the agent protocol.
type SSHSignAnswer struct {
	Signature []byte `json:"signature"`
}

// maxSSHRequest is far more than a login or an sshsig request needs: their
// data is a session ID and a key, or a hash.
const maxSSHRequest = 1 << 20

// sshKeys lists the keys that the caller may sign with. A list gives only
// public keys, so only a refusal goes to the audit log.
func (g *Gateway) sshKeys(w http.ResponseWriter, r *http.Request) {
	state := g.State()
	entry := audit.Entry{Time: g.now(), Method: r.Method, Path: r.URL.Path}
	token, ok := bearerToken(w, r, &entry)
	if !ok {
		g.Audit.Write(entry)
		return
	}
	h, denied := g.identify(state, token, &entry)
	if denied != nil {
		g.Audit.Write(entry)
		http.Error(w, denied.body, denied.status)
		return
	}
	// A key that is in several granted secrets is listed once, so ssh offers
	// it once; the comment names each secret.
	list := SSHKeyList{Keys: []SSHListedKey{}}
	at := map[string]int{}
	for _, id := range state.Policy.SSHGrants(h.caller) {
		t, _ := state.Policy.Tool(id.Tool)
		text := t.SSH[id.Name].PublicKey
		if i, seen := at[text]; seen {
			list.Keys[i].Comment += ", " + id.String()
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
		if err != nil {
			continue // the policy checked it at load
		}
		at[text] = len(list.Keys)
		list.Keys = append(list.Keys, SSHListedKey{Blob: pub.Marshal(), Comment: "vakhter " + id.String()})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(list)
}

// sshSign signs one request with a key that the caller has a grant for, when
// the limits of the key allow what the data is: a login to a host, or an
// sshsig signature in a namespace. The audit entry names the use, never the
// data or the key.
func (g *Gateway) sshSign(w http.ResponseWriter, r *http.Request) {
	start := g.now()
	state := g.State()
	entry := audit.Entry{Time: start, Path: r.URL.Path}
	defer func() { entry.Duration = g.now().Sub(start); g.Audit.Write(entry) }()
	refuse := func(status int, reason, body string) {
		entry.Outcome, entry.Reason, entry.Status = audit.Refused, reason, status
		http.Error(w, "vakhter: "+body, status)
	}

	token, ok := bearerToken(w, r, &entry)
	if !ok {
		return
	}
	var req SSHSignRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxSSHRequest)).Decode(&req); err != nil {
		refuse(http.StatusBadRequest, "bad sign request", "the sign request is not valid JSON")
		return
	}
	h, denied := g.identify(state, token, &entry)
	if denied != nil {
		http.Error(w, denied.body, denied.status)
		return
	}
	grants := state.Policy.SSHGrantsOf(h.caller, req.Blob)
	if len(grants) == 0 {
		refuse(http.StatusForbidden, string(policy.NoGrant), "this caller has no grant for this key")
		return
	}
	grant, use, refusal := pickSSHGrant(h.caller, grants, req)
	id, key := grant.ID, grant.Key
	entry.Tool, entry.Secret = id.Tool, id.Name
	entry.Method, entry.Host, entry.Namespace = use.method, use.host, use.namespace
	if refusal != "" {
		refuse(http.StatusForbidden, refusal, refusal)
		return
	}
	tool, _ := state.Policy.Tool(id.Tool)
	granted, denied := g.useGrant(r.Context(), state, h, tool, id.Name, useCall{Method: use.method, Host: use.host, Path: use.namespace, Intent: r.Header.Get(IntentHeader)}, &entry)
	if denied != nil {
		http.Error(w, denied.body, denied.status)
		return
	}
	signer, err := key.Signer(granted.secret.Value())
	if err != nil {
		// The load refuses such a key, so only a policy change between the load and now gets here.
		entry.Outcome, entry.Reason, entry.Status = audit.Error, "key unusable", http.StatusServiceUnavailable
		http.Error(w, "vakhter: the key of "+id.String()+" cannot sign: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	sig, err := signWithFlags(signer, req.Data, agent.SignatureFlags(req.Flags))
	if err != nil {
		entry.Outcome, entry.Reason, entry.Status = audit.Error, "sign failed", http.StatusBadGateway
		http.Error(w, "vakhter: the key of "+id.String()+" did not sign", http.StatusBadGateway)
		return
	}
	entry.Outcome, entry.Status = audit.Signed, http.StatusOK
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(SSHSignAnswer{Signature: ssh.Marshal(sig)})
}

// pickSSHGrant chooses which of the caller's secrets with the requested key
// signs: one whose limits allow the request, and of those, one that needs no
// approval on use. When none allows it, the refusal names each secret and
// its reason, and the first secret stands for the request in the audit log.
func pickSSHGrant(c policy.Caller, grants []policy.SSHGrantedKey, req SSHSignRequest) (policy.SSHGrantedKey, sshUse, string) {
	var reasons []string
	var pick policy.SSHGrantedKey
	var pickUse sshUse
	found := false
	for _, g := range grants {
		use, refusal := checkSSHUse(g.Key, req)
		if refusal != "" {
			reasons = append(reasons, g.ID.String()+": "+refusal)
			continue
		}
		if !found || (c.Grants[pick.ID].Approval.Needed() && !c.Grants[g.ID].Approval.Needed()) {
			pick, pickUse, found = g, use, true
		}
	}
	if found {
		return pick, pickUse, ""
	}
	use, _ := checkSSHUse(grants[0].Key, req)
	return grants[0], use, strings.Join(reasons, "; ")
}

// signWithFlags signs as the agent protocol asks: an RSA key signs with the
// SHA-2 hash that the flags name, and SHA-1 with none.
func signWithFlags(signer ssh.Signer, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if as, ok := signer.(ssh.AlgorithmSigner); ok && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		switch {
		case flags&agent.SignatureFlagRsaSha512 != 0:
			return as.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
		case flags&agent.SignatureFlagRsaSha256 != 0:
			return as.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA256)
		}
	}
	return signer.Sign(rand.Reader, data)
}

// sshUse is what a sign request is for, in words for the audit log and the
// phone.
type sshUse struct {
	method string // "ssh-login" or "sshsig"; empty when the data is neither
	// host is the name of the host in the key's limits, else the fingerprint
	// of the host key that the session is bound to, else empty.
	host      string
	namespace string // of an sshsig signature
}

// sessionBind is the content of a session-bind@openssh.com message: OpenSSH
// 8.9 and later sends it to the agent after the key exchange, with the
// server's signature of the session ID. Forwarding is set on the bind of an
// agent connection that ssh -A forwards to the server.
type sessionBind struct {
	HostKey    []byte
	SessionID  []byte
	Signature  []byte
	Forwarding bool
}

// userauthRequest is the data that a client signs for a publickey login
// (RFC 4252, section 7). The hostbound method of OpenSSH adds the server's
// host key in Rest.
type userauthRequest struct {
	SessionID []byte
	Type      byte
	User      string
	Service   string
	Method    string
	HasSig    bool
	Algorithm string
	PublicKey []byte
	Rest      []byte `ssh:"rest"`
}

const (
	msgUserauthRequest = 50
	hostboundMethod    = "publickey-hostbound-v00@openssh.com"
	sshsigMagic        = "SSHSIG"
)

// sshsigData is the data that ssh-keygen -Y sign signs, after the magic.
type sshsigData struct {
	Namespace string
	Reserved  []byte
	HashAlg   string
	Hash      []byte
}

// checkSSHUse says what the request is for, and why the key may not sign it,
// or "" when it may. Each session-bind must carry a valid signature of its
// host key. A forwarded agent gets no signature. A login must be one with
// the key itself; when the agent connection is bound, it must be for the
// bound session and host key; and a key limited to hosts signs only a bound
// login to one of them.
func checkSSHUse(key policy.SSHKey, req SSHSignRequest) (sshUse, string) {
	var use sshUse
	binds := make([]sessionBind, len(req.Binds))
	var lastHost ssh.PublicKey
	for i, raw := range req.Binds {
		b := &binds[i]
		if err := ssh.Unmarshal(raw, b); err != nil {
			return use, "a session-bind cannot be read"
		}
		hostKey, err := ssh.ParsePublicKey(b.HostKey)
		if err != nil {
			return use, "a session-bind names no host key"
		}
		var sig ssh.Signature
		if err := ssh.Unmarshal(b.Signature, &sig); err != nil || hostKey.Verify(b.SessionID, &sig) != nil {
			return use, "a session-bind has no valid signature of its host key"
		}
		lastHost = hostKey
	}
	if lastHost != nil {
		use.host = ssh.FingerprintSHA256(lastHost)
	}

	if data, ok := bytes.CutPrefix(req.Data, []byte(sshsigMagic)); ok {
		var sig sshsigData
		if err := ssh.Unmarshal(data, &sig); err != nil {
			return use, "the sshsig data cannot be read"
		}
		use.method, use.namespace = "sshsig", sig.Namespace
		if len(use.namespace) > 64 {
			use.namespace = use.namespace[:64]
		}
		if !key.SignsIn(sig.Namespace) {
			return use, "the key does not sign in namespace " + strconv.Quote(use.namespace)
		}
		return use, forwardedRefusal(binds)
	}

	var login userauthRequest
	if err := ssh.Unmarshal(req.Data, &login); err != nil || login.Type != msgUserauthRequest || !login.HasSig ||
		login.Service != "ssh-connection" || (login.Method != "publickey" && login.Method != hostboundMethod) {
		return use, "the data is neither a login nor an sshsig signature"
	}
	use.method = "ssh-login"
	switch {
	case !key.SignsLogins():
		return use, "the key signs no login"
	case !bytes.Equal(login.PublicKey, req.Blob):
		return use, "the login names another key"
	}
	if len(binds) > 0 {
		last := binds[len(binds)-1]
		if !bytes.Equal(last.SessionID, login.SessionID) {
			return use, "the login is not for the session that the agent connection is bound to"
		}
		if login.Method == hostboundMethod {
			var bound struct{ HostKey []byte }
			if err := ssh.Unmarshal(login.Rest, &bound); err != nil || !bytes.Equal(bound.HostKey, last.HostKey) {
				return use, "the login names another host key than the bound session"
			}
		}
	}
	if len(key.Hosts) > 0 {
		if lastHost == nil {
			return use, "the key is limited to hosts, and the agent connection has no session-bind (OpenSSH 8.9 or later sends one)"
		}
		name, ok := key.HostOf(lastHost)
		if !ok {
			return use, "host key " + use.host + " is not a key of a host that the key may log in to"
		}
		use.host = name
	}
	return use, forwardedRefusal(binds)
}

// forwardedRefusal refuses a signature through a forwarded agent: a process
// on the far host would then sign with a key of this machine.
func forwardedRefusal(binds []sessionBind) string {
	for _, b := range binds {
		if b.Forwarding {
			return "the agent connection is forwarded (ssh -A), and the gateway signs for no forwarded agent"
		}
	}
	return ""
}

// bearerToken reads the gateway token of a request to the gateway itself. It
// answers 401 when there is none.
func bearerToken(w http.ResponseWriter, r *http.Request, entry *audit.Entry) (string, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	token = strings.TrimSpace(token)
	if !ok || token == "" {
		entry.Outcome, entry.Reason, entry.Status = audit.Refused, "no gateway token", http.StatusUnauthorized
		http.Error(w, "vakhter: a valid gateway token is required", http.StatusUnauthorized)
		return "", false
	}
	return token, true
}
