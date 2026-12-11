package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// SSHKey is what the policy says of the private key of an ssh secret. The
// public key is not a secret, so it is in the policy: the person who approves
// sees which key a change names, and the gateway refuses a private key that
// does not match it.
//
// Hosts and Namespaces are the limits of the key. With neither, the key signs
// a login to any host and an sshsig signature in any namespace. With one or
// both, the key signs only what they name: Hosts alone gives logins to those
// hosts and no sshsig signature, and Namespaces alone gives sshsig signatures
// in those namespaces and no login.
type SSHKey struct {
	PublicKey  string    // authorized_keys form with no comment: "ssh-ed25519 AAAA…"
	Hosts      []SSHHost // sorted by name
	Namespaces []string  // sorted
}

// SSHHost is a host that a key may log in to: a name for the audit log and
// the phone, and the host keys that the server shows in session-bind. The
// keys are the right; the name is only a label.
type SSHHost struct {
	Name string
	Keys []string // authorized_keys form with no comment, sorted
}

// Limited says whether the key signs only what its limits name.
func (k SSHKey) Limited() bool { return len(k.Hosts) > 0 || len(k.Namespaces) > 0 }

// SignsLogins says whether the key may sign a login at all.
func (k SSHKey) SignsLogins() bool { return !k.Limited() || len(k.Hosts) > 0 }

// SignsIn says whether the key may sign sshsig data of the namespace.
func (k SSHKey) SignsIn(namespace string) bool {
	return !k.Limited() || slices.Contains(k.Namespaces, namespace)
}

// HostOf names the host of the limits that has this host key.
func (k SSHKey) HostOf(hostKey ssh.PublicKey) (string, bool) {
	text := authorizedText(hostKey)
	for _, h := range k.Hosts {
		if slices.Contains(h.Keys, text) {
			return h.Name, true
		}
	}
	return "", false
}

// Fingerprint is the SHA256 fingerprint of the public key, as ssh-keygen -l
// prints it, with the key type in front.
func (k SSHKey) Fingerprint() string { return keyFingerprint(k.PublicKey) }

// Signer parses the private key that the gateway holds for this secret and
// checks that it is the key of PublicKey. The error never holds key material:
// it is one of a few fixed texts.
func (k SSHKey) Signer(private string) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey([]byte(private))
	var missing *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &missing):
		return nil, errors.New("the private key has a passphrase; store it with none")
	case err != nil:
		return nil, errors.New("the value is not an OpenSSH, PKCS#8, PKCS#1 or SEC 1 private key of type ed25519, ecdsa or rsa")
	case authorizedText(signer.PublicKey()) != k.PublicKey:
		return nil, fmt.Errorf("the private key is %s, and public_key is %s", keyFingerprint(authorizedText(signer.PublicKey())), k.Fingerprint())
	}
	return signer, nil
}

// UsesText says what the key signs, in words for the prompt and policy show.
func (k SSHKey) UsesText() string {
	if !k.Limited() {
		return "logins to any host and sshsig in any namespace"
	}
	var uses []string
	if len(k.Hosts) > 0 {
		var names []string
		for _, h := range k.Hosts {
			names = append(names, h.Name)
		}
		uses = append(uses, "logins to "+strings.Join(names, ", "))
	}
	if len(k.Namespaces) > 0 {
		uses = append(uses, "sshsig in namespace "+strings.Join(k.Namespaces, ", "))
	}
	return strings.Join(uses, " and ")
}

// authorizedText is a public key in the form that the policy keeps.
func authorizedText(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func keyFingerprint(text string) string {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil {
		return text
	}
	return key.Type() + " " + ssh.FingerprintSHA256(key)
}

// namespaceName is the shape of an sshsig namespace, such as git or file, or
// a domain-based name such as profile@example.com.
var namespaceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._-]*$`)

// parseAuthorized reads one key in authorized_keys or known_hosts-key form
// ("type base64 [comment]") and gives it with no comment.
func parseAuthorized(text string) (string, error) {
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil || len(strings.TrimSpace(string(rest))) > 0 {
		return "", fmt.Errorf("%q is not one public key such as \"ssh-ed25519 AAAA…\"", text)
	}
	if _, isCert := key.(*ssh.Certificate); isCert {
		return "", fmt.Errorf("%q is a certificate: give the plain public key", text)
	}
	return authorizedText(key), nil
}

func checkSSHTool(t *Tool, ft fileTool) error {
	name, path := t.Name, t.File
	switch {
	case ft.Connect != nil:
		return fmt.Errorf("policy %s: tool %s: connect: a tool of kind ssh has no host to connect to", path, name)
	case len(ft.Hosts) > 0:
		return fmt.Errorf("policy %s: tool %s: hosts: a tool of kind ssh serves no host; limit a secret with its own hosts:", path, name)
	case ft.Header != "":
		return fmt.Errorf("policy %s: tool %s: header: a tool of kind ssh has no header", path, name)
	case ft.Token != nil:
		return fmt.Errorf("policy %s: tool %s: token: a tool of kind ssh has no token place", path, name)
	}
	t.SSH = map[string]SSHKey{}
	return checkSecrets(t, ft, func(sname string, fs fileSecret) error {
		at := fmt.Sprintf("policy %s: tool %s: secret %s", path, name, sname)
		if fs.PublicKey == "" {
			return fmt.Errorf("%s: public_key: is required, the public half of the key, such as \"ssh-ed25519 AAAA…\"", at)
		}
		pub, err := parseAuthorized(fs.PublicKey)
		if err != nil {
			return fmt.Errorf("%s: public_key: %w", at, err)
		}
		key := SSHKey{PublicKey: pub}
		for _, host := range sortedNames(fs.SSHHosts) {
			if !hostName.MatchString(host) {
				return fmt.Errorf("%s: hosts: %q must be a lowercase host name with no port", at, host)
			}
			if len(fs.SSHHosts[host]) == 0 {
				return fmt.Errorf("%s: hosts: %s: must list at least one host key, as known_hosts or ssh-keyscan shows it", at, host)
			}
			h := SSHHost{Name: host}
			for _, text := range fs.SSHHosts[host] {
				k, err := parseAuthorized(text)
				if err != nil {
					return fmt.Errorf("%s: hosts: %s: %w", at, host, err)
				}
				if slices.Contains(h.Keys, k) {
					return fmt.Errorf("%s: hosts: %s: the key %s is listed twice", at, host, keyFingerprint(k))
				}
				h.Keys = append(h.Keys, k)
			}
			slices.Sort(h.Keys)
			key.Hosts = append(key.Hosts, h)
		}
		if fs.Namespaces != nil && len(fs.Namespaces) == 0 {
			return fmt.Errorf("%s: namespaces: must list at least one namespace, such as git, or be left out", at)
		}
		for _, ns := range fs.Namespaces {
			if !namespaceName.MatchString(ns) {
				return fmt.Errorf("%s: namespaces: %q is not an sshsig namespace such as git", at, ns)
			}
			if slices.Contains(key.Namespaces, ns) {
				return fmt.Errorf("%s: namespaces: %s is listed twice", at, ns)
			}
			key.Namespaces = append(key.Namespaces, ns)
		}
		slices.Sort(key.Namespaces)
		t.SSH[sname] = key
		return nil
	})
}

// checkSSHGrants refuses two granted secrets of one caller with the same
// public key: the agent protocol names a key by its public half, so the
// gateway could not tell which grant a signature uses.
func (p Policy) checkSSHGrants(c Caller) error {
	seen := map[string]SecretID{}
	for _, tool := range sortedNames(c.Grants) {
		t, _ := p.Tool(tool)
		for _, secret := range c.Grants[tool] {
			key, ok := t.SSH[secret]
			if !ok {
				continue
			}
			id := SecretID{Tool: tool, Name: secret}
			if other, dup := seen[key.PublicKey]; dup {
				return fmt.Errorf("policy %s: caller %s: grants %s and %s have the same public key %s; grant one of them", c.File, c.Name, other, id, key.Fingerprint())
			}
			seen[key.PublicKey] = id
		}
	}
	return nil
}

// SSHGrant finds the granted secret of an ssh tool whose public key is pub,
// in the wire form of the agent protocol.
func (p Policy) SSHGrant(c Caller, pub []byte) (SecretID, SSHKey, bool) {
	key, err := ssh.ParsePublicKey(pub)
	if err != nil {
		return SecretID{}, SSHKey{}, false
	}
	text := authorizedText(key)
	for _, id := range p.SSHGrants(c) {
		t, _ := p.Tool(id.Tool)
		if k := t.SSH[id.Name]; k.PublicKey == text {
			return id, k, true
		}
	}
	return SecretID{}, SSHKey{}, false
}

// SSHGrants lists the secrets of ssh tools that c has a grant for, sorted.
func (p Policy) SSHGrants(c Caller) []SecretID {
	var out []SecretID
	for _, t := range p.Tools {
		if t.Kind != ToolSSH {
			continue
		}
		for _, name := range c.Grants[t.Name] {
			out = append(out, SecretID{Tool: t.Name, Name: name})
		}
	}
	return out
}

// meetSSH keeps the uses that both keys give. A public key that differs
// stays old's, so the loaded private key of next does not match and the
// secret does not load until a proof. It reports false when no use is left.
func meetSSH(old, next SSHKey) (SSHKey, bool) {
	k := old
	switch {
	case !next.Limited():
	case !old.Limited():
		k.Hosts, k.Namespaces = next.Hosts, next.Namespaces
	default:
		k.Hosts = nil
		for _, oh := range old.Hosts {
			i := slices.IndexFunc(next.Hosts, func(h SSHHost) bool { return h.Name == oh.Name })
			if i < 0 {
				continue
			}
			keys := slices.DeleteFunc(slices.Clone(oh.Keys), func(key string) bool { return !slices.Contains(next.Hosts[i].Keys, key) })
			if len(keys) > 0 {
				k.Hosts = append(k.Hosts, SSHHost{Name: oh.Name, Keys: keys})
			}
		}
		k.Namespaces = slices.DeleteFunc(slices.Clone(old.Namespaces), func(ns string) bool { return !slices.Contains(next.Namespaces, ns) })
		if len(k.Namespaces) == 0 {
			k.Namespaces = nil
		}
	}
	return k, k.Limited() || !old.Limited() && !next.Limited()
}

// compareSSH covers the ssh fields of a secret that both policies have. A
// new public key is an addition. A use that only next gives is an addition,
// and a use that only old gives is a removal; no limits is every use.
func (d *Diff) compareSSH(tool, secret string, old, next SSHKey) {
	if old.PublicKey != next.PublicKey {
		d.add("~tool %s: secret %s public_key %s -> %s", tool, secret, old.Fingerprint(), next.Fingerprint())
	}
	switch {
	case !old.Limited() && !next.Limited():
	case !next.Limited():
		d.add("+tool %s: secret %s loses its limits, so it signs %s", tool, secret, next.UsesText())
	case !old.Limited():
		d.remove("-tool %s: secret %s gets limits, so it signs only %s", tool, secret, next.UsesText())
	default:
		for _, line := range hostKeysNotIn(next.Hosts, old.Hosts) {
			d.add("+tool %s: secret %s signs logins to %s", tool, secret, line)
		}
		for _, line := range hostKeysNotIn(old.Hosts, next.Hosts) {
			d.remove("-tool %s: secret %s no longer signs logins to %s", tool, secret, line)
		}
		for _, ns := range next.Namespaces {
			if !slices.Contains(old.Namespaces, ns) {
				d.add("+tool %s: secret %s signs sshsig in namespace %s", tool, secret, ns)
			}
		}
		for _, ns := range old.Namespaces {
			if !slices.Contains(next.Namespaces, ns) {
				d.remove("-tool %s: secret %s no longer signs sshsig in namespace %s", tool, secret, ns)
			}
		}
	}
}

// hostKeysNotIn names each host key of a that b does not give for the same
// host name, as "github.com (host key ssh-ed25519 SHA256:…)".
func hostKeysNotIn(a, b []SSHHost) []string {
	var out []string
	for _, h := range a {
		i := slices.IndexFunc(b, func(o SSHHost) bool { return o.Name == h.Name })
		for _, key := range h.Keys {
			if i < 0 || !slices.Contains(b[i].Keys, key) {
				out = append(out, fmt.Sprintf("%s (host key %s)", h.Name, keyFingerprint(key)))
			}
		}
	}
	return out
}

// sshNote tells the person who approves which key a new ssh secret is and
// what it signs. It is empty for a secret of another kind.
func sshNote(k SSHKey) string {
	if k.PublicKey == "" {
		return ""
	}
	return fmt.Sprintf(", key %s, signs %s", k.Fingerprint(), k.UsesText())
}

// fileHosts is the hosts: of an ssh secret as a policy file writes it.
func (k SSHKey) fileHosts() map[string][]string {
	if len(k.Hosts) == 0 {
		return nil
	}
	out := map[string][]string{}
	for _, h := range k.Hosts {
		out[h.Name] = h.Keys
	}
	return out
}
