package policy

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// testSSHKey is an ed25519 key made from one seed byte, so a test document
// can name it and a test can sign with it.
func testSSHKey(seed byte) (ssh.Signer, string) {
	priv := ed25519.NewKeyFromSeed(append(make([]byte, 31), seed))
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		panic(err)
	}
	return signer, authorizedText(signer.PublicKey())
}

// testPrivatePEM is the private key of testSSHKey(seed) as PKCS#8 PEM, the form
// that 1Password gives for the private key field of an SSH key item.
func testPrivatePEM(seed byte) string {
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(append(make([]byte, 31), seed)))
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// sshDoc is base with an ssh tool: github signs logins to github.com, and
// signing signs sshsig in the git namespace.
func sshDoc(t *testing.T) string {
	_, user := testSSHKey(1)
	_, signing := testSSHKey(2)
	_, host := testSSHKey(10)
	_, host2 := testSSHKey(11)
	tool := `  ssh:
    kind: ssh
    secrets:
      github:
        reference: op://Private/github-ssh/private_key
        public_key: ` + user + ` gleb@mac
        hosts:
          github.com: ["` + host + `"]
          gitlab.com: ["` + host2 + `"]
      signing:
        reference: op://Private/signing/private_key
        public_key: ` + signing + `
        namespaces: [git]
`
	return edit(t, base, "callers:", tool+"callers:", "grants: {github: [agent, work]}}", "grants: {github: [agent, work], ssh: [github, signing]}}")
}

func sshPairs(t *testing.T) []pair {
	doc := sshDoc(t)
	_, host := testSSHKey(10)
	_, other := testSSHKey(12)
	_, signing := testSSHKey(2)
	_, rotated := testSSHKey(3)
	fp := func(text string) string { return keyFingerprint(text) }
	noGitlab := edit(t, doc, "          gitlab.com: [\""+mustKey(11)+"\"]\n", "")
	unlimited := edit(t, doc, "        namespaces: [git]\n", "")
	return []pair{
		{name: "ssh tool same", old: doc, next: doc},
		{name: "ssh tool added", old: base, next: doc, additions: []string{
			"+caller gleb: grant ssh/github",
			"+caller gleb: grant ssh/signing",
			"+tool ssh: secret github reads op://Private/github-ssh/private_key, key " + fp(mustKey(1)) + ", signs logins to github.com, gitlab.com",
			"+tool ssh: secret signing reads op://Private/signing/private_key, key " + fp(signing) + ", signs sshsig in namespace git",
		}},
		{name: "ssh host removed", old: doc, next: noGitlab,
			removals: []string{"-tool ssh: secret github no longer signs logins to gitlab.com (host key " + fp(mustKey(11)) + ")"}},
		{name: "ssh host added", old: noGitlab, next: doc,
			additions: []string{"+tool ssh: secret github signs logins to gitlab.com (host key " + fp(mustKey(11)) + ")"}},
		{name: "ssh host key swapped", old: doc, next: edit(t, doc, host, other),
			removals:  []string{"-tool ssh: secret github no longer signs logins to github.com (host key " + fp(host) + ")"},
			additions: []string{"+tool ssh: secret github signs logins to github.com (host key " + fp(other) + ")"}},
		{name: "ssh limits dropped", old: doc, next: unlimited,
			additions: []string{"+tool ssh: secret signing loses its limits, so it signs logins to any host and sshsig in any namespace"}},
		{name: "ssh limits set", old: unlimited, next: doc,
			removals: []string{"-tool ssh: secret signing gets limits, so it signs only sshsig in namespace git"}},
		{name: "ssh namespace added", old: doc, next: edit(t, doc, "[git]", "[file, git]"),
			additions: []string{"+tool ssh: secret signing signs sshsig in namespace file"}},
		{name: "ssh login limit becomes a namespace limit", old: doc,
			next:      edit(t, doc, "        hosts:\n          github.com: [\""+host+"\"]\n          gitlab.com: [\""+mustKey(11)+"\"]\n", "        namespaces: [git]\n", "grants: {github: [agent, work], ssh: [github, signing]}}", "grants: {github: [agent, work], ssh: github}}"),
			removals:  []string{"-caller gleb: grant ssh/signing", "-tool ssh: secret github no longer signs logins to github.com (host key " + fp(host) + ")", "-tool ssh: secret github no longer signs logins to gitlab.com (host key " + fp(mustKey(11)) + ")"},
			additions: []string{"+tool ssh: secret github signs sshsig in namespace git"}},
		{name: "ssh key rotated", old: doc, next: edit(t, doc, signing, rotated),
			additions: []string{"~tool ssh: secret signing public_key " + fp(signing) + " -> " + fp(rotated)}},
	}
}

func mustKey(seed byte) string {
	_, text := testSSHKey(seed)
	return text
}

func TestAnSSHToolLoadsItsKeysAndLimits(t *testing.T) {
	p := parse(t, sshDoc(t))
	tool, _ := p.Tool("ssh")
	gh, sig := tool.SSH["github"], tool.SSH["signing"]
	if tool.Kind != ToolSSH || len(tool.Hosts) != 0 || !tool.Token.IsZero() {
		t.Fatalf("tool %+v", tool)
	}
	if gh.PublicKey != mustKey(1) || !gh.SignsLogins() || gh.SignsIn("git") || len(gh.Hosts) != 2 || gh.Hosts[0].Name != "github.com" {
		t.Fatalf("github %+v", gh)
	}
	hostSigner, _ := testSSHKey(10)
	if name, ok := gh.HostOf(hostSigner.PublicKey()); !ok || name != "github.com" {
		t.Fatalf("host of github's key: %q %v", name, ok)
	}
	if other, _ := testSSHKey(12); func() bool { _, ok := gh.HostOf(other.PublicKey()); return ok }() {
		t.Fatal("a host key outside the limits names a host")
	}
	if sig.SignsLogins() || !sig.SignsIn("git") || sig.SignsIn("file") {
		t.Fatalf("signing %+v", sig)
	}
	gleb, _ := p.Caller("gleb")
	if got := p.SSHGrantsOf(gleb, []byte("not a key")); len(got) != 0 {
		t.Fatalf("a blob that is no key found %+v", got)
	}
	signer, _ := testSSHKey(2)
	if got := p.SSHGrantsOf(gleb, signer.PublicKey().Marshal()); len(got) != 1 || got[0].ID.String() != "ssh/signing" {
		t.Fatalf("grant of the signing key: %+v", got)
	}
	coding, _ := p.Caller("coding")
	if got := p.SSHGrantsOf(coding, signer.PublicKey().Marshal()); len(got) != 0 {
		t.Fatal("a caller with no grant finds the key")
	}
}

func TestACallerMayHoldSeveralSecretsWithOneKey(t *testing.T) {
	doc := edit(t, sshDoc(t), "public_key: "+mustKey(2), "public_key: "+mustKey(1))
	p, err := LoadFiles(map[string][]byte{"p.yaml": []byte(doc)})
	if err != nil {
		t.Fatal(err)
	}
	gleb, _ := p.Caller("gleb")
	signer, _ := testSSHKey(1)
	got := p.SSHGrantsOf(gleb, signer.PublicKey().Marshal())
	if len(got) != 2 || got[0].ID.String() != "ssh/github" || got[1].ID.String() != "ssh/signing" {
		t.Fatalf("grants of the shared key: %+v", got)
	}
}

func TestAnSSHToolRejects(t *testing.T) {
	doc := sshDoc(t)
	for name, c := range map[string]struct {
		pairs []string
		want  string
	}{
		"tool hosts":        {[]string{"    kind: ssh\n", "    kind: ssh\n    hosts: [github.com]\n"}, "a tool of kind ssh serves no host"},
		"header":            {[]string{"    kind: ssh\n", "    kind: ssh\n    header: Authorization\n"}, "a tool of kind ssh has no header"},
		"no public key":     {[]string{"        public_key: " + mustKey(2) + "\n", ""}, "secret signing: public_key: is required"},
		"bad public key":    {[]string{mustKey(2), "ssh-ed25519 nope"}, "secret signing: public_key:"},
		"host with no keys": {[]string{"gitlab.com: [\"" + mustKey(11) + "\"]", "gitlab.com: []"}, "hosts: gitlab.com: must list at least one host key"},
		"host with a port":  {[]string{"gitlab.com:", "\"gitlab.com:22\":"}, "must be a lowercase host name with no port"},
		"empty namespaces":  {[]string{"[git]", "[]"}, "namespaces: must list at least one namespace"},
		"bad namespace":     {[]string{"[git]", "[\"a b\"]"}, "is not an sshsig namespace"},
		"aws field":         {[]string{"        namespaces: [git]\n", "        namespaces: [git]\n        duration: 1h\n"}, "secret signing: duration is for tools of kind aws"},
		"ssh field on http": {[]string{"      agent: op://Gateway/github-agent/token\n", "      agent: {reference: op://Gateway/github-agent/token, namespaces: [git]}\n"}, "secret agent: namespaces is for tools of kind ssh"},
		"host key twice":    {[]string{"gitlab.com: [\"" + mustKey(11) + "\"]", "gitlab.com: [\"" + mustKey(11) + "\", \"" + mustKey(11) + "\"]"}, "is listed twice"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadFiles(map[string][]byte{"p.yaml": []byte(edit(t, doc, c.pairs...))})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestTheSignerOfAnSSHSecretIsItsPublicKeyAndNoErrorHoldsKeyMaterial(t *testing.T) {
	key := SSHKey{PublicKey: mustKey(2)}
	signer, err := key.Signer(testPrivatePEM(2))
	if err != nil || authorizedText(signer.PublicKey()) != key.PublicKey {
		t.Fatalf("signer %v", err)
	}
	for name, value := range map[string]string{
		"another key": testPrivatePEM(3),
		"not a key":   "-----BEGIN PRIVATE KEY-----\nAAAAsecretlookingbytes\n-----END PRIVATE KEY-----\n",
		"cut short":   testPrivatePEM(2)[:80],
	} {
		t.Run(name, func(t *testing.T) {
			_, err := key.Signer(value)
			if err == nil {
				t.Fatal("no error")
			}
			body := strings.Split(strings.TrimSpace(value), "\n")
			for _, line := range body[1 : len(body)-1] {
				if len(line) > 8 && strings.Contains(err.Error(), line[:8]) {
					t.Fatalf("error %q holds key material", err)
				}
			}
		})
	}
}
