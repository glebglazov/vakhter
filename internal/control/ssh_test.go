package control

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/secrets"
	"golang.org/x/crypto/ssh"
)

// sshKeyPair is an ed25519 key from one seed byte: its public key as the
// policy writes it, and its private key as 1Password gives it.
func sshKeyPair(t *testing.T, seed byte) (public, private string) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(append(make([]byte, 31), seed))
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestAnSSHKeyThatIsNotItsPublicKeyFailsTheLoadOfThatSecretOnly(t *testing.T) {
	pubA, privA := sshKeyPair(t, 1)
	pubB, _ := sshKeyPair(t, 2)
	_, privC := sshKeyPair(t, 3)
	pol := `
sources:
  personal: {kind: 1password, account: my.1password.com, read_by: owner}
tools:
  ssh:
    kind: ssh
    secrets:
      a: {reference: op://Private/a/private_key, public_key: ` + pubA + `}
      b: {reference: op://Private/b/private_key, public_key: ` + pubB + `}
callers:
  gleb: {kind: human, grants: {ssh/a: free, ssh/b: free}}
`
	r := newRig(t, map[string]string{"all.yaml": pol}, func(c *Config) { c.Resolve = (&readLog{}).resolve })
	res, _ := r.load(t, LoadArgs{Values: []LoadValue{
		{Source: "personal", Reference: "op://Private/a/private_key", Value: privA},
		{Source: "personal", Reference: "op://Private/b/private_key", Value: privC},
	}})
	if res.Loaded["personal"] != 1 || len(res.Failed) != 1 || !strings.HasPrefix(res.Failed[0], "ssh/b (op://Private/b/private_key in personal): the private key is ssh-ed25519 SHA256:") {
		t.Fatalf("result: %+v", res)
	}
	for _, line := range strings.Split(privC, "\n")[1:3] {
		if strings.Contains(res.Failed[0], line[:16]) {
			t.Fatalf("the failure holds key material: %q", res.Failed[0])
		}
	}
	if v, ok := r.held(secrets.ID{Tool: "ssh", Name: "a"}); !ok || v != privA {
		t.Fatal("the good key is not held")
	}
	if _, ok := r.held(secrets.ID{Tool: "ssh", Name: "b"}); ok {
		t.Fatal("a key that is not its public key is held")
	}
}
