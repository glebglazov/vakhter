// Package gatewaykey is the Ed25519 key pair of one gateway. The policy lists
// the public half of each gateway, so a gateway can check that a request or a
// set of values came from the gateway that the policy names, and not from a
// process that only shares its tailnet address.
package gatewaykey

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Key is the private key of this gateway.
type Key struct{ priv ed25519.PrivateKey }

// PublicKey is the public half, as the policy names it.
type PublicKey struct{ pub ed25519.PublicKey }

const prefix = "ed25519:"

// LoadOrCreate reads the key at path, or makes one and writes it there with
// mode 0600. Two runs give the same key: the policy of every other gateway
// names the public half, so a new key would make them all refuse this one.
func LoadOrCreate(path string) (Key, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return create(path)
	}
	if err != nil {
		return Key{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return Key{}, fmt.Errorf("%s does not hold a gateway key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	priv, ok := k.(ed25519.PrivateKey)
	if err != nil || !ok {
		return Key{}, fmt.Errorf("%s does not hold a gateway key", path)
	}
	return Key{priv}, nil
}

func create(path string) (Key, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return Key{}, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Key{}, err
	}
	tmp, err := os.CreateTemp(dir, ".gateway-key-*") // mode 0600
	if err != nil {
		return Key{}, err
	}
	defer os.Remove(tmp.Name())
	if err := pem.Encode(tmp, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		tmp.Close()
		return Key{}, err
	}
	if err := tmp.Close(); err != nil {
		return Key{}, err
	}
	// Link, not rename: two first starts at once keep the key that came first.
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return LoadOrCreate(path)
		}
		return Key{}, err
	}
	return Key{priv}, nil
}

// Public is the half that the policy lists.
func (k Key) Public() PublicKey { return PublicKey{k.priv.Public().(ed25519.PublicKey)} }

// ParsePublic reads a key as String writes it: "ed25519:" and the 32 bytes in
// standard base64.
func ParsePublic(s string) (PublicKey, error) {
	b64, ok := strings.CutPrefix(s, prefix)
	if !ok {
		return PublicKey{}, fmt.Errorf("a gateway key starts with %s, got %q", prefix, s)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return PublicKey{}, fmt.Errorf("gateway key %q is not %d bytes of base64", s, ed25519.PublicKeySize)
	}
	return PublicKey{ed25519.PublicKey(raw)}, nil
}

func (p PublicKey) String() string {
	if p.pub == nil {
		return ""
	}
	return prefix + base64.StdEncoding.EncodeToString(p.pub)
}

// Equal reports whether p and o are the same key.
func (p PublicKey) Equal(o PublicKey) bool { return p.pub.Equal(o.pub) }
