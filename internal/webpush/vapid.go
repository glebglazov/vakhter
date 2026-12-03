package webpush

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

var b64 = base64.RawURLEncoding

// VAPIDKey is the gateway's own P-256 key pair. The push service learns the
// public half from each request and checks that each request is signed by it.
type VAPIDKey struct{ priv *ecdsa.PrivateKey }

// LoadOrCreateVAPID reads the key at path, or makes one and writes it there
// with mode 0600. Two runs give the same key: the subscriptions of the phones
// are bound to the public half, so a new key would orphan them all.
func LoadOrCreateVAPID(path string) (*VAPIDKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return createVAPID(path)
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s does not hold a VAPID key", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	priv, ok := key.(*ecdsa.PrivateKey)
	if err != nil || !ok || priv.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%s does not hold a VAPID key", path)
	}
	return &VAPIDKey{priv}, nil
}

func createVAPID(path string) (*VAPIDKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".push-vapid-*") // mode 0600
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if err := pem.Encode(tmp, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return nil, err
	}
	return &VAPIDKey{priv}, nil
}

// Public is the uncompressed point that the page gives to
// pushManager.subscribe as applicationServerKey.
func (k *VAPIDKey) Public() []byte {
	pub, _ := k.priv.PublicKey.ECDH()
	return pub.Bytes()
}

// authorization makes the value of the Authorization header of RFC 8292: an
// ES256 token for the push service at endpoint, and the public key.
func (k *VAPIDKey) authorization(endpoint *url.URL, subject string, now time.Time) (string, error) {
	claims, err := json.Marshal(map[string]any{
		"aud": endpoint.Scheme + "://" + endpoint.Host,
		"exp": now.Add(12 * time.Hour).Unix(), // the RFC allows at most 24 hours
		"sub": subject,
	})
	if err != nil {
		return "", err
	}
	signing := b64.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`)) + "." + b64.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64) // r and s, each 32 bytes, as JWS wants
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return "vapid t=" + signing + "." + b64.EncodeToString(sig) + ", k=" + b64.EncodeToString(k.Public()), nil
}
