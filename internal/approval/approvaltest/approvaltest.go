// Package approvaltest signs approvals for tests, with a key in memory in
// place of the one in the secure chip of a device.
package approvaltest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
)

// Key is one key of an app.
type Key struct {
	t    testing.TB
	priv *ecdsa.PrivateKey
}

func NewKey(t testing.TB) Key {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Key{t, priv}
}

func (k Key) Public() approval.PublicKey {
	k.t.Helper()
	pub, err := k.priv.PublicKey.ECDH()
	if err != nil {
		k.t.Fatal(err)
	}
	p, err := approval.ParsePublic("p256:" + base64.StdEncoding.EncodeToString(pub.Bytes()))
	if err != nil {
		k.t.Fatal(err)
	}
	return p
}

// Signer is for a certificate, which crypto/x509 signs by itself.
func (k Key) Signer() crypto.Signer { return k.priv }

// Sign signs the JSON of body.
func (k Key) Sign(kind approval.Kind, body any) approval.Signed {
	k.t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		k.t.Fatal(err)
	}
	return k.SignBytes(kind, b)
}

func (k Key) SignBytes(kind approval.Kind, body []byte) approval.Signed {
	k.t.Helper()
	s := approval.Signed{Kind: kind, Body: body, By: k.Public().ID()}
	s.Sig = k.sign(s.Message())
	return s
}

// Call signs a call, with k as the read key.
func (k Key) Call(c approval.Call) approval.SignedCall {
	k.t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		k.t.Fatal(err)
	}
	s := approval.SignedCall{Payload: b, By: k.Public().ID()}
	s.Sig = k.sign(s.Message())
	return s
}

func (k Key) sign(message []byte) []byte {
	k.t.Helper()
	h := sha256.Sum256(message)
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, h[:])
	if err != nil {
		k.t.Fatal(err)
	}
	return sig
}
