// Package approvaltest signs approvals for tests, with a key in memory in
// place of the one in the secure chip of a device.
package approvaltest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	h := s.Hash()
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, h[:])
	if err != nil {
		k.t.Fatal(err)
	}
	s.Sig = sig
	return s
}
