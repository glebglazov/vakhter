package approval

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
)

// PublicKey is the public half of a key that an app made in the secure chip.
// The chip makes only P-256 keys. The zero value is no key, and checks
// nothing.
type PublicKey struct {
	point [65]byte // uncompressed: 4, X, Y; x963Representation in CryptoKit
}

// KeyID names an approve key: the SHA-256 of its point.
type KeyID struct{ Hash }

const (
	keyPrefix    = "p256:"
	uncompressed = 4
)

// ParsePublic reads a key as String writes it: "p256:" and the 65 bytes of the
// point in standard base64.
func ParsePublic(s string) (PublicKey, error) {
	b64, ok := strings.CutPrefix(s, keyPrefix)
	if !ok {
		return PublicKey{}, errors.New("a key of an app starts with " + keyPrefix)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return PublicKey{}, errors.New("a key of an app is not base64")
	}
	// NewPublicKey refuses a point that is not on the curve.
	if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
		return PublicKey{}, errors.New("a key of an app is not a P-256 point")
	}
	return PublicKey{[65]byte(raw)}, nil
}

func (p PublicKey) IsZero() bool { return p.point[0] != uncompressed }

func (p PublicKey) ID() KeyID { return KeyID{sha256.Sum256(p.point[:])} }

func (p PublicKey) String() string {
	if p.IsZero() {
		return ""
	}
	return keyPrefix + base64.StdEncoding.EncodeToString(p.point[:])
}

func (p PublicKey) MarshalText() ([]byte, error) {
	if p.IsZero() {
		return nil, errors.New("a key of an app is empty")
	}
	return []byte(p.String()), nil
}

func (p *PublicKey) UnmarshalText(text []byte) error {
	k, err := ParsePublic(string(text))
	if err != nil {
		return err
	}
	*p = k
	return nil
}

func (p PublicKey) verify(digest Hash, sig []byte) bool {
	if p.IsZero() {
		return false
	}
	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(p.point[1:33]),
		Y:     new(big.Int).SetBytes(p.point[33:]),
	}
	return ecdsa.VerifyASN1(pub, digest[:], sig)
}

// ECDSA gives the key in the form that crypto/x509 takes.
func (p PublicKey) ECDSA() *ecdsa.PublicKey {
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(p.point[1:33]), Y: new(big.Int).SetBytes(p.point[33:])}
}

// PublicOf is the key in a certificate. It refuses a key that is not P-256.
func PublicOf(key any) (PublicKey, error) {
	k, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return PublicKey{}, errors.New("not a P-256 key")
	}
	e, err := k.ECDH()
	if err != nil || e.Curve() != ecdh.P256() {
		return PublicKey{}, errors.New("not a P-256 key")
	}
	return PublicKey{[65]byte(e.Bytes())}, nil
}

// Point is the uncompressed point, 65 bytes.
func (p PublicKey) Point() []byte { return p.point[:] }
