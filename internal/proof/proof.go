// Package proof checks a WebAuthn passkey signature. It makes the gateway
// accept a signature only when the rpIdHash, the origin and the one-time
// challenge are its own, so a fake approval page cannot get a signature that
// the gateway accepts. It has no HTTP and no state, except the keys file.
package proof

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"time"
)

// Party is the relying party: the gateway's tailnet name.
type Party struct {
	ID     string // rpId, for example "mac.tail1234.ts.net"
	Origin string // for example "https://mac.tail1234.ts.net:7843"
}

// Key is one enrolled passkey, as the keys file keeps it.
type Key struct {
	ID        []byte    `json:"id"`         // credential ID
	PublicKey []byte    `json:"public_key"` // SPKI DER, P-256 (alg -7)
	SignCount uint32    `json:"sign_count"`
	Added     time.Time `json:"added"`
	Name      string    `json:"name"`
	// From is the tailnet IP that the registration came from. The approval
	// page accepts a proof only from this address. A key that an older
	// version enrolled has none, and cannot approve: enroll it again.
	From netip.Addr `json:"from,omitzero"`
}

// Registration is what the enroll page posts. The browser's getPublicKey()
// gives the key as SPKI, so no CBOR is parsed. Attestation is "none".
type Registration struct {
	ID, ClientDataJSON, AuthenticatorData, PublicKey []byte
	Algorithm                                        int // must be -7 (ES256)
}

// Assertion is what the approval page posts after the passkey signs.
type Assertion struct {
	ID, ClientDataJSON, AuthenticatorData, Signature []byte
}

const algES256 = -7

// Flags of the authenticator data.
const (
	flagUP = 0x01 // user present
	flagUV = 0x04 // user verified (Face ID)
	flagAT = 0x40 // attested credential data follows
)

// authData is the fixed part of the authenticator data: rpIdHash (32 bytes),
// flags (1 byte), signCount (4 bytes, big-endian). WebAuthn Level 2, 6.1.
type authData struct {
	rpIDHash  [32]byte
	flags     byte
	signCount uint32
	rest      []byte // attested credential data, when flagAT is set
}

func parseAuthData(b []byte) (authData, error) {
	var a authData
	if len(b) < 37 {
		return a, errors.New("authenticator data is too short")
	}
	copy(a.rpIDHash[:], b[:32])
	a.flags = b[32]
	a.signCount = binary.BigEndian.Uint32(b[33:37])
	a.rest = b[37:]
	return a, nil
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// checkCommon runs the checks that registration and assertion share: the
// client data (type, challenge, origin) and the flags and rpIdHash of the
// authenticator data.
func (p Party) checkCommon(wantType string, challenge, clientDataJSON, authDataRaw []byte) (authData, error) {
	var cd clientData
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil {
		return authData{}, errors.New("client data is not valid JSON")
	}
	if cd.Type != wantType {
		return authData{}, errors.New("client data type check failed")
	}
	wantChallenge := base64.RawURLEncoding.EncodeToString(challenge)
	if len(challenge) == 0 || subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(wantChallenge)) != 1 {
		return authData{}, errors.New("challenge check failed")
	}
	if cd.Origin != p.Origin {
		return authData{}, errors.New("origin check failed")
	}
	if cd.CrossOrigin {
		return authData{}, errors.New("cross-origin check failed")
	}
	ad, err := parseAuthData(authDataRaw)
	if err != nil {
		return authData{}, err
	}
	wantHash := sha256.Sum256([]byte(p.ID))
	if subtle.ConstantTimeCompare(ad.rpIDHash[:], wantHash[:]) != 1 {
		return authData{}, errors.New("rpIdHash check failed")
	}
	if ad.flags&flagUP == 0 {
		return authData{}, errors.New("user present flag check failed")
	}
	if ad.flags&flagUV == 0 {
		return authData{}, errors.New("user verified flag check failed")
	}
	return ad, nil
}

// parseP256 reads an SPKI public key and accepts only P-256 ECDSA.
func parseP256(spki []byte) (*ecdsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, errors.New("public key is not valid SPKI")
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("public key is not P-256 ECDSA")
	}
	return pub, nil
}

// CheckRegistration checks an enrollment and returns the key to keep. The
// challenge is the one-time value the gateway gave to the enroll page.
func (p Party) CheckRegistration(challenge []byte, r Registration, name string, now time.Time) (Key, error) {
	if r.Algorithm != algES256 {
		return Key{}, errors.New("algorithm check failed: only -7 (ES256) is accepted")
	}
	if len(r.ID) == 0 {
		return Key{}, errors.New("credential ID is empty")
	}
	ad, err := p.checkCommon("webauthn.create", challenge, r.ClientDataJSON, r.AuthenticatorData)
	if err != nil {
		return Key{}, err
	}
	if ad.flags&flagAT == 0 {
		return Key{}, errors.New("attested credential data flag check failed")
	}
	// Attested credential data: AAGUID (16 bytes), credential ID length
	// (2 bytes, big-endian), credential ID, then the COSE key that this
	// package does not read. The ID must be the one that the page posted.
	if len(ad.rest) < 18 {
		return Key{}, errors.New("attested credential data is too short")
	}
	idLen := int(binary.BigEndian.Uint16(ad.rest[16:18]))
	if len(ad.rest) < 18+idLen || !bytes.Equal(ad.rest[18:18+idLen], r.ID) {
		return Key{}, errors.New("credential ID check failed")
	}
	if _, err := parseP256(r.PublicKey); err != nil {
		return Key{}, err
	}
	return Key{
		ID:        bytes.Clone(r.ID),
		PublicKey: bytes.Clone(r.PublicKey),
		SignCount: ad.signCount,
		Added:     now,
		Name:      name,
	}, nil
}

// CheckAssertion checks a signature for the challenge and returns the key that
// signed, with its new sign count. The caller keeps that count.
//
// A sign count that is 0 both before and after is normal: iCloud passkeys send
// 0. Once a passkey has sent a nonzero count, each new count must be greater,
// or the passkey may have been copied.
func (p Party) CheckAssertion(challenge []byte, a Assertion, keys []Key) (Key, error) {
	var key *Key
	for i := range keys {
		if bytes.Equal(keys[i].ID, a.ID) {
			key = &keys[i]
			break
		}
	}
	if key == nil {
		return Key{}, errors.New("credential ID check failed: unknown passkey")
	}
	ad, err := p.checkCommon("webauthn.get", challenge, a.ClientDataJSON, a.AuthenticatorData)
	if err != nil {
		return Key{}, err
	}
	pub, err := parseP256(key.PublicKey)
	if err != nil {
		return Key{}, err
	}
	clientHash := sha256.Sum256(a.ClientDataJSON)
	signed := sha256.Sum256(append(bytes.Clone(a.AuthenticatorData), clientHash[:]...))
	if !ecdsa.VerifyASN1(pub, signed[:], a.Signature) {
		return Key{}, errors.New("signature check failed")
	}
	if key.SignCount != 0 && ad.signCount <= key.SignCount {
		return Key{}, errors.New("sign count check failed")
	}
	out := *key
	out.SignCount = ad.signCount
	return out, nil
}
