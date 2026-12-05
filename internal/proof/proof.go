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
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Party is the relying party: the passkey address and the origin of the
// gateway's approval page.
type Party struct {
	// ID is the rpId, the passkey address: the page name, for example
	// "mac.tail1234.ts.net", or a suffix of it that several gateways share,
	// for example "tail1234.ts.net". A password manager offers a passkey on
	// each page at its address or below it.
	ID     string
	Origin string // the page itself, for example "https://mac.tail1234.ts.net:7843"
}

// dnsName is a host name in lower case: labels of letters, digits and dashes.
var dnsName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// NewParty is the relying party of the approval page at name and port, with
// the passkey address id. An empty id is the name itself. The id must be the
// name or a suffix of it after a dot, as WebAuthn allows: the browser refuses
// any other rpId, so a gateway that accepted one could never take a proof.
func NewParty(name, id, port string) (Party, error) {
	if id == "" {
		id = name
	}
	if !dnsName.MatchString(name) {
		return Party{}, fmt.Errorf("the page name %q is not a host name in lower case", name)
	}
	if !dnsName.MatchString(id) || (id != name && !strings.HasSuffix(name, "."+id)) {
		return Party{}, fmt.Errorf("the passkey address %q must be %s or a suffix of it after a dot", id, name)
	}
	p := Party{ID: id, Origin: "https://" + name}
	if port != "" && port != "443" {
		p.Origin += ":" + port
	}
	return p, nil
}

// pageName is the host of the origin: the name of the approval page.
func (p Party) pageName() string {
	u, err := url.Parse(p.Origin)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// For says whether the passkey was made for this party's passkey address, so
// that it can sign here. A key from before the passkey address could differ
// from the page name has no RPID: it was made for the page name.
func (p Party) For(k Key) bool {
	if k.RPID == "" {
		return p.ID == p.pageName()
	}
	return k.RPID == p.ID
}

// Import checks a key that another gateway exported and returns it to keep.
// The key must be for this party's passkey address, or it could never sign
// here, and its public key must be one that CheckAssertion can use.
func (p Party) Import(name string, id, spki []byte, rpID string, now time.Time) (Key, error) {
	if rpID != p.ID {
		return Key{}, fmt.Errorf("the passkey is for the passkey address %q, and this gateway's is %q", rpID, p.ID)
	}
	if len(id) == 0 || len(id) > 1023 {
		return Key{}, errors.New("credential ID check failed: it must be 1 to 1023 bytes")
	}
	if _, err := parseP256(spki); err != nil {
		return Key{}, err
	}
	return Key{ID: bytes.Clone(id), PublicKey: bytes.Clone(spki), Added: now, Name: name, RPID: rpID}, nil
}

// Key is one enrolled passkey, as the keys file keeps it.
type Key struct {
	ID        []byte    `json:"id"`         // credential ID
	PublicKey []byte    `json:"public_key"` // SPKI DER, P-256 (alg -7)
	SignCount uint32    `json:"sign_count"`
	Added     time.Time `json:"added"`
	Name      string    `json:"name"`
	// RPID is the passkey address that the key was made for. Empty: a key
	// from an older version, made for the page name (see Party.For).
	RPID string `json:"rp_id,omitempty"`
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
// authenticator data. The origin must be one of origins.
func (p Party) checkCommon(wantType string, origins []string, challenge, clientDataJSON, authDataRaw []byte) (authData, error) {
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
	if !slices.Contains(origins, cd.Origin) {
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
	ad, err := p.checkCommon("webauthn.create", []string{p.Origin}, challenge, r.ClientDataJSON, r.AuthenticatorData)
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
		RPID:      p.ID,
	}, nil
}

// CheckAssertion checks a signature for the challenge and returns the key that
// signed, with its new sign count. The caller keeps that count.
//
// A sign count that is 0 both before and after is normal: iCloud passkeys send
// 0. Once a passkey has sent a nonzero count, each new count must be greater,
// or the passkey may have been copied.
func (p Party) CheckAssertion(challenge []byte, a Assertion, keys []Key) (Key, error) {
	return p.CheckAssertionFrom([]string{p.Origin}, challenge, a, keys)
}

// CheckAssertionFrom is CheckAssertion for a signature that the page of any of
// origins asked for. The passkey address must still be this party's. Only a
// challenge that each gateway can make for itself, such as the hash of a
// signed policy, may take an origin other than the party's own: a random
// challenge of one gateway means nothing on another.
func (p Party) CheckAssertionFrom(origins []string, challenge []byte, a Assertion, keys []Key) (Key, error) {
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
	ad, err := p.checkCommon("webauthn.get", origins, challenge, a.ClientDataJSON, a.AuthenticatorData)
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
