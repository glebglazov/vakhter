package proof

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// A Touch ID proof is a signature by a Secure Enclave key that the Mac's
// prompt program holds, and that signs only after a fingerprint. The gateway
// checks it as it checks a passkey: with the enrolled public key, over a
// message that holds the operation's one-time nonce. The message holds the
// text too, so a signature that the program made for other text is no proof
// for this operation, even if it was made over the same nonce.

// touchIDDomain starts every message that a Touch ID key signs, so that the
// key's signature means this and nothing else.
const touchIDDomain = "vakhter touch_id v1\n"

// TouchIDMessage is what the prompt program signs for the operation with this
// nonce and text. Both are the strings that the gateway sent, byte for byte.
func TouchIDMessage(nonce, text string) []byte {
	return []byte(touchIDDomain + nonce + "\n" + text)
}

// TouchIDKey is the enrolled key of the Mac.
type TouchIDKey struct {
	PublicKey []byte    `json:"public_key"` // SPKI DER, P-256
	Added     time.Time `json:"added"`
}

// CheckTouchID checks the signature (ASN.1 DER, as CryptoKit writes it) of the
// message for this operation against the enrolled key.
func CheckTouchID(key TouchIDKey, nonce, text string, signature []byte) error {
	pub, err := parseP256(key.PublicKey)
	if err != nil {
		return err
	}
	return checkSignature(pub, TouchIDMessage(nonce, text), signature)
}

func checkSignature(pub *ecdsa.PublicKey, message, signature []byte) error {
	digest := sha256.Sum256(message)
	if !ecdsa.VerifyASN1(pub, digest[:], signature) {
		return errors.New("signature check failed")
	}
	return nil
}

// ParseTouchIDKey checks that public is a P-256 key in SPKI form.
func ParseTouchIDKey(public []byte, now time.Time) (TouchIDKey, error) {
	if _, err := parseP256(public); err != nil {
		return TouchIDKey{}, err
	}
	return TouchIDKey{PublicKey: public, Added: now}, nil
}

// CheckTouchIDEnrollment checks the first signature of a new key, which
// proves that the program holds the private key and that a fingerprint was
// given for it. The signature is over the message of the enrollment's nonce
// and text, signed by the key that it enrolls.
func CheckTouchIDEnrollment(public []byte, nonce, text string, signature []byte, now time.Time) (TouchIDKey, error) {
	key, err := ParseTouchIDKey(public, now)
	if err != nil {
		return TouchIDKey{}, err
	}
	if err := CheckTouchID(key, nonce, text, signature); err != nil {
		return TouchIDKey{}, fmt.Errorf("the new key did not sign the enrollment: %w", err)
	}
	return key, nil
}

// TouchIDStore is the file state/touchid-key.json. It holds at most one key,
// because a Mac has one Secure Enclave; enrolling again replaces it.
type TouchIDStore struct{ path string }

func OpenTouchIDStore(path string) *TouchIDStore { return &TouchIDStore{path: path} }

// Load returns the enrolled key, or nil when none is enrolled.
func (s *TouchIDStore) Load() (*TouchIDKey, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var key TouchIDKey
	if err := json.Unmarshal(data, &key); err != nil {
		return nil, fmt.Errorf("parse %s: %w", s.path, err)
	}
	return &key, nil
}

// Set keeps key in place of any earlier one, in one rename with mode 0600.
func (s *TouchIDStore) Set(key TouchIDKey) error {
	data, err := json.MarshalIndent(key, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".touchid-key-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

// Remove forgets the key. No key left is not an error.
func (s *TouchIDStore) Remove() error {
	err := os.Remove(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
