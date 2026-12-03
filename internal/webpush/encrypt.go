// Package webpush sends a Web Push message to a browser: the payload is
// encrypted for the browser (RFC 8291, with the aes128gcm coding of RFC 8188)
// and the request proves its sender with a VAPID token (RFC 8292). The push
// service that carries the message cannot read it.
package webpush

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	recordSize = 4096 // the record size that the header announces; one record holds the whole payload
	tagSize    = 16
	saltSize   = 16
	authSize   = 16

	// MaxPayload is the longest plaintext one record holds: the record, less
	// the GCM tag and the one delimiter byte.
	MaxPayload = recordSize - tagSize - 1
)

// Encrypt makes the body of a push request: the plaintext encrypted for the
// browser whose public key (uncompressed P-256 point) and 16-byte auth secret
// the subscription holds. Each call uses a new key pair and a new salt.
func Encrypt(plaintext, uaPublic, authSecret []byte) ([]byte, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return encrypt(plaintext, uaPublic, authSecret, priv, salt)
}

// encrypt is Encrypt with the sender's key pair and the salt given, so that a
// test can check it against the RFC 8291 example.
func encrypt(plaintext, uaPublic, authSecret []byte, as *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	if len(plaintext) > MaxPayload {
		return nil, fmt.Errorf("payload of %d bytes is over the %d that one record holds", len(plaintext), MaxPayload)
	}
	if len(authSecret) != authSize {
		return nil, errors.New("auth secret is not 16 bytes")
	}
	ua, err := ecdh.P256().NewPublicKey(uaPublic)
	if err != nil {
		return nil, errors.New("subscription key is not a P-256 point")
	}
	shared, err := as.ECDH(ua)
	if err != nil {
		return nil, err
	}
	asPublic := as.PublicKey().Bytes()

	// RFC 8291 section 3.4: the auth secret and the two public keys bind the
	// content key to this subscription and this message.
	prkKey, err := hkdf.Extract(sha256.New, shared, authSecret)
	if err != nil {
		return nil, err
	}
	keyInfo := append(append([]byte("WebPush: info\x00"), uaPublic...), asPublic...)
	ikm, err := hkdf.Expand(sha256.New, prkKey, string(keyInfo), 32)
	if err != nil {
		return nil, err
	}
	// RFC 8188 section 2.2 and 2.3.
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, err
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Header: salt, record size, key id length, key id (the sender's public key).
	out := make([]byte, 0, saltSize+5+len(asPublic)+len(plaintext)+1+tagSize)
	out = append(out, salt...)
	out = binary.BigEndian.AppendUint32(out, recordSize)
	out = append(out, byte(len(asPublic)))
	out = append(out, asPublic...)
	// The delimiter 0x02 marks the last record.
	record := append(append([]byte{}, plaintext...), 0x02)
	return gcm.Seal(out, nonce, record, nil), nil
}
