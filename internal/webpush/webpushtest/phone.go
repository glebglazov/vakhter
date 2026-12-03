// Package webpushtest is a browser's side of Web Push for tests: it holds the
// keys of a subscription and decrypts what a sender made for it.
package webpushtest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"github.com/glebglazov/vakhter/internal/webpush"
)

// Phone is a subscriber with its own keys.
type Phone struct {
	Priv *ecdh.PrivateKey
	Auth []byte
}

func NewPhone() *Phone {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth := make([]byte, 16)
	rand.Read(auth)
	return &Phone{priv, auth}
}

// Subscription is what the phone's browser gives the page for an endpoint.
func (p *Phone) Subscription(endpoint string) webpush.Subscription {
	return webpush.Subscription{Endpoint: endpoint, P256dh: p.Priv.PublicKey().Bytes(), Auth: p.Auth}
}

// Decrypt reads the body of a push request (RFC 8291, RFC 8188).
func (p *Phone) Decrypt(body []byte) ([]byte, error) {
	if len(body) < 21 {
		return nil, errors.New("body is too short")
	}
	salt, idlen := body[:16], int(body[20])
	if len(body) < 21+idlen+16 {
		return nil, errors.New("body is too short")
	}
	asPublic := body[21 : 21+idlen]
	as, err := ecdh.P256().NewPublicKey(asPublic)
	if err != nil {
		return nil, err
	}
	shared, err := p.Priv.ECDH(as)
	if err != nil {
		return nil, err
	}
	prkKey, _ := hkdf.Extract(sha256.New, shared, p.Auth)
	info := append(append([]byte("WebPush: info\x00"), p.Priv.PublicKey().Bytes()...), asPublic...)
	ikm, _ := hkdf.Expand(sha256.New, prkKey, string(info), 32)
	prk, _ := hkdf.Extract(sha256.New, ikm, salt)
	cek, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	nonce, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	block, _ := aes.NewCipher(cek)
	gcm, _ := cipher.NewGCM(block)
	rec, err := gcm.Open(nil, nonce, body[21+idlen:], nil)
	if err != nil {
		return nil, err
	}
	for i := len(rec) - 1; i >= 0; i-- {
		if rec[i] == 0x02 {
			return rec[:i], nil
		}
		if rec[i] != 0 {
			break
		}
	}
	return nil, errors.New("no delimiter in the record")
}
