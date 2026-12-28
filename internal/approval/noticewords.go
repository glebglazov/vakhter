package approval

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/json"
	"errors"
)

// The words of a notice go to an app through the notice hub and Apple, and
// neither may read them. So the gateway that asks encrypts them for the notice
// key of each app, with HPKE (RFC 9180): P-256, HKDF-SHA256 and AES-256-GCM,
// which CryptoKit calls P256_SHA256_AES_GCM_256. Whoever has the public key can
// write such words: they prove nothing, as the rest of a notice.

const (
	noticeWordsBlock = 1024 // bytes: the size says little about the words
	// MaxNoticeWords is the size of the longest sealed words: two blocks, the
	// key of the sender and the tag. Apple takes a notice of 4 KB.
	MaxNoticeWords = 2*noticeWordsBlock + 65 + 16
)

// noticeWordsInfo ties the words to one request of one gateway, so that nobody
// can move them to the notice of another request.
func noticeWordsInfo(gateway, nonce string) []byte {
	return []byte("vakhter/notice-words/1\n" + gateway + "\n" + nonce)
}

// ForNotice is the part of a that a notice shows: whose work, and which access.
// The lock screen shows it too, so the command and the reason stay out.
func (a Ask) ForNotice() Ask {
	b := Ask{Harness: a.Harness, Caller: a.Caller, Label: a.Label, Tool: a.Tool, Secret: a.Secret, Kind: a.Kind, Title: a.Title, Scope: a.Scope}
	if a.Kind == "ssh" { // here the call is the name of the access
		b.Method, b.Host, b.Path = a.Method, a.Host, a.Path
	}
	return b
}

// SealNotice encrypts the words of a notice for one app: the point of the
// sender's key, and then the text.
func SealNotice(to PublicKey, a Ask, gateway, nonce string) ([]byte, error) {
	plain, err := json.Marshal(a.ForNotice())
	if err != nil {
		return nil, err
	}
	if len(plain) > 2*noticeWordsBlock {
		return nil, errors.New("the words are too long for a notice")
	}
	if rest := len(plain) % noticeWordsBlock; rest > 0 { // JSON may end with spaces
		plain = append(plain, bytes.Repeat([]byte(" "), noticeWordsBlock-rest)...)
	}
	point, err := ecdh.P256().NewPublicKey(to.point[:])
	if err != nil {
		return nil, errors.New("the notice key is empty")
	}
	key, err := hpke.NewDHKEMPublicKey(point)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(key, hpke.HKDFSHA256(), hpke.AES256GCM(), noticeWordsInfo(gateway, nonce), plain)
}
