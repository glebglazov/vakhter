package approval

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"fmt"

	"github.com/glebglazov/vakhter/internal/gatewaykey"
)

// Invite is what the QR code of a gateway tells an iPhone or iPad. It takes
// one answer, for a short time.
type Invite struct {
	Host   string // the Tailscale name and port of the approval page
	Key    gatewaykey.PublicKey
	Secret [16]byte // random; whoever has it saw the code
}

// secretText writes the secret as 26 letters and digits, none of which looks
// like another one: base32 has no 0, 1 or 8.
var secretText = base32.StdEncoding.WithPadding(base32.NoPadding)

// SecretText is the secret as a person types it when no camera is there.
func (i Invite) SecretText() string { return secretText.EncodeToString(i.Secret[:]) }

// Code is the text of the QR code. It is no link, so the camera of the phone
// offers no other app for it.
func (i Invite) Code() string {
	return "VAKHTER-GATEWAY/1 " + i.Host + " " + i.Key.String() + " " + i.SecretText()
}

// KeyOffer gives the gateway key to a phone whose owner typed the secret, for
// the key is only in the QR code.
type KeyOffer struct {
	Key gatewaykey.PublicKey `json:"key"`
	// Check proves that the gateway has the secret, so the key is its own.
	Check []byte `json:"check"`
}

// Offer is the KeyOffer of the invite. Its check covers the host, so the offer
// of one gateway does not fit another.
func (i Invite) Offer() KeyOffer {
	m := hmac.New(sha256.New, i.Secret[:])
	m.Write([]byte("vakhter invite 1\n" + i.Host + "\n" + i.Key.String() + "\n"))
	return KeyOffer{Key: i.Key, Check: m.Sum(nil)}
}

// Welcome is the answer to an Invite: every version of the roster up to the
// newest, which lists the gateway.
type Welcome struct {
	Roster []Signed `json:"roster"`
	// Check proves that the sender saw the code. It does not say who the
	// sender is: an agent can read the terminal too. So the gateway keeps the
	// roster only after the owner types its digits.
	Check []byte `json:"check"`
}

// WelcomeCheck is an HMAC-SHA256 with the secret of the invite, over the
// gateway and the hash of each version.
func (i Invite) WelcomeCheck(versions []Signed) []byte {
	m := hmac.New(sha256.New, i.Secret[:])
	m.Write([]byte("vakhter welcome 1\n" + i.Key.String() + "\n"))
	for _, v := range versions {
		h := v.Hash()
		m.Write(h[:])
	}
	return m.Sum(nil)
}

// Fits says whether the sender of w had the secret of the invite.
func (i Invite) Fits(w Welcome) bool {
	return len(w.Roster) > 0 && hmac.Equal(w.Check, i.WelcomeCheck(w.Roster))
}

// Digits are the 6 digits of a hash that a person reads on one screen and
// types at another. They are few, so they are safe only where one answer is
// taken and one try is given.
func (h Hash) Digits() string {
	return fmt.Sprintf("%06d", binary.BigEndian.Uint64(h[:8])%1_000_000)
}
