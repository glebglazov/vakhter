// Package approval is the signed answer of one approver: a vakhter app whose
// key is in the secure chip of its device. A gateway trusts the signature and
// not the way that the answer came, so any gateway can pass one on.
package approval

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/glebglazov/vakhter/internal/gatewaykey"
)

// Kind says what a signature is for, so that a signature for one thing never
// counts for another.
type Kind string

const (
	KindRoster  Kind = "roster"
	KindPolicy  Kind = "policy"
	KindRequest Kind = "request"
)

// Signed is one approval of one approver. The signature covers Kind and Body
// as they came. The receiver checks the bytes first and reads them after, so
// Go and Swift never need to write the same JSON.
type Signed struct {
	Kind Kind   `json:"kind"`
	Body []byte `json:"body"` // JSON
	By   KeyID  `json:"by"`   // the approve key
	Sig  []byte `json:"sig"`  // ECDSA with SHA-256, in DER
}

// Request is the body of KindRequest: one operation on one gateway.
type Request struct {
	Gateway gatewaykey.PublicKey `json:"gateway"` // so it fits no other gateway
	Nonce   string               `json:"nonce"`   // one use
	Text    string               `json:"text"`    // the exact words that the app showed
}

// Message is what the approve key signs: a fixed first line, the kind on a
// line, and the body. A kind has no line break, so two different approvals
// never give the same message.
func (s Signed) Message() []byte {
	return append([]byte("vakhter approval 1\n"+string(s.Kind)+"\n"), s.Body...)
}

// Hash names the approval by what it says. The signature is not part of it:
// the same words signed again have the same hash.
func (s Signed) Hash() Hash { return sha256.Sum256(s.Message()) }

// ErrSignature is the one error for a signature that does not fit.
var ErrSignature = errors.New("the signature is not from this approve key")

// Check says whether key signed s.
func (s Signed) Check(key PublicKey) error {
	switch s.Kind {
	case KindRoster, KindPolicy, KindRequest:
	default:
		return fmt.Errorf("an approval of the unknown kind %q", s.Kind)
	}
	if s.By != key.ID() || !key.verify(s.Hash(), s.Sig) {
		return ErrSignature
	}
	return nil
}

// Read decodes the body of an approval of the kind into v. It refuses a field
// that it does not know: a gateway must not act on a part of what was signed.
// It does not check the signature.
func (s Signed) Read(kind Kind, v any) error {
	if s.Kind != kind {
		return fmt.Errorf("an approval of kind %q where %q goes", s.Kind, kind)
	}
	dec := json.NewDecoder(bytes.NewReader(s.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("the body of a %s approval: %w", kind, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("the body of a %s approval has more after its JSON", kind)
	}
	return nil
}

// Hash is a SHA-256, written as 64 hex digits.
type Hash [32]byte

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

func (h *Hash) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != len(h) {
		return errors.New("a hash is 64 hex digits")
	}
	copy(h[:], b)
	return nil
}
