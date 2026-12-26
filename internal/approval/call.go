package approval

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/glebglazov/vakhter/internal/gatewaykey"
)

// SignedCall is one call of an app to a gateway, signed with the read key of
// the app. The read key needs no face or finger, so its message has another
// first line than an approval: a call never counts as one.
type SignedCall struct {
	Payload []byte `json:"payload"` // the JSON of a Call
	By      KeyID  `json:"by"`      // the read key
	Sig     []byte `json:"sig"`     // ECDSA with SHA-256, in DER
}

// Call says what the app asks, and of which gateway and when, so that another
// gateway or a later moment cannot use it.
type Call struct {
	Gateway gatewaykey.PublicKey `json:"gateway"`
	Route   string               `json:"route"`
	Time    int64                `json:"time"`  // Unix seconds
	Nonce   string               `json:"nonce"` // one use
	Body    json.RawMessage      `json:"body"`
}

// Message is what the read key signs.
func (c SignedCall) Message() []byte {
	return append([]byte("vakhter app call 1\n"), c.Payload...)
}

// Open gives the call when key signed it.
func (c SignedCall) Open(key PublicKey) (Call, error) {
	if c.By != key.ID() || !key.verify(sha256.Sum256(c.Message()), c.Sig) {
		return Call{}, errors.New("the signature is not from this read key")
	}
	var out Call
	if err := Decode(c.Payload, &out); err != nil {
		return Call{}, fmt.Errorf("a call of an app: %w", err)
	}
	return out, nil
}

// AnswerKind keeps an answer apart from the messages between gateways, which
// the same gateway key signs.
const AnswerKind = "vakhter/app-answer/1"

// Answer is what a gateway signs with its gateway key for an app. Nonce is the
// one of the call, so an old answer does not fit a new call.
type Answer struct {
	Kind  string          `json:"kind"`
	Nonce string          `json:"nonce"`
	Error string          `json:"error,omitempty"` // the gateway did nothing, and why
	Body  json.RawMessage `json:"body,omitempty"`
}

// Decode reads one JSON value. It refuses a field that v does not have, and
// anything after the value.
func Decode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("there is more after the JSON")
	}
	return nil
}
