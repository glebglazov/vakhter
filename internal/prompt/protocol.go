package prompt

// The prompt program connects to the control socket and sends one request,
// {"op":"prompt.attach","args":{...}}. From then on both sides send one JSON
// line at a time, each a Message. The gateway checks the code of the program
// before it sends the first line.

// AttachOp is the operation that the program opens its connection with.
const AttachOp = "prompt.attach"

// AttachArgs are the arguments of the attach request.
type AttachArgs struct {
	HasKey bool `json:"has_key"` // the program has a key file
}

// The types of a Message. The gateway sends Ask, Enroll and Close. The
// program sends Proof, Enrolled and Failed.
const (
	Ask      = "ask"      // show the dialog with Text, and sign the message of Nonce and Text
	Enroll   = "enroll"   // make a new key, and sign the message with it
	Close    = "close"    // the operation ended: take the dialog away
	Proof    = "proof"    // Signature over the message of Nonce and its Text
	Enrolled = "enrolled" // the new key's PublicKey, and its Signature over the enrollment
	Failed   = "failed"   // Reason says why no signature came
)

// The reasons of a Failed.
const (
	Cancelled   = "cancelled"    // the owner cancelled, or the screen stayed locked
	NoKey       = "no_key"       // the program has no key file: enroll
	KeyUnusable = "key_unusable" // the Secure Enclave refuses the key, for example after the fingerprints changed: enroll again
)

// Message is one line between the gateway and the program.
type Message struct {
	Type      string `json:"type"`
	Nonce     string `json:"nonce,omitempty"`
	Text      string `json:"text,omitempty"`       // Ask and Enroll: the gateway's words, shown in the dialog
	ExpiresMS int64  `json:"expires_ms,omitempty"` // Ask and Enroll: when the operation ends, Unix milliseconds
	PublicKey []byte `json:"public_key,omitempty"` // Enrolled: SPKI DER
	Signature []byte `json:"signature,omitempty"`  // Proof and Enrolled: ASN.1 DER ECDSA
	Kind      string `json:"kind,omitempty"`       // Failed: Ask or Enroll
	Reason    string `json:"reason,omitempty"`     // Failed
}
