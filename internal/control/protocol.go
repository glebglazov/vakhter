// Package control is the gateway's control socket. A client sends one JSON
// line and gets one to three back: the gateway's reply to a request is the
// only way to read the token store, to write the policy or to issue a human
// token, so a process that runs as the owner can do none of these by itself.
// An operation that adds rights runs only after a proof (a passkey on the
// phone, or Touch ID at the Mac where the policy accepts it).
package control

import (
	"encoding/json"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// Request is the one line that a client sends.
type Request struct {
	Op   string          `json:"op"`
	Args json.RawMessage `json:"args,omitempty"`
}

// Challenge is what the gateway says before it waits for a proof, in its own
// words. The enroll operation sends a second one with the link of the page
// that registers the passkey; that one has no nonce and accepts nothing.
type Challenge struct {
	Nonce   string             `json:"nonce,omitempty"` // base64url of the challenge: 32 random bytes, or the hash of a signed policy
	Text    string             `json:"text"`
	Accepts []policy.ProofKind `json:"accepts,omitempty"`
	Link    string             `json:"link,omitempty"` // the approval page, when it runs
	Expires time.Time          `json:"expires"`
	// Invite is set by pair.start, which asks for no proof.
	Invite *InviteText `json:"invite,omitempty"`
}

// InviteText is what sudo vakhter pair shows: the QR code, or the host and the
// secret for a person who types them.
type InviteText struct {
	Code   string `json:"code"`
	Host   string `json:"host"`
	Secret string `json:"secret"`
}

// AppCallArgs is one call of the Mac app to the gateway of its own computer. The
// result is the gatewaykey.Signed that the same route of the approval page gives.
type AppCallArgs struct {
	Route string              `json:"route"`
	Call  approval.SignedCall `json:"call"`
}

// PairArgs opens a pairing. Replace throws away the roster of the gateway when
// the pairing ends well.
type PairArgs struct {
	Replace bool `json:"replace,omitempty"`
}

// PairOffer says that a phone answered. It does not give the digits: the owner
// must read them on the phone.
type PairOffer struct {
	Expires time.Time `json:"expires"`
}

type PairConfirmArgs struct {
	Digits string `json:"digits"`
}

// Reply is one line from the gateway: a challenge, then a result or an error.
type Reply struct {
	Challenge *Challenge      `json:"challenge,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// Peer is the process that opened the connection.
type Peer = audit.Peer

// The arguments and results of the operations.

type IssueArgs struct {
	As  string        `json:"as"`
	TTL time.Duration `json:"ttl,omitempty"`
	// Session names the agent session that will hold the token, for an agent
	// caller. The approval page and the audit log show it.
	Session string `json:"session,omitempty"`
	// Label is the name that the agent session gives itself, such as its tmux
	// window. An approval on use shows it; it is not checked.
	Label string `json:"label,omitempty"`
}

// IntentArgs registers the intent of one command: what it runs and why.
type IntentArgs struct {
	Token   string   `json:"token"` // the gateway token that the command uses
	Command []string `json:"command,omitempty"`
	Folder  string   `json:"folder,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	// Parent: the command is the parent of the process that registers, as
	// the AWS CLI is of vakhter aws credentials.
	Parent bool `json:"parent,omitempty"`
}

// IntentResult gives the ID that the calls of the command carry.
type IntentResult struct {
	ID string `json:"id"`
}

type IssueResult struct {
	Token   string      `json:"token"`
	Kind    policy.Kind `json:"kind"` // a human's token goes to a file, an agent's to stdout
	Expires time.Time   `json:"expires,omitzero"`
}

type TokenInfo struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Session string     `json:"session,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
}

type RevokeArgs struct {
	As  string   `json:"as,omitempty"`
	IDs []string `json:"ids,omitempty"`
}

// PolicyShow is the policy that runs, and what waits for a proof.
type PolicyShow struct {
	Running policy.Policy `json:"running"`
	Waiting []string      `json:"waiting,omitempty"` // the additions of the staged policy
	Version PolicyVersion `json:"version"`
	// Deprecations lists the old words in the approved and the staged files.
	Deprecations []string `json:"deprecations,omitempty"`
}

// PolicyVersion is the signed policy version that the gateway runs, and the
// signed policy that waits for the same staged files. The hashes are short,
// for a person to compare gateways.
type PolicyVersion struct {
	Runs        uint64 `json:"runs"`
	Signed      uint64 `json:"signed,omitempty"`       // the version of the signed policy that waits; 0: none
	SignedFiles string `json:"signed_files,omitempty"` // the hash of its files
	StagedFiles string `json:"staged_files,omitempty"` // the hash of the staged files; empty: nothing staged
}

type StageArgs struct {
	Files map[string][]byte `json:"files"` // relative path -> bytes of each *.yaml
}

// StageResult says what a staged policy did. Applied is true when nothing
// waits: every change was a removal, or the policy equals the approved one.
type StageResult struct {
	Applied bool `json:"applied"`
	// Deprecations lists the old words in the staged files.
	Deprecations []string `json:"deprecations,omitempty"`
	Removals     []string `json:"removals,omitempty"`
	Additions    []string `json:"additions,omitempty"` // the ones that wait
	// Loaded counts, by source, the secrets that policy.approve took values for.
	Loaded map[string]int `json:"loaded,omitempty"`
	// Version is the policy version that runs now when a passkey signed it:
	// with policy.approve, or with a stage whose files a kept signed policy
	// approved. 0: the version did not change.
	Version uint64 `json:"version,omitempty"`
	// CA is the new gateway CA that policy.approve made because the policy
	// adds hosts that the old CA did not cover. The owner must trust it.
	CA *CARenewResult `json:"ca,omitempty"`
}

// ApproveArgs are the arguments of policy.approve. Values are the owner's
// values for the secrets that secrets.needs lists with Staged. They are
// checked as secrets.load checks them, and they load with the approval, under
// the one proof.
type ApproveArgs struct {
	Values []LoadValue `json:"values,omitempty"`
}

type CARenewResult struct {
	CertPath string `json:"cert_path"`
	NewSHA1  string `json:"new_sha1"`
	OldSHA1  string `json:"old_sha1,omitempty"`
	OldKept  string `json:"old_kept,omitempty"`
}

type EnrollArgs struct {
	Name string `json:"name,omitempty"`
}

type PasskeyInfo struct {
	Name      string    `json:"name"`
	ID        string    `json:"id"` // base64url
	Added     time.Time `json:"added"`
	SignCount uint32    `json:"sign_count"`
	// OtherAddress: the passkey was made for another passkey address, and it
	// cannot sign here.
	OtherAddress bool `json:"other_address,omitempty"`
}

// ExportedKey is an enrolled passkey as proof export prints it and proof
// import reads it. It holds the public half of the key and no secret.
type ExportedKey struct {
	Name      string `json:"name"`
	ID        string `json:"id"`         // base64url of the credential ID
	PublicKey string `json:"public_key"` // base64url of the SPKI DER
	RPID      string `json:"rp_id"`      // the passkey address that the key was made for
}

type ExportArgs struct {
	Name string `json:"name,omitempty"` // empty: every passkey that can approve
}

type ImportArgs struct {
	Keys []ExportedKey `json:"keys"`
}

// ImportResult names the passkeys that proof.import added, and the ones that
// the gateway had already.
type ImportResult struct {
	Added   []string `json:"added,omitempty"`
	Already []string `json:"already,omitempty"`
}

// EnrollResult is what proof.enroll returns once the phone has registered, and
// what device.add returns once the new device has signed. Neither counts yet:
// the person at the CLI must see From and send proof.confirm with Confirm,
// within the 5 minutes of the link.
type EnrollResult struct {
	Name    string `json:"name"`
	From    string `json:"from"`
	Confirm string `json:"confirm"` // one use, for the uid that enrolled
}

type ConfirmArgs struct {
	Confirm string `json:"confirm"`
}

// ConfirmResult names what proof.confirm kept: the passkey, for an enroll, and
// the approver device, unless its address was one already.
type ConfirmResult struct {
	Passkey string `json:"passkey,omitempty"`
	Device  string `json:"device,omitempty"`
	From    string `json:"from"`
}

type DeviceArgs struct {
	Name string `json:"name"`
}

// DeviceInfo is an approver device: an address that the approval page takes
// a proof from.
type DeviceInfo struct {
	Name  string    `json:"name"`
	From  string    `json:"from"`
	Added time.Time `json:"added"`
}

type RemoveArgs struct {
	Ref string `json:"ref"` // a passkey's name or ID
}

type AuditArgs struct {
	Last int `json:"last,omitempty"`
}

type SourceSetArgs struct {
	Name string `json:"name"`
	Zero []byte `json:"zero"`
}

// AppleStatus is how the gateway sends notices to the apps.
type AppleStatus struct {
	KeyID string   `json:"key_id"`
	Apps  []string `json:"apps,omitempty"` // the names of the apps that gave their push address
	// Last is Apple's answer to the last notice; nil: none sent since the start.
	Last *HubAnswer `json:"last,omitempty"`
}

// Status is what the gateway says about itself.
type Status struct {
	Name       string `json:"name,omitempty"` // the gateway name; empty with no approval page
	GatewayKey string `json:"gateway_key"`    // the public half, as the gateways: key of the policy lists it
	// SecretsFrom is the gateway that sends this one its owner secrets, as
	// the policy says. OwnerLoadRefused: only it does.
	SecretsFrom      string `json:"secrets_from,omitempty"`
	OwnerLoadRefused bool   `json:"owner_load_refused,omitempty"`
	// NoticeHub is the gateway that sends this one's notices, as the policy
	// says, and NoticeHubLast its answer to the last notice; nil: none sent
	// since the start. NoticesFor names the gateways whose hub this one is.
	NoticeHub     string             `json:"notice_hub,omitempty"`
	NoticeHubLast *HubAnswer         `json:"notice_hub_last,omitempty"`
	NoticesFor    []string           `json:"notices_for,omitempty"`
	Proofs        []policy.ProofKind `json:"proofs"`
	ApprovePage   bool               `json:"approve_page"`           // false: a passkey cannot be used
	PageAddress   string             `json:"page_address,omitempty"` // its name and port
	Passkeys      int                `json:"passkeys"`               // the ones that can sign here
	Devices       int                `json:"approver_devices"`       // the addresses that may post a proof
	// PasskeyAddress is the rpId of the approval page; empty with no page.
	// OtherAddress counts the passkeys that were made for another passkey
	// address, which cannot sign here: enroll again, or import one.
	PasskeyAddress string        `json:"passkey_address,omitempty"`
	OtherAddress   int           `json:"other_address,omitempty"`
	Notices        int           `json:"notices"`         // devices that get a notice when a passkey is needed
	Apple          *AppleStatus  `json:"apple,omitempty"` // nil: no Apple push key
	TouchID        TouchIDStatus `json:"touch_id"`
	Waiting        []string      `json:"waiting,omitempty"`
	PolicyVersion  PolicyVersion `json:"policy_version"`
	NotLoaded      []string      `json:"not_loaded,omitempty"` // secrets that did not load
	CASHA1         string        `json:"ca_sha1"`
	// NotLoadedSources maps the name of each source with a secret that did
	// not load ("" is the default source) to the lines for its secrets.
	NotLoadedSources map[string][]string `json:"not_loaded_sources,omitempty"`
	// OwnerSources names the sources of the running policy that the owner
	// reads. A secret of such a source that is not loaded waits for
	// vakhter secrets load, and a secret zero does not help.
	OwnerSources []string `json:"owner_sources,omitempty"`
	// BinarySHA256 is the hash of the program file that the daemon started
	// from, in hex. A build number cannot say this: a dirty build has the
	// same number as the last clean one.
	BinarySHA256 string `json:"binary_sha256,omitempty"`
	// Roster is nil while the gateway is not paired.
	Roster *RosterStatus `json:"roster,omitempty"`
}

// RosterStatus is the roster of the gateway, for status and doctor.
type RosterStatus struct {
	Version   uint64           `json:"version"`
	Hash      string           `json:"hash"` // short, to compare gateways
	Approvers []ApproverStatus `json:"approvers"`
	Gateways  []string         `json:"gateways"`
	Listed    bool             `json:"listed"` // false: the owner took this gateway off it
}

// ApproverStatus is one app on the roster. Ends is when Apple stops it, as the
// app said since this gateway started; zero: not known.
type ApproverStatus struct {
	Name string    `json:"name"`
	Ends time.Time `json:"ends,omitzero"`
}

// TouchIDStatus says how far Touch ID is ready, for status and doctor.
type TouchIDStatus struct {
	Pinned   bool `json:"pinned"`   // setup pinned a prompt program
	Attached bool `json:"attached"` // the program is connected, and its code is the pinned code
	Enrolled bool `json:"enrolled"` // the gateway holds the public key of the Mac
	// Failure is the last reason the program gave for a key that does not work
	// ("no_key" or "key_unusable"); empty when it said nothing, or after a proof worked.
	Failure string `json:"failure,omitempty"`
}

// TouchIDEnrolled is the result of touchid.enroll.
type TouchIDEnrolled struct {
	Added time.Time `json:"added"`
}

// ResetResult says which passkeys and approver devices proof.reset removed.
type ResetResult struct {
	Removed int      `json:"removed"`
	Names   []string `json:"names,omitempty"`
	Devices []string `json:"devices,omitempty"` // the approver devices that went
}

// NeedsArgs asks which granted secrets the gateway wants a value for. No
// Sources means every source. With Refresh it wants every granted secret of
// the sources, also the ones that it holds. With Staged it wants the secrets
// that policy.approve would need values for, which are the granted ones of
// the staged policy, for sources that the owner reads, that it does not hold.
type NeedsArgs struct {
	Staged  bool     `json:"staged,omitempty"`
	Sources []string `json:"sources,omitempty"`
	Refresh bool     `json:"refresh,omitempty"`
}

// Need is one secret that the gateway wants a value for. The reference is a
// pointer, not a secret.
type Need struct {
	ID        string            `json:"id"` // tool/secret
	Reference secrets.Reference `json:"reference"`
}

// NeedsSource is what the gateway wants of one source. Source tells the CLI
// whether the owner reads it, and which store and account to read with.
type NeedsSource struct {
	Source secrets.Source `json:"source"`
	Needs  []Need         `json:"needs"`
}

// NeedsResult lists the sources that have a need, sorted by name.
type NeedsResult struct {
	Sources []NeedsSource `json:"sources"`
}

// LoadValue is the value of one reference of a source that the owner reads.
// It is a secret: it lives in a request and in the gateway's memory, and
// nowhere else.
type LoadValue struct {
	Source    string            `json:"source"`
	Reference secrets.Reference `json:"reference"`
	Value     string            `json:"value"`
}

// LoadArgs loads the secrets of the named sources (none named: all of them).
// Values come only for sources that the owner reads, and only for references
// that the gateway needs. The gateway reads the sources that it reads itself.
type LoadArgs struct {
	Sources []string    `json:"sources,omitempty"`
	Refresh bool        `json:"refresh,omitempty"`
	Values  []LoadValue `json:"values,omitempty"`
}

// LoadResult counts the secrets that are loaded now, by source, and names
// each one that could not be loaded or read again.
type LoadResult struct {
	Loaded map[string]int `json:"loaded"`
	Failed []string       `json:"failed,omitempty"`
}
