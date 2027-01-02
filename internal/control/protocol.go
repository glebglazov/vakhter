// Package control is the gateway's control socket. A client sends one JSON
// line and gets one to three back: the gateway's reply to a request is the
// only way to read the token store, to write the policy or to issue a human
// token, so a process that runs as the owner can do none of these by itself.
// An operation that adds rights runs only after a proof: a signature of a
// vakhter app, or of a passkey on the approval page.
package control

import (
	"encoding/json"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/secrets"
	"github.com/glebglazov/vakhter/internal/upgrade"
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
	Nonce   string             `json:"nonce,omitempty"` // base64url of the challenge: 32 random bytes
	Text    string             `json:"text"`
	Accepts []policy.ProofKind `json:"accepts,omitempty"`
	Link    string             `json:"link,omitempty"` // the approval page, when it runs
	Expires time.Time          `json:"expires"`
	// Invite is set by pair.start, which asks for no proof.
	Invite *InviteText `json:"invite,omitempty"`
}

// InviteText is what a pairing shows: the QR code, or the host and the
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
	// Label is the name of the work that the command is for. It can change
	// while the agent session runs, so it wins over the label of the token.
	Label string `json:"label,omitempty"`
	// Harness is the agent program, such as claude, when the name of the
	// session does not tell it.
	Harness string `json:"harness,omitempty"`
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

// PolicyVersion is the policy version that the gateway runs.
type PolicyVersion struct {
	Runs uint64 `json:"runs"`
	// Files is the short hash of its files, for a person to compare gateways;
	// empty: no app signed a version yet.
	Files string `json:"files,omitempty"`
	// Local is what runs on this gateway only, as a diff from that version.
	Local []string `json:"local,omitempty"`
}

type StageArgs struct {
	Files map[string][]byte `json:"files"` // relative path -> bytes of each *.yaml
	// RemovalsNow applies on this gateway, with no proof, what the files take
	// away. The files still wait as a whole.
	RemovalsNow bool `json:"removals_now,omitempty"`
}

// StageResult says what policy.stage or policy.approve did. Applied is true
// when nothing waits.
type StageResult struct {
	Applied bool `json:"applied"`
	// Deprecations lists the old words in the staged files.
	Deprecations []string `json:"deprecations,omitempty"`
	Removals     []string `json:"removals,omitempty"`  // applied at once, with RemovalsNow
	Additions    []string `json:"additions,omitempty"` // what waits
	// SameRights: what waits changes only the text of the files.
	SameRights bool `json:"same_rights,omitempty"`
	// Earlier is the number of an older version that has exactly the staged
	// files; 0: none.
	Earlier uint64 `json:"earlier,omitempty"`
	// Loaded counts, by source, the secrets that policy.approve took values for
	// and that the gateway holds now. Failed has a line for each value that it did
	// not take, for each secret that it held and cannot use any more, and for each
	// one that it could not read itself.
	Loaded map[string]int `json:"loaded,omitempty"`
	Failed []string       `json:"failed,omitempty"`
	// Version is the policy version that runs; after policy.approve, 0 when the
	// files run on this gateway only.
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

type ApprovalTestResult struct {
	By string `json:"by"` // the device or the passkey that approved
}

type CARenewResult struct {
	CertPath string `json:"cert_path"`
	NewSHA1  string `json:"new_sha1"`
	OldSHA1  string `json:"old_sha1,omitempty"`
	OldKept  string `json:"old_kept,omitempty"`
	// Waits: the CA does not run yet, so the hosts that only it covers fail
	// until vakhter ca trust.
	Waits bool `json:"waits,omitempty"`
}

// NextCA is the gateway CA that waits for vakhter ca trust, and the hosts that
// fail until then.
type NextCA struct {
	CertPath string   `json:"cert_path"`
	SHA1     string   `json:"sha1"`
	Hosts    []string `json:"hosts"`
}

type CATrustArgs struct {
	SHA1 string `json:"sha1"`
}

// RootStatus is the root of an iPhone or iPad. This gateway uses a CA under it
// only once the keychain of its Mac trusts it; on Linux, at once.
type RootStatus struct {
	Name  string    `json:"name"` // of the device
	SHA1  string    `json:"sha1"`
	Code  string    `json:"code"` // the device shows the same
	Cert  []byte    `json:"cert"` // DER
	State RootState `json:"state"`
}

type RootState string

const (
	RootWaits   RootState = "waits"   // for vakhter ca trust
	RootTrusted RootState = "trusted" // or the gateway runs on Linux
	// RootGone: trusted here, and its device is not on the roster any more.
	RootGone RootState = "gone"
)

// CARootsArgs says what the owner did in the keychain with one root.
type CARootsArgs struct {
	Trusted string `json:"trusted,omitempty"` // SHA-1
	Removed string `json:"removed,omitempty"` // SHA-1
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
	// SecretsFrom names the gateway that sends this one its owner secrets, as
	// the policy says, or each lead gateway with "or" between them.
	// OwnerLoadRefused: only they do.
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
	Waiting        []string      `json:"waiting,omitempty"`
	PolicyVersion  PolicyVersion `json:"policy_version"`
	NotLoaded      []string      `json:"not_loaded,omitempty"` // secrets that did not load
	CASHA1         string        `json:"ca_sha1"`
	NextCA         *NextCA       `json:"next_ca,omitempty"` // nil: none waits
	// CABy is the iPhone or iPad that signed the CA that runs; empty: the gateway
	// made it itself. CALacks are the hosts that no CA covers yet.
	CABy    string       `json:"ca_by,omitempty"`
	CALacks []string     `json:"ca_lacks,omitempty"`
	Roots   []RootStatus `json:"roots,omitempty"`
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
	// CompareWarnings are of the last days, for gateways that get their secrets here.
	CompareWarnings []CompareWarning `json:"compare_warnings,omitempty"`
	// SendsLeft names the gateways that did not get what the owner approved yet.
	SendsLeft []string `json:"sends_left,omitempty"`
	// Roster is nil while the gateway is not paired.
	Roster *RosterStatus `json:"roster,omitempty"`
}

// Program is the commit that a vakhter was built from. Modified: with changes
// that are in no commit.
type Program struct {
	Commit   string    `json:"commit,omitempty"`
	Time     time.Time `json:"time,omitzero"` // of the commit
	Modified bool      `json:"modified,omitempty"`
}

// GatewaysArgs asks each gateway for its state. Secrets: and if it holds the
// secrets of its source. While they differ each such ask is a wrong code, so only
// a person asks it, and a command that asks again and again does not.
type GatewaysArgs struct {
	Secrets bool `json:"secrets,omitempty"`
}

// GatewayState is what one gateway of the roster runs, as it says itself.
// Error says why it is not known, and Old that its vakhter is too old to say.
type GatewayState struct {
	Name    string  `json:"name"`
	Program Program `json:"program"`
	// Target is the kind of its computer, for a release. Empty: an older vakhter.
	Target      release.Target `json:"target,omitempty"`
	Policy      uint64         `json:"policy"`
	PolicyFiles string         `json:"policy_files,omitempty"` // short hash
	PolicyLocal bool           `json:"policy_local,omitempty"`
	Roster      uint64         `json:"roster"`
	RosterHash  string         `json:"roster_hash,omitempty"`
	// CAWaits: calls to the new hosts of its policy fail there until its owner
	// runs vakhter ca trust. The state does not name the hosts. nil: an older
	// vakhter, which does not say.
	CAWaits *bool `json:"ca_waits,omitempty"`
	// RootsWait: its owner must run vakhter ca trust for the root of an iPhone or
	// iPad. CALacks: calls fail there until an iPhone or iPad signs its CA.
	RootsWait bool `json:"roots_wait,omitempty"`
	CALacks   bool `json:"ca_lacks,omitempty"`
	// The state gives the number of secrets and does not name them. Like
	// PolicyWaits and PageCertEnds, it is absent when all is well and from an older vakhter.
	NotLoaded int `json:"not_loaded,omitempty"`
	// OwnerNotLoaded counts those that a lead gateway can send it.
	OwnerNotLoaded int `json:"owner_not_loaded,omitempty"`
	// SecretsFrom is the gateway that sends it its owner secrets, or the one of
	// the lead gateways that SecretsSame is about, and SecretsSame if both hold the same values. nil: nobody could compare them.
	// Both are absent when it holds no such secret.
	SecretsFrom string `json:"secrets_from,omitempty"`
	SecretsSame *bool  `json:"secrets_same,omitempty"`
	// CompareWarnings is the number of them. Its own status names the gateways.
	CompareWarnings int `json:"compare_warnings,omitempty"`
	// PolicyWaits: a staged policy waits for an approval there.
	PolicyWaits bool `json:"policy_waits,omitempty"`
	// StagedBroken: a policy was staged there, and this program cannot read it.
	StagedBroken bool `json:"staged_broken,omitempty"`
	// Requests counts what waits there for an approval of the owner now.
	Requests int `json:"requests,omitempty"`
	// PageCertEnds is when the certificate of its approval page ends.
	PageCertEnds time.Time `json:"page_cert_ends,omitzero"`
	// Upgrade is what the upgrader of its computer said last. nil: it has none.
	Upgrade *upgrade.Result `json:"upgrade,omitempty"`
	// Release is the number of the newest release that it has, installed or not.
	Release uint64 `json:"release,omitempty"`
	Error   string `json:"error,omitempty"`
	// Unpaired: the policy has it, and it was never on the roster. Error says so.
	Unpaired bool `json:"unpaired,omitempty"`
	Old      bool `json:"old,omitempty"`
}

// AppState is what an app gets to show if this computer is up to date. An app
// holds the whole policy, so it may have the names of the secrets. It gets no
// reference and no error text.
type AppState struct {
	State GatewayState `json:"state"`
	// Release is the number of the newest release that the gateway has. One
	// above State.Upgrade.Release is on its way.
	Release   uint64              `json:"release,omitempty"`
	NotLoaded []approve.NotLoaded `json:"not_loaded,omitempty"`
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

// ResetResult says who could approve before the reset, and cannot now.
type ResetResult struct {
	Apps     []string `json:"apps,omitempty"`     // the devices of the roster that went
	Passkeys []string `json:"passkeys,omitempty"` // by name
	Devices  []string `json:"devices,omitempty"`  // the approver devices of the passkeys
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

// SyncResult names the gateways whose send waits for a proof now, and says for
// each other one why not.
type SyncResult struct {
	Waiting []string `json:"waiting,omitempty"`
	Failed  []string `json:"failed,omitempty"`
	// Lead: this is a lead gateway, so one request is for all of Waiting, and a
	// gateway that is off gets its secrets later.
	Lead bool `json:"lead,omitempty"`
}

// ReleasePutArgs brings bytes of one file of a release that the owner will be
// asked to sign. With no data it only asks how much is there.
type ReleasePutArgs struct {
	Content release.Content `json:"content"`
	Target  release.Target  `json:"target"`
	Offset  int64           `json:"offset"`
	Data    []byte          `json:"data,omitempty"` // release.MaxPart at most
}

// ReleasePutResult says from where the next part goes on.
type ReleasePutResult struct {
	Has int64 `json:"has"`
}

// ReleaseOfferResult is the number of the release that the owner signed.
type ReleaseOfferResult struct {
	Number uint64 `json:"number"`
}

// UpArgs are what the owner's computer knows and the gateway does not. The gateway
// finds the staged policy and the secrets to send by itself.
type UpArgs struct {
	Release *release.Content `json:"release,omitempty"` // its files came with release.put
	Values  []LoadValue      `json:"values,omitempty"`  // of the staged policy, or else for what is not loaded
	// Refresh: Values can be for what the gateway holds already, and each other
	// gateway gets its secrets again.
	Refresh bool `json:"refresh,omitempty"`
	// Behind is the OwnerNotLoaded of each gateway that lacks a secret.
	Behind map[string]int `json:"behind,omitempty"`
}

// UpResult has what the batch did; all nil: nothing waited.
type UpResult struct {
	Policy  *StageResult `json:"policy,omitempty"`
	Load    *LoadResult  `json:"load,omitempty"`
	Sent    []string     `json:"sent,omitempty"`    // the gateways that the signed send is for
	Release uint64       `json:"release,omitempty"` // its number
	// Failed is why a part did not run, after the parts above. With no part done,
	// the operation fails.
	Failed string `json:"failed,omitempty"`
}
