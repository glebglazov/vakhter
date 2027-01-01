package approve

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/policy"
)

// BatchOffer is all that waits at one time, for one touch. Each part has the
// signed form that it has alone, so each gateway checks it as before, and this
// one takes all parts or none.
type BatchOffer struct {
	// ID is random and in the code, so two batches never have one code, also when
	// their words are the same.
	ID      string         `json:"id"`
	Release *ReleaseOffer  `json:"release,omitempty"`
	Policy  *PolicyOffer   `json:"policy,omitempty"`
	Send    *approval.Send `json:"send,omitempty"`
	// Load is which secrets this gateway loads now, in words. The app signs it as
	// the text of an approval.Request.
	Load string `json:"load,omitempty"`
	// AskedBy is who asked, in the words of the gateway.
	AskedBy string `json:"asked_by,omitempty"`
}

// BatchApproval is the body of AppApproveBatch: one Approval for each part of
// the batch. The gateway tells them apart by their kind.
type BatchApproval struct {
	Nonce string     `json:"nonce"`
	Parts []Approval `json:"parts"`
}

// Kinds are what an app signs for the batch, in the order of the parts.
func (b BatchOffer) Kinds() []approval.Kind {
	var out []approval.Kind
	if b.Release != nil {
		out = append(out, approval.KindRelease)
	}
	if b.Policy != nil {
		out = append(out, approval.KindPolicy)
	}
	if b.Send != nil {
		out = append(out, approval.KindSend)
	}
	if b.Load != "" {
		out = append(out, approval.KindRequest)
	}
	return out
}

// Code is what a person compares between the terminal and the app: 16 hex
// digits over each part. Swift makes the same one, so each value goes in with
// its length before it, and not as JSON.
func (b BatchOffer) Code() string {
	h := sha256.New()
	add := func(all ...string) {
		for _, s := range all {
			h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(s))))
			h.Write([]byte(s))
		}
	}
	add("vakhter batch 1", b.ID)
	if b.Release != nil {
		add("release", b.Release.Content.Hash().String())
	}
	if b.Policy != nil {
		add("policy", policy.HashFiles(b.Policy.Files).String())
	}
	if b.Send != nil {
		add("send", b.Send.ID, strconv.FormatInt(b.Send.Ends, 10), strconv.Itoa(len(b.Send.To)))
		for _, r := range b.Send.To {
			add(r.Gateway.String(), strconv.Itoa(len(r.Secrets)))
			add(r.Secrets...)
		}
	}
	if b.Load != "" {
		add("load", b.Load)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}
