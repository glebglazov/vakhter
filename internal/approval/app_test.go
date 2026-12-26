package approval_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
)

const pairingFile = "../../testdata/approval/pairing.json"

// pairingExample is one pairing and one call after it, with each value that
// Go and Swift must both compute.
type pairingExample struct {
	Code    string               `json:"code"`
	Host    string               `json:"host"`
	Key     gatewaykey.PublicKey `json:"key"`
	Secret  []byte               `json:"secret"`
	Typed   string               `json:"typed"`
	Offer   approval.KeyOffer    `json:"offer"`
	Welcome approval.Welcome     `json:"welcome"`
	Hash    approval.Hash        `json:"hash"` // of the newest version
	Digits  string               `json:"digits"`
	Answer  gatewaykey.Signed    `json:"answer"` // to the welcome
	Read    approval.PublicKey   `json:"read"`
	Call    approval.SignedCall  `json:"call"`
	Message []byte               `json:"message"` // the bytes that the read key signs
}

func makePairing(t *testing.T) pairingExample {
	k := approvaltest.NewKey(t)
	gw, err := gatewaykey.LoadOrCreate(filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	in := approval.Invite{Host: "laptop.example.ts.net:7843", Key: gw.Public(), Secret: [16]byte([]byte("0123456789abcdef"))}
	versions := []approval.Signed{
		k.SignBytes(approval.KindRoster, []byte(`{"version":1}`)),
		k.SignBytes(approval.KindRoster, []byte(`{"version":2}`)),
	}
	hash := versions[1].Hash()
	answer, err := json.Marshal(approval.Answer{Kind: approval.AnswerKind, Nonce: hash.String()})
	if err != nil {
		t.Fatal(err)
	}
	call := k.Call(approval.Call{Gateway: gw.Public(), Route: "/app/pull", Time: 1_800_000_000, Nonce: "bm9uY2U", Body: json.RawMessage(`{"requests":[]}`)})
	return pairingExample{
		Code: in.Code(), Host: in.Host, Key: in.Key, Secret: in.Secret[:], Typed: in.SecretText(), Offer: in.Offer(),
		Welcome: approval.Welcome{Roster: versions, Check: in.WelcomeCheck(versions)}, Hash: hash, Digits: hash.Digits(),
		Answer: gw.Sign(answer), Read: k.Public(), Call: call, Message: call.Message(),
	}
}

func TestPairingExample(t *testing.T) {
	if *update {
		data, err := json.MarshalIndent(makePairing(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pairingFile, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(pairingFile)
	if err != nil {
		t.Fatal(err)
	}
	var e pairingExample
	if err := json.Unmarshal(data, &e); err != nil {
		t.Fatal(err)
	}
	in := approval.Invite{Host: e.Host, Key: e.Key, Secret: [16]byte(e.Secret)}
	if in.Code() != e.Code || in.SecretText() != e.Typed || string(in.Offer().Check) != string(e.Offer.Check) {
		t.Error("the invite gives another code, secret or offer")
	}
	if !in.Fits(e.Welcome) {
		t.Error("the welcome does not fit")
	}
	if h := e.Welcome.Roster[1].Hash(); h != e.Hash || h.Digits() != e.Digits {
		t.Errorf("hash %s with digits %s", h, h.Digits())
	}
	if _, err := e.Answer.Open(e.Key); err != nil {
		t.Error(err)
	}
	if c, err := e.Call.Open(e.Read); err != nil || c.Route != "/app/pull" || string(e.Call.Message()) != string(e.Message) {
		t.Errorf("call %+v, %v", c, err)
	}
}
