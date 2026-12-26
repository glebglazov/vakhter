package approval_test

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
)

var update = flag.Bool("update", false, "write testdata/approval/envelopes.json again, with new keys")

const examplesFile = "../../testdata/approval/envelopes.json"

type example struct {
	Name    string             `json:"name"`
	Key     approval.PublicKey `json:"key"`
	Signed  approval.Signed    `json:"signed"`
	Message []byte             `json:"message"` // the bytes that the signature covers
	Hash    approval.Hash      `json:"hash"`
	Good    bool               `json:"good"`
}

func makeExamples(t *testing.T) []example {
	k, other := approvaltest.NewKey(t), approvaltest.NewKey(t)
	gw, err := gatewaykey.LoadOrCreate(filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	req := approval.Request{Gateway: gw.Public(), Nonce: "bm9uY2U", Text: "Use github/work for 15m?\nПричина: “release” <ok> & 🚀"}
	good := k.Sign(approval.KindRequest, req)
	var out []example
	add := func(name string, key approvaltest.Key, s approval.Signed, ok bool) {
		out = append(out, example{name, key.Public(), s, s.Message(), s.Hash(), ok})
	}
	add("a request", k, good, true)
	add("JSON with spaces, signed as it is", k, k.SignBytes(approval.KindPolicy, []byte("{ \"version\" : 1 }\n")), true)
	add("another key", other, good, false)
	s := good
	s.By = other.Public().ID()
	add("the ID of another key", k, s, false)
	s = good
	s.Kind = approval.KindPolicy
	add("a request sent as a policy", k, s, false)
	s = good
	s.Body = []byte(strings.Replace(string(good.Body), "15m", "95m", 1))
	add("a changed body", k, s, false)
	s = good
	s.Sig = []byte{}
	add("no signature", k, s, false)
	add("an unknown kind", k, k.Sign("other", req), false)
	return out
}

// The Swift app reads the same file, so both sides agree on each byte.
func TestExamples(t *testing.T) {
	if *update {
		data, err := json.MarshalIndent(makeExamples(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(examplesFile, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(examplesFile)
	if err != nil {
		t.Fatal(err)
	}
	var examples []example
	if err := json.Unmarshal(data, &examples); err != nil {
		t.Fatal(err)
	}
	if len(examples) == 0 {
		t.Fatal("no examples")
	}
	for _, e := range examples {
		t.Run(e.Name, func(t *testing.T) {
			if got := e.Signed.Message(); string(got) != string(e.Message) {
				t.Errorf("message %q, want %q", got, e.Message)
			}
			if got := e.Signed.Hash(); got != e.Hash {
				t.Errorf("hash %s, want %s", got, e.Hash)
			}
			if err := e.Signed.Check(e.Key); (err == nil) != e.Good {
				t.Errorf("Check: %v, want good = %v", err, e.Good)
			}
		})
	}
}

func TestZeroKeyChecksNothing(t *testing.T) {
	s := approvaltest.NewKey(t).Sign(approval.KindRequest, struct{}{})
	s.By = approval.PublicKey{}.ID()
	if s.Check(approval.PublicKey{}) == nil {
		t.Error("the zero key accepted a signature")
	}
}

func TestReadRefuses(t *testing.T) {
	k := approvaltest.NewKey(t)
	for name, c := range map[string]struct {
		kind approval.Kind
		body string
	}{
		"another kind":     {approval.KindPolicy, `{"text":"a"}`},
		"an unknown field": {approval.KindRequest, `{"text":"a","more":1}`},
		"a second value":   {approval.KindRequest, `{"text":"a"} {"text":"b"}`},
		"no JSON":          {approval.KindRequest, ``},
	} {
		var r approval.Request
		if err := k.SignBytes(c.kind, []byte(c.body)).Read(approval.KindRequest, &r); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestParsePublicRefuses(t *testing.T) {
	good := approvaltest.NewKey(t).Public().String()
	// One other digit in Y gives a point that is not on the curve.
	i := len(good) - 10
	c := "A"
	if good[i] == 'A' {
		c = "B"
	}
	for name, s := range map[string]string{
		"empty":            "",
		"no prefix":        strings.TrimPrefix(good, "p256:"),
		"short":            "p256:BAAA",
		"not base64":       "p256:?",
		"not on the curve": good[:i] + c + good[i+1:],
	} {
		if _, err := approval.ParsePublic(s); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if p, err := approval.ParsePublic(good); err != nil || p.String() != good {
		t.Errorf("a good key: %v, %v", p, err)
	}
}
