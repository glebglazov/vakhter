package approval_test

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
)

const noticesFile = "../../testdata/approval/notices.json"

// noticeExample has the private key, which is only for this file.
type noticeExample struct {
	Key     []byte       `json:"key"`
	Gateway string       `json:"gateway"`
	Request string       `json:"request"`
	Words   []byte       `json:"words"`
	Ask     approval.Ask `json:"ask"`
}

func (e noticeExample) open(t *testing.T, info string) (approval.Ask, error) {
	t.Helper()
	priv, err := ecdh.P256().NewPrivateKey(e.Key)
	if err != nil {
		t.Fatal(err)
	}
	key, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	var a approval.Ask
	plain, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), e.Words)
	if err == nil {
		err = json.Unmarshal(plain, &a)
	}
	return a, err
}

func makeNotice(t *testing.T, a approval.Ask) noticeExample {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := approval.ParsePublic("p256:" + base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	e := noticeExample{Key: priv.Bytes(), Gateway: "mac", Request: "n-1", Ask: a.ForNotice()}
	if e.Words, err = approval.SealNotice(pub, a, e.Gateway, e.Request); err != nil {
		t.Fatal(err)
	}
	return e
}

func fullAsk(t *testing.T) approval.Ask {
	t.Helper()
	var a approval.Ask
	if err := json.Unmarshal(makeAsks(t)[0].Ask, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// The Swift app opens the same file. The words are new at each seal, so the
// file is checked by its content.
func TestNoticeExample(t *testing.T) {
	if *update {
		data, err := json.MarshalIndent(makeNotice(t, fullAsk(t)), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(noticesFile, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(noticesFile)
	if err != nil {
		t.Fatal(err)
	}
	var e noticeExample
	if err := json.Unmarshal(data, &e); err != nil {
		t.Fatal(err)
	}
	if got, err := e.open(t, "vakhter/notice-words/1\nmac\nn-1"); err != nil || got != e.Ask || got != fullAsk(t).ForNotice() {
		t.Errorf("%+v %v: run go test ./internal/approval -run Example -update", got, err)
	}
}

func TestTheWordsOfANoticeAreForOneRequestAndHideTheirLength(t *testing.T) {
	a := fullAsk(t)
	e := makeNotice(t, a)
	for _, info := range []string{"vakhter/notice-words/1\nmac\nn-2", "vakhter/notice-words/1\nserver\nn-1"} {
		if _, err := e.open(t, info); err == nil {
			t.Errorf("the words opened for %q", info)
		}
	}
	short := makeNotice(t, approval.Ask{Caller: "me"})
	if len(short.Words) != len(e.Words) {
		t.Errorf("the size tells of the words: %d and %d", len(short.Words), len(e.Words))
	}
	if n := e.Ask; n.Command != "" || n.Reason != "" || n.Folder != "" || n.Session != "" || n.Path != "" {
		t.Errorf("a notice has more than it shows: %+v", n)
	}
	a.Label = strings.Repeat("<", 200) // 6 bytes each in JSON
	if n := len(makeNotice(t, a).Words); n != approval.MaxNoticeWords {
		t.Errorf("long words have %d bytes, want %d", n, approval.MaxNoticeWords)
	}
	a.Label = strings.Repeat("<", 400)
	if _, err := approval.SealNotice(approval.PublicKey{}, a, "mac", "n"); err == nil {
		t.Error("words that Apple would refuse were sealed")
	}
}
