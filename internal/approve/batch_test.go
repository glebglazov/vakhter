package approve

import (
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/release"
)

var update = flag.Bool("update", false, "write testdata/approval/batches.json again, with new keys")

// The apps check the same examples.
const batchFile = "../../testdata/approval/batches.json"

type batchExample struct {
	Name  string     `json:"name"`
	Batch BatchOffer `json:"batch"`
	Code  string     `json:"code"`
}

func TestTheCodeOfABatchCoversEachPart(t *testing.T) {
	if *update {
		writeBatches(t)
	}
	data, err := os.ReadFile(batchFile)
	if err != nil {
		t.Fatal(err)
	}
	var all []batchExample
	if err := json.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, e := range all {
		if got := e.Batch.Code(); got != e.Code {
			t.Errorf("%s: the code is %s, want %s", e.Name, got, e.Code)
		}
		if other, ok := seen[e.Code]; ok {
			t.Errorf("%s and %s have one code", e.Name, other)
		}
		seen[e.Code] = e.Name
	}
	if len(all) < 8 {
		t.Errorf("%d examples", len(all))
	}
}

func writeBatches(t *testing.T) {
	key, err := gatewaykey.LoadOrCreate(t.TempDir() + "/key.pem")
	if err != nil {
		t.Fatal(err)
	}
	full := func() BatchOffer {
		return BatchOffer{
			ID: "BBBBBBBBBBBBBBBBBBBBBB",
			Release: &ReleaseOffer{Content: release.Content{Commit: "abababababababababababababababababababab", Time: 1798500000, Changes: []string{"Show «кириллица»"},
				Files: map[release.Target]release.File{"linux/amd64": {Hash: approval.Hash{1}, Size: 3}}}},
			Policy:  &PolicyOffer{Files: map[string][]byte{"all.yaml": []byte("tools: {}\n"), "b.yaml": []byte("# é\n")}},
			Send:    &approval.Send{ID: "AAAAAAAAAAAAAAAAAAAAAA", Ends: 1798600000, To: []approval.Receiver{{Gateway: key.Public(), Secrets: []string{"github/bot", "github/you"}}}},
			AskedBy: "asked by you",
		}
	}
	var out []batchExample
	add := func(name string, f func(*BatchOffer)) {
		b := full()
		f(&b)
		out = append(out, batchExample{name, b, b.Code()})
	}
	add("all", func(*BatchOffer) {})
	add("another ID", func(b *BatchOffer) { b.ID = "CCCCCCCCCCCCCCCCCCCCCC" })
	add("no release", func(b *BatchOffer) { b.Release = nil })
	add("no policy", func(b *BatchOffer) { b.Policy = nil })
	add("no send", func(b *BatchOffer) { b.Send = nil })
	add("a load", func(b *BatchOffer) { b.Policy, b.Load = nil, "Load 2 secrets: personal 2." })
	add("another release", func(b *BatchOffer) { b.Release.Content.Changes = nil })
	add("another policy", func(b *BatchOffer) { b.Policy.Files["b.yaml"] = []byte("# e\n") })
	add("another end", func(b *BatchOffer) { b.Send.Ends++ })
	add("another secret", func(b *BatchOffer) { b.Send.To[0].Secrets = []string{"github/bot"} })
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(batchFile, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
