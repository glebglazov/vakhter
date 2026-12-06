package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const script = "def find_token(req):\n    return None\ndef apply(req, secret):\n    pass\n"

func adapterDoc(extra string) string {
	return "tools:\n  signed:\n    hosts: [api.signed.example]\n    adapter: sig\n" + extra + "    secrets: {you: op://Gateway/signed/key}\n" +
		"callers:\n  me: {kind: human, grants: {signed: you}}\n"
}

func starFiles(doc, src string) map[string][]byte {
	return map[string][]byte{"a.yaml": []byte(doc), "adapters/sig.star": []byte(src)}
}

func TestAToolWithAnAdapterLoadsAndTheScriptCompiles(t *testing.T) {
	p, err := LoadFiles(starFiles(adapterDoc("    adapter_body: true\n"), script))
	if err != nil {
		t.Fatal(err)
	}
	tool, _ := p.Tool("signed")
	if tool.Token.Adapter != (AdapterRef{"sig", true}) || tool.Token.Place != (Place{}) {
		t.Fatalf("token %+v", tool.Token)
	}
	if a, ok := p.Adapter("sig"); !ok || a.Program == nil || a.File != "adapters/sig.star" {
		t.Fatalf("adapter %+v", a)
	}
}

func TestAnAdapterThatIsWrongDoesNotLoad(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string][]byte
		want  string
	}{
		"missing file":  {map[string][]byte{"a.yaml": []byte(adapterDoc(""))}, "has no file adapters/sig.star"},
		"and a header":  {starFiles(adapterDoc("    header: X\n"), script), "no header: and no token:"},
		"and a token":   {starFiles(adapterDoc("    token: {query: q}\n"), script), "no header: and no token:"},
		"and exchange":  {starFiles(adapterDoc("    exchange: {url: https://api.signed.example/t, form: {a: b}}\n"), script), "no exchange: block"},
		"bad script":    {starFiles(adapterDoc(""), "def apply(:\n"), "adapters/sig.star"},
		"no apply":      {starFiles(adapterDoc(""), "def find_token(req):\n    return None\n"), "apply"},
		"body w/o name": {map[string][]byte{"a.yaml": []byte(toolDoc("header: A") + "    adapter_body: true\n")}, "adapter_body: needs adapter:"},
		"two folders": {map[string][]byte{"a.yaml": []byte(adapterDoc("")), "adapters/sig.star": []byte(script), "x/adapters/sig.star": []byte(script)},
			"adapter sig is in"},
		"bad name": {map[string][]byte{"a.yaml": []byte(adapterDoc("")), "adapters/sig.star": []byte(script), "adapters/-x.star": []byte(script)}, "not a valid adapter name"},
	} {
		if _, err := LoadFiles(c.files); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

func TestAStarFileOutsideAnAdaptersFolderIsNotPolicy(t *testing.T) {
	if IsPolicyFile("scripts/sig.star") || !IsPolicyFile("adapters/sig.star") || !IsPolicyFile("a/adapters/sig.star") || !IsPolicyFile("p.yaml") || IsPolicyFile("notes.txt") {
		t.Fatal("IsPolicyFile")
	}
	files := starFiles(adapterDoc(""), script)
	files["scripts/bad.star"] = []byte("def apply(:\n")
	if _, err := LoadFiles(files); err != nil {
		t.Fatal(err)
	}
}

func TestWithValuesAreAllowedOnAnAdapterTool(t *testing.T) {
	doc := strings.Replace(adapterDoc(""), "secrets: {you: op://Gateway/signed/key}", "secrets:\n      you:\n        reference: op://Gateway/signed/key\n        with: {key_id: op://Gateway/signed/id}", 1)
	p, err := LoadFiles(starFiles(doc, script))
	if err != nil {
		t.Fatal(err)
	}
	tool, _ := p.Tool("signed")
	if tool.With["you"]["key_id"] != "op://Gateway/signed/id" {
		t.Fatalf("with %v", tool.With)
	}
}

func TestFilesWritesAdaptersBackAndTheRoundTripIsEqual(t *testing.T) {
	p, _ := LoadFiles(starFiles(adapterDoc("    adapter_body: true\n"), script))
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(files["adapters/sig.star"]) != script {
		t.Fatalf("files %v", files)
	}
	back, err := LoadFiles(files)
	if err != nil || !Equal(p, back) {
		t.Fatalf("round trip: %v", err)
	}
}

func adapterPolicy(t *testing.T, doc, src string) Policy {
	t.Helper()
	p, err := LoadFiles(starFiles(doc, src))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestANewAdapterShowsItsTextAndWaits(t *testing.T) {
	old := mustLoad(t, toolDoc("header: A"))
	next := adapterPolicy(t, adapterDoc(""), script)
	next.Tools = append(old.Tools, next.Tools...)
	d := Compare(old, next)
	joined := strings.Join(d.Additions, "\n")
	for _, want := range []string{"+adapter sig (4 lines):", "    def find_token(req):", "+tool signed: token by adapter sig"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in\n%s", want, joined)
		}
	}
	if Equal(Meet(old, next), next) {
		t.Fatal("a new adapter applied with no proof")
	}
}

func TestAChangedAdapterIsAnAdditionWithALineDiffAndMeetKeepsTheOldScript(t *testing.T) {
	old := adapterPolicy(t, adapterDoc(""), script)
	changed := strings.Replace(script, "    pass\n", "    req.headers['X'] = secret.value\n", 1)
	next := adapterPolicy(t, adapterDoc(""), changed)
	d := Compare(old, next)
	if len(d.Additions) != 1 || !strings.HasPrefix(d.Additions[0], "~adapter sig changed:") ||
		!strings.Contains(d.Additions[0], "    - "+"    pass") || !strings.Contains(d.Additions[0], "    + "+"    req.headers['X'] = secret.value") {
		t.Fatalf("additions %q", d.Additions)
	}
	met := Meet(old, next)
	if a, _ := met.Adapter("sig"); a.Source != script {
		t.Fatal("the meet took the new script")
	}
	if Equal(met, next) {
		t.Fatal("changed script applied with no proof")
	}
	if got := Compare(old, old); len(got.Additions)+len(got.Removals) != 0 {
		t.Fatalf("same policy differs: %+v", got)
	}
}

func TestARemovedAdapterIsARemovalAndAnUnusedOneIsDroppedFromTheMeet(t *testing.T) {
	old := adapterPolicy(t, adapterDoc(""), script)
	next := mustLoad(t, toolDoc("header: A"))
	next.Tools = append(next.Tools[:0:0], old.Tools...) // keeps the tool on the adapter
	next.Tools[0].Token = Token{Place: Place{InHeader, "Authorization"}}
	next.Adapters = nil
	d := Compare(old, next)
	if !slices.Contains(d.Removals, "-adapter sig") {
		t.Fatalf("removals %q", d.Removals)
	}
	// The tool moves to a header: an addition, so the meet keeps its adapter.
	met := Meet(old, next)
	if _, ok := met.Adapter("sig"); !ok {
		t.Fatal("the adapter of a held-back tool is gone from the meet")
	}
	if _, err := LoadFiles(mustFiles(t, met)); err != nil {
		t.Fatalf("the meet does not load: %v", err)
	}

	// With no tool on it, the removal applies at once.
	bare := old
	bare.Tools = nil
	bare.Callers, bare.Adapters = nil, nil
	if m := Meet(old, bare); len(m.Adapters) != 0 {
		t.Fatalf("an adapter with no tool stayed: %+v", m.Adapters)
	}
}

func mustFiles(t *testing.T, p Policy) map[string][]byte {
	t.Helper()
	f, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAnAdapterToolMovingToAnotherAdapterOrBodyIsAnAddition(t *testing.T) {
	old := adapterPolicy(t, adapterDoc(""), script)
	next := adapterPolicy(t, adapterDoc("    adapter_body: true\n"), script)
	d := Compare(old, next)
	if len(d.Additions) != 1 || !strings.Contains(d.Additions[0], "~tool signed: token adapter sig -> adapter sig (reads the body)") {
		t.Fatalf("additions %q", d.Additions)
	}
	met := Meet(old, next)
	if tool, _ := met.Tool("signed"); tool.Token.Adapter.Body {
		t.Fatal("the body opt-in applied with no proof")
	}
}

func TestAPolicyOf33AdaptersDoesNotLoadAndOneOf32Does(t *testing.T) {
	files := starFiles(adapterDoc(""), script)
	for i := 0; i < 31; i++ {
		files[fmt.Sprintf("adapters/extra%d.star", i)] = []byte(script)
	}
	if _, err := LoadFiles(files); err != nil {
		t.Fatalf("32 adapters: %v", err)
	}
	files["adapters/one-more.star"] = []byte(script)
	if _, err := LoadFiles(files); err == nil || !strings.Contains(err.Error(), "more than 32 adapters") {
		t.Fatalf("33 adapters: err = %v", err)
	}
}
