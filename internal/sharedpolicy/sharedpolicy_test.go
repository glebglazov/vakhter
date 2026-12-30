package sharedpolicy_test

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/roster"
	"github.com/glebglazov/vakhter/internal/sharedpolicy"
)

var update = flag.Bool("update", false, "write testdata/approval/policies.json and policytext.json again, with new keys")

// The Swift app reads the same files, so an app and a gateway take and refuse
// the same versions, and the app writes the text that the tests here check.
const (
	chainFile = "../../testdata/approval/policies.json"
	textFile  = "../../testdata/approval/policytext.json"
)

// chainExample is one step: somebody with Have, and with Roster, is offered
// some versions.
type chainExample struct {
	Name    string            `json:"name"`
	Roster  roster.Roster     `json:"roster"`
	Have    []approval.Signed `json:"have"`
	Offered []approval.Signed `json:"offered"`
	Known   bool              `json:"known,omitempty"`   // it had the newest already
	Refused string            `json:"refused,omitempty"` // a part of the Go error; empty: it takes them
}

func filesOf(name string) policy.FilesHash {
	return policy.HashFiles(map[string][]byte{"all.yaml": []byte(name)})
}

func version(by approvaltest.Key, n uint64, files string, prev ...approval.Signed) approval.Signed {
	b := sharedpolicy.Body{Version: n, Files: filesOf(files)}
	for _, p := range prev {
		b.Prev = append(b.Prev, p.Hash())
	}
	return by.Sign(approval.KindPolicy, b)
}

func makeChainExamples(t *testing.T) []chainExample {
	phone, mac, lost := approvaltest.NewKey(t), approvaltest.NewKey(t), approvaltest.NewKey(t)
	gw, err := gatewaykey.LoadOrCreate(filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	now := roster.Roster{Version: 1, Approvers: []roster.Approver{
		{Name: "iPhone", Kind: roster.Phone, Approve: phone.Public(), Read: approvaltest.NewKey(t).Public()},
		{Name: "laptop", Kind: roster.Mac, Approve: mac.Public(), Read: approvaltest.NewKey(t).Public()},
	}, Gateways: []roster.Gateway{{Name: "laptop", Key: gw.Public()}}}
	naming := func(s approval.Signed) roster.Roster { r := now; r.Policy = s.Hash(); return r }

	one := version(phone, 1, "one")
	two := version(mac, 2, "two", one)
	three := version(phone, 3, "three", two)
	other3 := version(mac, 3, "other", two)
	other4 := version(mac, 4, "other 4", other3)
	repair := version(phone, 5, "three", three, other4)
	old1 := version(lost, 1, "one")
	old2 := version(lost, 2, "two", old1)
	old3 := version(lost, 3, "three", old2)
	after2 := version(phone, 3, "three", old2)
	forged := three
	forged.By = lost.Public().ID()
	badSig := version(phone, 3, "three", two)
	badSig.Sig = one.Sig

	type list = []approval.Signed
	var out, strange []chainExample
	add := func(name, refused string, r roster.Roster, have, offered list) {
		out = append(out, chainExample{Name: name, Roster: r, Have: append(list{}, have...), Offered: offered, Refused: refused})
	}
	add("the first version", "", now, nil, list{one})
	add("a first version can have a higher number", "", now, nil, list{version(phone, 42, "one")})
	add("the next version, from a Mac", "", now, list{one}, list{two})
	add("the versions that it missed", "", now, list{one}, list{two, three})
	add("all versions, to one that has none", "", now, nil, list{one, two, three})
	add("a gap", "it does not come after the version here", now, list{one}, list{three})
	add("a gap, to one that has none", "came without the versions before it", now, nil, list{three})
	add("a jump of the number", "has the wrong number after version 1", now, list{one}, list{version(phone, 3, "two", one)})
	add("a number that goes back", "has the wrong number after version 2", now, list{one, two}, list{version(phone, 1, "one", two)})
	add("a second first version", "it does not come after the version here", now, list{one, two}, list{version(phone, 3, "x")})
	add("the other side of a split", "it does not come after the version here", now, list{one, two, three}, list{one, two, other3})
	add("one version repairs a split, on one side", "", now, list{one, two, three}, list{other3, other4, repair})
	add("one version repairs a split, on the other side", "", now, list{one, two, other3, other4}, list{three, repair})
	add("a repair with a side that nobody sent", "came without the versions before it", now, list{one, two, three}, list{repair})
	add("a repair with a number that jumps", "has the wrong number after version 4", now, list{one, two, three}, list{other3, other4, version(phone, 6, "three", three, other4)})
	huge := version(lost, 1<<62, "x")
	add("a repair that uses up the numbers", "too high for a first policy version", now, list{one}, list{huge, version(phone, 1<<62+1, "two", one, huge)})
	add("a gap that only looks like a repair", "came without the versions before it", now, list{one}, list{version(phone, 1<<62+1, "two", one, huge)})
	add("a first version with too high a number", "too high for a first policy version", now, nil, list{version(phone, 1_000_000_001, "one")})
	// Each of these reads in one way in Go and in another way in Swift.
	h, f := one.Hash().String(), filesOf("two")
	for name, body := range map[string]string{
		"a field in another case":   fmt.Sprintf(`{"Version":2,"prev":[%q],"files":%q}`, h, f),
		"a field with nothing":      fmt.Sprintf(`{"version":1,"prev":null,"files":%q}`, f),
		"a hash in capitals":        fmt.Sprintf(`{"version":2,"prev":[%q],"files":%q}`, strings.ToUpper(h), f),
		"the number twice":          fmt.Sprintf(`{"version":7,"version":2,"prev":[%q],"files":%q}`, h, f),
		"the same number twice":     fmt.Sprintf(`{"version":2,"version":2,"prev":[%q],"files":%q}`, h, f),
		"the files twice":           fmt.Sprintf(`{"version":2,"prev":[%q],"files":%q,"files":%q}`, h, filesOf("one"), f),
		"a number with a point":     fmt.Sprintf(`{"version":2.0,"prev":[%q],"files":%q}`, h, f),
		"a number with an exponent": fmt.Sprintf(`{"version":2e0,"prev":[%q],"files":%q}`, h, f),
		"a comma too many":          fmt.Sprintf(`{"version":2,"prev":[%q],"files":%q,}`, h, f),
		"a space":                   fmt.Sprintf(`{"version":2, "prev":[%q],"files":%q}`, h, f),
		"an escape":                 fmt.Sprintf(`{"\\u0076ersion":2,"prev":[%q],"files":%q}`, h, f),
		"a byte order mark":         fmt.Sprintf("\ufeff"+`{"version":2,"prev":[%q],"files":%q}`, h, f),
		"an empty list":             fmt.Sprintf(`{"version":1,"prev":[],"files":%q}`, f),
		"a field that nobody knows": fmt.Sprintf(`{"version":2,"prev":[%q],"files":%q,"more":1}`, h, f),
	} {
		strange = append(strange, chainExample{Name: name, Roster: now, Have: list{one}, Offered: list{phone.SignBytes(approval.KindPolicy, []byte(body))}, Refused: "the body of a policy approval"})
	}
	slices.SortFunc(strange, func(a, b chainExample) int { return strings.Compare(a.Name, b.Name) })
	out = append(out, strange...)
	add("a stranger", "its signer is not an approver on the roster", now, list{one}, list{version(lost, 2, "two", one)})
	add("a signature under another name", "its signer is not an approver on the roster", now, list{one, two}, list{forged})
	add("the signature of another version", "version 3", now, list{one, two}, list{badSig})
	add("a version of a removed app that the roster names", "", naming(old2), nil, list{old1, old2})
	add("a later version of the removed app", "its signer is not an approver on the roster", naming(old2), list{old1, old2}, list{old3})
	add("the next app goes on after the removed one", "", naming(old2), nil, list{old1, old2, after2})
	add("a chain that hides the version that the roster names", "came without the version that the roster names", naming(old2), nil, list{version(phone, 1, "one")})
	add("three versions before it", "names more than two versions", now, list{one}, list{version(phone, 2, "two", one, two, three)})
	add("the same version before it, twice", "names the same version before it twice", now, list{one}, list{version(phone, 2, "two", one, one)})
	add("version 0", "start at 1", now, nil, list{version(phone, 0, "one")})
	add("no version", "a policy with no version", now, nil, list{})
	known := func(name string, have, offered list) {
		out = append(out, chainExample{Name: name, Roster: now, Have: have, Offered: offered, Known: true})
	}
	known("an older version", list{one, two}, list{one})
	known("the same version", list{one, two}, list{one, two})
	known("the side of a split that was repaired", list{one, two, three, other3, other4, repair}, list{other4})
	return out
}

func load[T any](t *testing.T, path string, make func(*testing.T) []T) []T {
	t.Helper()
	if *update {
		data, err := json.MarshalIndent(make(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []T
	if err := json.Unmarshal(data, &out); err != nil || len(out) == 0 {
		t.Fatalf("%d examples: %v", len(out), err)
	}
	return out
}

func TestChainExamples(t *testing.T) {
	for _, e := range load(t, chainFile, makeChainExamples) {
		t.Run(e.Name, func(t *testing.T) {
			have, err := sharedpolicy.Open(e.Have)
			if err != nil {
				t.Fatal(err)
			}
			next, took, err := have.Take(e.Offered, e.Roster)
			switch {
			case e.Refused != "":
				if err == nil || !strings.Contains(err.Error(), e.Refused) {
					t.Fatalf("%v, want %q", err, e.Refused)
				}
				return
			case err != nil:
				t.Fatal(err)
			case took == e.Known:
				t.Fatalf("took: %v", took)
			case e.Known:
				return
			}
			if n, ok := next.Newest(); !ok || n.Hash != e.Offered[len(e.Offered)-1].Hash() {
				t.Errorf("the newest is %d", n.Version)
			}
			// The chain that goes on to the next gateway is whole: each version
			// comes after those that it names, and it reads back.
			for i, v := range next {
				for _, p := range v.Prev {
					if j := slices.IndexFunc(next, func(o sharedpolicy.Version) bool { return o.Hash == p }); j > i {
						t.Errorf("version %d is before the version %d that it names", v.Version, next[j].Version)
					}
				}
			}
			if _, took, err := sharedpolicy.Chain(nil).Take(next.Signed(), e.Roster); err != nil || !took {
				t.Errorf("an empty gateway does not take the chain: %v", err)
			}
		})
	}
}

func TestAGatewayThatWasOffForLongTakesAllVersions(t *testing.T) {
	key := approvaltest.NewKey(t)
	now := roster.Roster{Version: 1, Approvers: []roster.Approver{{Name: "iPhone", Kind: roster.Phone, Approve: key.Public(), Read: approvaltest.NewKey(t).Public()}}}
	all := []approval.Signed{version(key, 1, "one")}
	for n := uint64(2); n <= 1200; n++ {
		all = append(all, version(key, n, fmt.Sprint(n), all[len(all)-1]))
	}
	have, _, err := sharedpolicy.Chain(nil).Take(all[:1], now)
	if err != nil {
		t.Fatal(err)
	}
	if next, took, err := have.Take(all, now); err != nil || !took || len(next) != len(all) {
		t.Fatalf("%d %v %v", len(next), took, err)
	}
}

func TestAnAppShowsEachByteOfTheFiles(t *testing.T) {
	for name, files := range map[string]map[string][]byte{
		"no file":        {},
		"not UTF-8":      {"a.yaml": {0xff}},
		"a strange name": {"a\u202e.yaml": []byte("x")},
		"a line in it":   {"a\n.yaml": []byte("x")},
		"a long name":    {strings.Repeat("a", 201): []byte("x")},
		"too large":      {"a.yaml": make([]byte, 1<<20+1)},
	} {
		if sharedpolicy.CheckFiles(files) == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if err := sharedpolicy.CheckFiles(map[string][]byte{"tools/a.yaml": []byte("tools: {}\n")}); err != nil {
		t.Error(err)
	}
}

// textExample is a change and what an app shows of it.
type textExample struct {
	Name    string                `json:"name"`
	Old     map[string]string     `json:"old"`
	New     map[string]string     `json:"new"`
	Renames []sharedpolicy.Rename `json:"renames,omitempty"`
	Hash    string                `json:"hash"` // of New
	Lines   []string              `json:"lines"`
}

func makeTextExamples(*testing.T) []textExample {
	const old = `gateways:
  mac: {key: "ed25519:A"}
  server: {key: "ed25519:B", secrets_from: mac}
tools:
  github:
    hosts: [api.github.com]
    secrets:
      agent: {reference: op://Dev/GitHub/token, gateways: [mac, server]}
callers:
  gleb: {kind: human}
  coding: {kind: agent, session_ttl: 12h}
  macro: {kind: agent}
`
	long := func(change string) string {
		var b strings.Builder
		for i := range 40 {
			line := "line"
			if i == 3 || i == 10 || i == 30 {
				line = change
			}
			b.WriteString(line + strings.Repeat("x", i%7) + "\n")
		}
		return b.String()
	}
	renamed := strings.NewReplacer("  mac:", "  laptop:", ": mac}", ": laptop}", "[mac,", "[laptop,").Replace(old)
	r := []sharedpolicy.Rename{{From: "mac", To: "laptop"}}
	one := func(s string) map[string]string { return map[string]string{"all.yaml": s} }
	out := []textExample{
		{Name: "nothing changed", Old: one(old), New: one(old)},
		{Name: "all files, with no version before", New: map[string]string{"b.yaml": "b: 1\n", "a/c.yaml": "c: 1\nd: 2\n"}},
		{Name: "a grant added and a caller removed", Old: one(old), New: one(strings.Replace(strings.Replace(old, "gleb: {kind: human}", "gleb: {kind: human, grants: {github/agent: free}}", 1), "  macro: {kind: agent}\n", "", 1))},
		{Name: "a file removed and a file added", Old: map[string]string{"a.yaml": "a: 1\n", "b.yaml": "b: 1\n"}, New: map[string]string{"b.yaml": "b: 1\n", "c.yaml": "c: 1\n"}},
		{Name: "near changes share a hunk and far ones do not", Old: one(long("old")), New: one(long("new"))},
		{Name: "no new line at the end", Old: one("a: 1\nb: 2"), New: one("a: 1\nb: 3\n")},
		{Name: "only the new line at the end", Old: one("a: 1"), New: one("a: 1\n")},
		{Name: "an empty file added", Old: one("a: 1\n"), New: map[string]string{"all.yaml": "a: 1\n", "b.yaml": ""}},
		{Name: "an empty file", Old: map[string]string{"a.yaml": ""}, New: map[string]string{"a.yaml": "a: 1\n"}},
		{Name: "signs that hide are shown", Old: one("a: 1\n"), New: one("a: 1 \u202e\u200b\u3164\u034f\ufe0f\U000e0101\t# é 日本 \u00a0 \a🔑\r\n")},
		{Name: "one letter written in two ways", Old: one("a: \u00e9\n"), New: one("a: e\u0301\n")},
		{Name: "a computer with a new name", Old: one(old), New: one(renamed), Renames: r},
		{Name: "a new name and one more change", Old: one(old), New: one(strings.Replace(renamed, "session_ttl: 12h", "session_ttl: 24h", 1)), Renames: r},
		{Name: "a new name that stays the old one in a place", Old: one(old), New: one(strings.Replace(renamed, "secrets_from: laptop", "secrets_from: mac", 1)), Renames: r},
		{Name: "a new name that was another computer", Old: one(old + "# laptop\n"), New: one(renamed + "# laptop\n"), Renames: r},
		{Name: "a new name on the roster only", Old: one(old), New: one(strings.Replace(old, "session_ttl: 12h", "session_ttl: 24h", 1)), Renames: r},
	}
	for i, e := range out {
		out[i].Hash = policy.HashFiles(bytesOf(e.New)).String()
		out[i].Lines = append([]string{}, sharedpolicy.Text(bytesOf(e.Old), bytesOf(e.New), e.Renames)...)
	}
	return out
}

func bytesOf(files map[string]string) map[string][]byte {
	out := map[string][]byte{}
	for path, text := range files {
		out[path] = []byte(text)
	}
	return out
}

func TestTextExamples(t *testing.T) {
	examples := load(t, textFile, makeTextExamples)
	for i, e := range makeTextExamples(t) {
		if examples[i].Name != e.Name || examples[i].Hash != e.Hash || !slices.Equal(examples[i].Lines, e.Lines) {
			t.Errorf("%s:\n%s\nthe file has:\n%s", e.Name, strings.Join(e.Lines, "\n"), strings.Join(examples[i].Lines, "\n"))
		}
		starts := func(sign string) int {
			return len(slices.DeleteFunc(slices.Clone(e.Lines), func(l string) bool { return !strings.HasPrefix(l, sign) }))
		}
		switch e.Name {
		case "a computer with a new name":
			if len(e.Lines) != 1 || !strings.Contains(e.Lines[0], "“mac” is “laptop” now") {
				t.Errorf("%s: %q", e.Name, e.Lines)
			}
		case "a new name and one more change":
			if starts("+") != 2 || starts("-") != 2 { // with the names of the file
				t.Errorf("%s: %q", e.Name, e.Lines)
			}
		case "a new name that stays the old one in a place", "a new name that was another computer", "a new name on the roster only":
			if starts("The computer") != 0 || starts("-") < 2 {
				t.Errorf("%s: %q", e.Name, e.Lines)
			}
		}
	}
}

func TestRenamesReadsEachVersionOfTheRoster(t *testing.T) {
	gw := func(name string) roster.Gateway {
		k, err := gatewaykey.LoadOrCreate(filepath.Join(t.TempDir(), name))
		if err != nil {
			t.Fatal(err)
		}
		return roster.Gateway{Name: name, Key: k.Public()}
	}
	a, b := gw("a"), gw("b")
	as := func(g roster.Gateway, name string) roster.Gateway { g.Name = name; return g }
	list := func(g ...roster.Gateway) roster.Roster { return roster.Roster{Gateways: g} }
	got := sharedpolicy.Renames([]roster.Roster{list(a, b), list(as(a, "a2"), b), list(as(a, "a2"), gw("b"))})
	if !slices.Equal(got, []sharedpolicy.Rename{{From: "a", To: "a2"}}) {
		t.Errorf("%+v", got)
	}
	if sharedpolicy.Renames(nil) != nil {
		t.Error("no roster has a rename")
	}
}
