package release_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/roster"
)

var update = flag.Bool("update", false, "write testdata/approval/releases.json again, with new keys")

// The Swift app reads the same file, so it shows the code that the terminal
// shows, and signs what a gateway takes.
const examplesFile = "../../testdata/approval/releases.json"

type examples struct {
	Contents []contentExample `json:"contents"`
	Chains   []chainExample   `json:"chains"`
}

type contentExample struct {
	Name    string          `json:"name"`
	Content release.Content `json:"content"`
	Hash    approval.Hash   `json:"hash"`
	Code    string          `json:"code"`
}

type chainExample struct {
	Name    string            `json:"name"`
	Roster  roster.Roster     `json:"roster"`
	Have    []approval.Signed `json:"have"`
	Offered []approval.Signed `json:"offered"`
	Known   bool              `json:"known,omitempty"`
	Refused string            `json:"refused,omitempty"` // a part of the Go error; empty: it takes them
}

func file(data string) release.File {
	return release.File{Hash: approval.Hash(sum(data)), Size: int64(len(data))}
}

func sum(data string) []byte { h := sha256.Sum256([]byte(data)); return h[:] }

func content(changes ...string) release.Content {
	return release.Content{
		Commit: strings.Repeat("ab", 20), Time: 1798500000, Changes: changes,
		Files: map[release.Target]release.File{"linux/amd64": file("linux"), "darwin/arm64": file("a mac")},
	}
}

func sign(by approvaltest.Key, n uint64, c release.Content, prev ...approval.Signed) approval.Signed {
	b := release.Body{Number: n, Content: c.Hash()}
	for _, p := range prev {
		b.Prev = append(b.Prev, p.Hash())
	}
	return by.Sign(approval.KindRelease, b)
}

func makeExamples(t *testing.T) examples {
	var out examples
	for name, c := range map[string]release.Content{
		"no changes":                    content(),
		"two changes":                   content("Fix the relay (#2)", "Add a page (#1)"),
		"the same words in one change":  content("Fix the relay (#2)Add a page (#1)"),
		"characters that JSON escapes":  content(`a <b> & "c" / d \ e`, "\u2028 é 👩‍💻"),
		"an é of two code points":       content("e\u0301"),
		"a control character in a line": content("a\u0007b\tc"),
	} {
		out.Contents = append(out.Contents, contentExample{name, c, c.Hash(), c.Code()})
	}
	phone, mac, lost := approvaltest.NewKey(t), approvaltest.NewKey(t), approvaltest.NewKey(t)
	now := roster.Roster{Version: 1, Approvers: []roster.Approver{
		{Name: "iPhone", Kind: roster.Phone, Approve: phone.Public(), Read: approvaltest.NewKey(t).Public()},
		{Name: "laptop", Kind: roster.Mac, Approve: mac.Public(), Read: approvaltest.NewKey(t).Public()},
	}}
	type list = []approval.Signed
	one := sign(phone, 1, content("one"))
	two := sign(phone, 2, content("two"), one)
	old := sign(lost, 1, content("old"))
	add := func(name, refused string, known bool, have, offered list) {
		out.Chains = append(out.Chains, chainExample{name, now, append(list{}, have...), offered, known, refused})
	}
	badSig := two
	badSig.Sig = one.Sig
	add("the first release", "", false, nil, list{one})
	add("the next release", "", false, list{one}, list{two})
	add("a release that is known", "", true, list{one, two}, list{one})
	add("a gap", "it does not come after the version here", false, list{one}, list{sign(phone, 3, content("three"), two)})
	add("a release that a Mac signed", "only an iPhone or iPad may", false, list{one}, list{sign(mac, 2, content("two"), one)})
	add("a stranger", "its signer is not an approver on the roster", false, nil, list{old})
	add("a release after one of a removed iPhone", "", false, list{old}, list{sign(phone, 2, content("two"), old)})
	add("the signature of another release", "release 2", false, list{one}, list{badSig})
	add("a policy version", "approval", false, nil, list{phone.Sign(approval.KindPolicy, release.Body{Number: 1, Content: content().Hash()})})
	return out
}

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
	var all examples
	if err := json.Unmarshal(data, &all); err != nil || len(all.Contents) == 0 || len(all.Chains) == 0 {
		t.Fatalf("%+v: %v", all, err)
	}
	codes := map[string]string{}
	for _, e := range all.Contents {
		if err := e.Content.Check(); err != nil {
			t.Errorf("%s: %v", e.Name, err)
		}
		if e.Content.Hash() != e.Hash || e.Content.Code() != e.Code || len(e.Code) != 16 {
			t.Errorf("%s: code %s, want %s", e.Name, e.Content.Code(), e.Code)
		}
		if other, ok := codes[e.Code]; ok {
			t.Errorf("%s and %s have one code", e.Name, other)
		}
		codes[e.Code] = e.Name
	}
	for _, e := range all.Chains {
		t.Run(e.Name, func(t *testing.T) {
			have, err := release.Open(e.Have)
			if err != nil {
				t.Fatal(err)
			}
			next, took, err := release.Take(have, e.Offered, e.Roster)
			if e.Refused != "" {
				if err == nil || !strings.Contains(err.Error(), e.Refused) {
					t.Fatalf("%v, want %q", err, e.Refused)
				}
				return
			}
			if err != nil || took == e.Known {
				t.Fatalf("took %v: %v", took, err)
			}
			if n, ok := next.Newest(); !e.Known && (!ok || n.Hash != e.Offered[len(e.Offered)-1].Hash()) {
				t.Errorf("the newest is %d", n.Number)
			}
		})
	}
}

func TestEachValueOfAReleaseChangesItsCode(t *testing.T) {
	seen := map[string]string{content("x").Code(): "the release"}
	for name, change := range map[string]func(*release.Content){
		"commit":  func(c *release.Content) { c.Commit = strings.Repeat("cd", 20) },
		"time":    func(c *release.Content) { c.Time++ },
		"change":  func(c *release.Content) { c.Changes = []string{"y"} },
		"hash":    func(c *release.Content) { c.Files["linux/amd64"] = file("Linux") },
		"size":    func(c *release.Content) { f := c.Files["linux/amd64"]; f.Size++; c.Files["linux/amd64"] = f },
		"no file": func(c *release.Content) { delete(c.Files, "linux/amd64") },
		"target": func(c *release.Content) {
			c.Files["linux/arm64"] = c.Files["linux/amd64"]
			delete(c.Files, "linux/amd64")
		},
	} {
		c := content("x")
		change(&c)
		if other, ok := seen[c.Code()]; ok {
			t.Errorf("another %s gives the code of %s", name, other)
		}
		seen[c.Code()] = name
	}
}

func TestAContentThatNobodyCanUseIsRefused(t *testing.T) {
	for want, change := range map[string]func(*release.Content){
		"40 hex digits":      func(c *release.Content) { c.Commit = "HEAD" },
		"no time":            func(c *release.Content) { c.Time = 0 },
		"names 201 changes":  func(c *release.Content) { c.Changes = make([]string, 201) },
		"too long":           func(c *release.Content) { c.Changes = []string{strings.Repeat("a", 301)} },
		"not UTF-8":          func(c *release.Content) { c.Changes = []string{"\xff"} },
		"1 to 8 files":       func(c *release.Content) { c.Files = nil },
		"is not a target":    func(c *release.Content) { c.Files["../../etc"] = file("x") },
		"has 0 bytes":        func(c *release.Content) { c.Files["linux/amd64"] = release.File{} },
		"has 99999999 bytes": func(c *release.Content) { c.Files["linux/amd64"] = release.File{Size: 99999999} },
	} {
		c := content("x")
		change(&c)
		if err := c.Check(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
}

func put(t *testing.T, s *release.Store, f release.File, offset int64, data string, want int64) {
	t.Helper()
	if has, err := s.Put(f, offset, []byte(data)); err != nil || has != want {
		t.Fatalf("put %q at %d: %d, %v; want %d", data, offset, has, err, want)
	}
}

func TestAFileComesInPartsAndIsCheckedBeforeItGetsItsName(t *testing.T) {
	dir := t.TempDir()
	s, f := release.OpenStore(dir), file("one two")
	put(t, s, f, 0, "one", 3)
	put(t, s, f, 0, "one", 3) // a second sender: nothing changes
	put(t, s, f, 5, "wo", 3)  // a gap
	if _, err := os.Stat(s.Path(f)); err == nil {
		t.Fatal("half a file has its name")
	}
	put(t, release.OpenStore(dir), f, 3, " two", 7) // after a restart
	put(t, s, f, 0, "one", 7)
	if got, err := s.Part(f, 4); err != nil || string(got) != "two" {
		t.Errorf("%q %v", got, err)
	}

	bad := file("good")
	if _, err := s.Put(bad, 0, []byte("evil")); err == nil || !strings.Contains(err.Error(), "are not the file") {
		t.Fatalf("%v", err)
	}
	if _, err := s.Put(bad, 0, []byte("too long")); err == nil || !strings.Contains(err.Error(), "more than its 4 bytes") {
		t.Fatalf("%v", err)
	}
	put(t, s, bad, 0, "good", 4)

	// A power loss before the rename, or a sender with a false size.
	left := file("left")
	if err := os.WriteFile(s.Path(left)+".part", []byte("left over"), 0o600); err != nil {
		t.Fatal(err)
	}
	put(t, s, left, 0, "left", 4)

	if err := s.Keep(release.Content{Files: map[release.Target]release.File{"a": f}}); err != nil {
		t.Fatal(err)
	}
	if names, _ := filepath.Glob(filepath.Join(dir, "*")); len(names) != 1 || names[0] != s.Path(f) {
		t.Errorf("kept %v", names)
	}
}

func TestAPartHasAtMostTwoMiB(t *testing.T) {
	s := release.OpenStore(t.TempDir())
	data := string(bytes.Repeat([]byte("x"), release.MaxPart+5))
	f := file(data)
	put(t, s, f, 0, data, f.Size)
	for offset, want := range map[int64]int{0: release.MaxPart, release.MaxPart: 5} {
		if got, err := s.Part(f, offset); err != nil || len(got) != want {
			t.Errorf("from %d: %d bytes, %v", offset, len(got), err)
		}
	}
}

func TestShortChangesFitInARelease(t *testing.T) {
	all := []string{strings.Repeat("ä", 400), "bad \xff text"}
	for range 300 {
		all = append(all, "a change")
	}
	got := release.ShortChanges(all)
	c := release.Content{Commit: strings.Repeat("a", 40), Time: 1, Changes: got, Files: map[release.Target]release.File{"linux/amd64": {Size: 1}}}
	if err := c.Check(); err != nil {
		t.Error(err)
	}
	if last := got[len(got)-1]; last != "and 103 older changes" {
		t.Errorf("the last line is %q", last)
	}
	if short := release.ShortChanges([]string{"one"}); len(short) != 1 || short[0] != "one" {
		t.Errorf("a short list became %q", short)
	}
}
