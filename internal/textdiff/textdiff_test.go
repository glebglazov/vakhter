package textdiff

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func TestADiffShowsEachChangedLineWithItsContextAsGitDoes(t *testing.T) {
	old := map[string]string{"p.yaml": "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n"}
	next := map[string]string{"p.yaml": "a\nb\nc\nD\ne\nf\ng\nh\ni\nj\nk\n"}
	want := []string{
		"--- a/p.yaml", "+++ b/p.yaml",
		"@@ -1,10 +1,11 @@",
		" a", " b", " c", "-d", "+D", " e", " f", " g", " h", " i", " j", "+k",
	}
	if got := Unified(old, next); !slices.Equal(got, want) {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
}

func TestChangesFarApartGetTwoHunks(t *testing.T) {
	var a, b []string
	for i := range 20 {
		a = append(a, fmt.Sprint(i))
		b = append(b, fmt.Sprint(i))
	}
	b[1], b[18] = "one", "eighteen"
	got := Unified(map[string]string{"f": strings.Join(a, "\n")}, map[string]string{"f": strings.Join(b, "\n")})
	var heads []string
	for _, l := range got {
		if strings.HasPrefix(l, "@@") {
			heads = append(heads, l)
		}
	}
	if !slices.Equal(heads, []string{"@@ -1,5 +1,5 @@", "@@ -16,5 +16,5 @@"}) {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
}

func TestANewFileComesFromDevNullAndAGoneFileGoesToIt(t *testing.T) {
	got := Unified(map[string]string{"old": "x\n"}, map[string]string{"new": "y\n"})
	want := []string{"--- /dev/null", "+++ b/new", "@@ -0,0 +1,1 @@", "+y", "--- a/old", "+++ /dev/null", "@@ -1,1 +0,0 @@", "-x"}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
}

func TestEqualFilesGiveNoLines(t *testing.T) {
	f := map[string]string{"a": "1\n2\n", "b": ""}
	if got := Unified(f, f); len(got) != 0 {
		t.Fatalf("got %q", got)
	}
}

// A terminal runs an escape, a carriage return writes over the line, and a
// bidi control turns the text around. Each is written out, on both sides.
func TestACharacterThatWouldNotShowAsItselfIsWrittenOut(t *testing.T) {
	got := Unified(map[string]string{"p": "a\n"}, map[string]string{"p": "a\x1b[2K\rhost: ok\u202e\n"})
	if !slices.Contains(got, `+a\u{1b}[2K\u{d}host: ok\u{202e}`) {
		t.Fatalf("got %q", got)
	}
	for _, l := range got {
		if strings.ContainsFunc(l, hidden) {
			t.Fatalf("a hidden character is left in %q", l)
		}
	}
	if Escape("tab\there é") != "tab\there é" {
		t.Fatal("a tab or a letter was written out")
	}
}

// TestApplyingTheDiffGivesTheNewFiles is the property that the approval text
// rests on: the diff holds every change, in order, and nothing else.
func TestApplyingTheDiffGivesTheNewFiles(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	words := []string{"a", "b", "c", "-- x", "+ y", "", " z", "--- a/p"}
	file := func() string {
		var ls []string
		for range r.IntN(30) {
			ls = append(ls, words[r.IntN(len(words))])
		}
		return strings.Join(ls, "\n")
	}
	for range 2000 {
		old, next := map[string]string{}, map[string]string{}
		for _, p := range []string{"one", "two", "three"} {
			if r.IntN(4) > 0 {
				old[p] = file()
			}
			if r.IntN(4) > 0 {
				next[p] = file()
			}
		}
		got, err := Apply(old, Unified(old, next))
		if err != nil {
			t.Fatalf("%v\nold %q\nnext %q\ndiff %q", err, old, next, Unified(old, next))
		}
		want := map[string][]string{}
		for p, s := range next {
			want[p] = lines(s)
		}
		if len(got) != len(want) {
			t.Fatalf("files %q, want %q", got, want)
		}
		for p := range want {
			if !slices.Equal(got[p], want[p]) {
				t.Fatalf("%s: got %q, want %q\ndiff %q", p, got[p], want[p], Unified(old, next))
			}
		}
	}
}

func TestApplyRefusesADiffThatDoesNotFit(t *testing.T) {
	d := Unified(map[string]string{"p": "a\nb\n"}, map[string]string{"p": "a\nc\n"})
	if _, err := Apply(map[string]string{"p": "a\nX\n"}, d); err == nil {
		t.Fatal("a diff applied to a file that it does not fit")
	}
	dropped := slices.DeleteFunc(slices.Clone(d), func(l string) bool { return l == "+c" })
	if _, err := Apply(map[string]string{"p": "a\nb\n"}, dropped); err == nil {
		t.Fatal("a diff with a missing line applied")
	}
}
