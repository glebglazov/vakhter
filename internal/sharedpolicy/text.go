package sharedpolicy

import (
	"slices"
	"strings"

	"github.com/glebglazov/vakhter/internal/roster"
	"github.com/glebglazov/vakhter/internal/textdiff"
)

// Rename is a gateway that kept its key and got another name.
type Rename struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Renames are the gateways of the newest roster that an older version lists
// with the same key and another name. rosters are all versions, oldest first.
func Renames(rosters []roster.Roster) []Rename {
	var out []Rename
	if len(rosters) == 0 {
		return nil
	}
	for _, now := range rosters[len(rosters)-1].Gateways {
		for _, r := range slices.Backward(rosters) {
			i := slices.IndexFunc(r.Gateways, func(g roster.Gateway) bool { return g.Key.Equal(now.Key) && g.Name != now.Name })
			if i >= 0 {
				if n := (Rename{r.Gateways[i].Name, now.Name}); !slices.Contains(out, n) {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

// Text is what an app shows before its owner signs next in place of old: a
// unified diff of the files as they are, for every gateway. No old files: all
// of next. The apps write it by themselves, and the tests of both read the same
// examples.
//
// A gateway with a new name gives one line in place of a removal and an
// addition of all its blocks. That line is the whole truth only when each old
// name in the files becomes the new one, so in any other case there is no line
// and the diff has all.
func Text(old, next map[string][]byte, renames []Rename) []string {
	from, to := texts(old), texts(next)
	var out []string
	for _, r := range renames {
		if !hasWord(from, r.From) || hasWord(from, r.To) || hasWord(to, r.From) || !hasWord(to, r.To) {
			continue
		}
		for path, text := range from {
			from[path] = replaceWord(text, r.From, r.To)
		}
		out = append(out, "The computer “"+r.From+"” is “"+r.To+"” now, with the same key. Each “"+r.From+"” in the files becomes “"+r.To+"”.")
	}
	return append(out, textdiff.Unified(from, to)...)
}

func texts(files map[string][]byte) map[string]string {
	out := make(map[string]string, len(files))
	for path, data := range files {
		out[path] = string(data)
	}
	return out
}

func hasWord(files map[string]string, word string) bool {
	for _, text := range files {
		if replaceWord(text, word, "") != text {
			return true
		}
	}
	return false
}

// replaceWord replaces word where it stands alone: with no letter, digit, dash
// or underscore at either side.
func replaceWord(text, word, with string) string {
	var out strings.Builder
	last := byte(' ')
	for text != "" {
		if strings.HasPrefix(text, word) && !inWord(last) && (len(text) == len(word) || !inWord(text[len(word)])) {
			out.WriteString(with)
			last, text = word[len(word)-1], text[len(word):]
			continue
		}
		out.WriteByte(text[0])
		last, text = text[0], text[1:]
	}
	return out.String()
}

func inWord(c byte) bool {
	return c == '-' || c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}
