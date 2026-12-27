// Package textdiff writes the change between two sets of text files as a
// unified diff, the form that git shows. The approval text of a policy change
// is such a diff, so each line of it is a line of a file: a header, a hunk
// head, a line that stays, a line that goes, or a line that comes.
//
// A diff never hides a line. Each changed line is in a hunk, the hunks follow
// the file, the files follow their sorted paths, and nothing is cut. A
// character that a terminal or a page would not print as itself, such as an
// escape, a carriage return or a bidi control, is written as \u{…} on both
// sides, so the text that a person reads is the text that the files hold.
package textdiff

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Context is the number of lines that stay, shown around each change.
const Context = 3

// maxCells limits the table of the line comparison. A larger file is shown as
// all of its old lines gone and all of its new lines come.
const maxCells = 4_000_000

// Unified is the diff from old to next, file by file, in path order. A file
// only in next comes from /dev/null, and a file only in old goes to it. Two
// equal sets give no lines.
func Unified(old, next map[string]string) []string {
	paths := make([]string, 0, len(old)+len(next))
	for p := range old {
		paths = append(paths, p)
	}
	for p := range next {
		if _, ok := old[p]; !ok {
			paths = append(paths, p)
		}
	}
	slices.Sort(paths)
	var out []string
	for _, p := range paths {
		o, inOld := old[p]
		n, inNext := next[p]
		if inOld && inNext && o == n {
			continue
		}
		from, to := "a/"+Escape(p), "b/"+Escape(p)
		if !inOld {
			from = "/dev/null"
		}
		if !inNext {
			to = "/dev/null"
		}
		out = append(out, "--- "+from, "+++ "+to)
		out = append(out, hunks(lines(o), lines(n))...)
	}
	return out
}

// lines splits a file into its escaped lines. The last line needs no newline.
func lines(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	for i, l := range parts {
		parts[i] = Escape(l)
	}
	return parts
}

// Escape writes each rune that would not show as itself as \u{HEX}: control
// characters, format characters such as the bidi controls, and invalid UTF-8.
// A space and a tab stay. A backslash stays too, so \u{1b} in a file and an
// escape in a file look the same; that hides no change, because both are in
// the diff.
func Escape(s string) string {
	if !strings.ContainsFunc(s, hidden) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if hidden(r) {
			fmt.Fprintf(&b, `\u{%x}`, r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func hidden(r rune) bool {
	return r != ' ' && r != '\t' && (r == unicode.ReplacementChar || !unicode.IsPrint(r) || unicode.Is(blank, r))
}

// blank are the letters and marks that Unicode counts as print, and that show
// as nothing. PolicyText.swift has the same.
var blank = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x034F, Hi: 0x034F, Stride: 1}, {Lo: 0x115F, Hi: 0x1160, Stride: 1}, {Lo: 0x17B4, Hi: 0x17B5, Stride: 1},
		{Lo: 0x180B, Hi: 0x180F, Stride: 1}, {Lo: 0x2800, Hi: 0x2800, Stride: 1}, {Lo: 0x3164, Hi: 0x3164, Stride: 1},
		{Lo: 0xFE00, Hi: 0xFE0F, Stride: 1}, {Lo: 0xFFA0, Hi: 0xFFA0, Stride: 1},
	},
	R32: []unicode.Range32{{Lo: 0xE0100, Hi: 0xE01EF, Stride: 1}},
}

type op struct {
	kind byte // ' ', '-' or '+'
	text string
}

// script is the edit from a to b, as lines that stay, go and come, from a
// longest common subsequence.
func script(a, b []string) []op {
	if len(a)*len(b) > maxCells {
		var out []op
		for _, l := range a {
			out = append(out, op{'-', l})
		}
		for _, l := range b {
			out = append(out, op{'+', l})
		}
		return out
	}
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []op
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			out = append(out, op{' ', a[i]})
			i, j = i+1, j+1
		case i < len(a) && (j == len(b) || lcs[i+1][j] >= lcs[i][j+1]):
			out = append(out, op{'-', a[i]})
			i++
		default:
			out = append(out, op{'+', b[j]})
			j++
		}
	}
	return out
}

// hunks groups the changes of a to b with Context lines around each, and
// joins two groups whose context would touch.
func hunks(a, b []string) []string {
	ops := script(a, b)
	var out []string
	for start := 0; start < len(ops); {
		first := slices.IndexFunc(ops[start:], func(o op) bool { return o.kind != ' ' })
		if first < 0 {
			break
		}
		first += start
		lo := max(first-Context, start)
		hi := first
		for k := first; k < len(ops); k++ {
			if ops[k].kind != ' ' {
				hi = k
				continue
			}
			if k-hi > 2*Context {
				break
			}
		}
		end := min(hi+Context+1, len(ops))
		aStart, bStart := 0, 0
		for _, o := range ops[:lo] {
			if o.kind != '+' {
				aStart++
			}
			if o.kind != '-' {
				bStart++
			}
		}
		aLen, bLen := 0, 0
		body := make([]string, 0, end-lo)
		for _, o := range ops[lo:end] {
			if o.kind != '+' {
				aLen++
			}
			if o.kind != '-' {
				bLen++
			}
			body = append(body, string(o.kind)+o.text)
		}
		out = append(out, "@@ -"+span(aStart, aLen)+" +"+span(bStart, bLen)+" @@")
		out = append(out, body...)
		start = end
	}
	return out
}

// span is a hunk range as git writes it: a hunk with no lines on a side
// names the line before it.
func span(start, n int) string {
	if n == 0 {
		return strconv.Itoa(start) + ",0"
	}
	return strconv.Itoa(start+1) + "," + strconv.Itoa(n)
}

// Apply applies a diff from Unified to the escaped lines of old and returns
// the escaped lines of each file after it. It checks each line that stays or
// goes, so a diff that does not fit old is an error. The tests use it to
// prove that a diff holds the whole change and nothing else.
func Apply(old map[string]string, diff []string) (map[string][]string, error) {
	out := map[string][]string{}
	for p, s := range old {
		out[Escape(p)] = lines(s)
	}
	for i := 0; i < len(diff); {
		if !strings.HasPrefix(diff[i], "--- ") || i+1 >= len(diff) || !strings.HasPrefix(diff[i+1], "+++ ") {
			return nil, fmt.Errorf("line %d: %q is not a file header", i+1, diff[i])
		}
		from, to := strings.TrimPrefix(diff[i], "--- "), strings.TrimPrefix(diff[i+1], "+++ ")
		i += 2
		var src []string
		path := strings.TrimPrefix(to, "b/")
		if from != "/dev/null" {
			p := strings.TrimPrefix(from, "a/")
			var ok bool
			if src, ok = out[p]; !ok {
				return nil, fmt.Errorf("line %d: no file %s", i-1, p)
			}
			path = p
		}
		var dst []string
		at := 0
		for i < len(diff) && strings.HasPrefix(diff[i], "@@ ") {
			var aStart, aLen, bStart, bLen int
			if _, err := fmt.Sscanf(diff[i], "@@ -%d,%d +%d,%d @@", &aStart, &aLen, &bStart, &bLen); err != nil {
				return nil, fmt.Errorf("line %d: hunk head %q: %w", i+1, diff[i], err)
			}
			if aLen > 0 {
				aStart--
			}
			if aStart < at || aStart > len(src) {
				return nil, fmt.Errorf("line %d: the hunk starts at %d, out of order", i+1, aStart+1)
			}
			dst = append(dst, src[at:aStart]...)
			at = aStart
			i++
			// The counts of the head say where the hunk ends, so a line that
			// goes and reads "-- x" is not taken for a file header.
			for aLen > 0 || bLen > 0 {
				if i >= len(diff) || diff[i] == "" {
					return nil, fmt.Errorf("line %d: the hunk ends early", i+1)
				}
				text := diff[i][1:]
				switch diff[i][0] {
				case ' ', '-':
					if at >= len(src) || src[at] != text {
						return nil, fmt.Errorf("line %d: %q does not match the file", i+1, diff[i])
					}
					if diff[i][0] == ' ' {
						dst, bLen = append(dst, text), bLen-1
					}
					at, aLen = at+1, aLen-1
				case '+':
					dst, bLen = append(dst, text), bLen-1
				default:
					return nil, fmt.Errorf("line %d: %q is not a line of a hunk", i+1, diff[i])
				}
				if aLen < 0 || bLen < 0 {
					return nil, fmt.Errorf("line %d: the hunk is longer than its head says", i+1)
				}
				i++
			}
		}
		dst = append(dst, src[at:]...)
		delete(out, path)
		if to != "/dev/null" {
			out[path] = dst
		}
	}
	return out, nil
}
