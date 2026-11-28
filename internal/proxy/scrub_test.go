package proxy

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestScrubReader(t *testing.T) {
	cases := map[string]string{
		"plain":       "hello",
		"one":         "a SECRET b",
		"two":         "SECRETSECRET",
		"edge":        "SECRET",
		"near miss":   "SECRE SECRE",
		"partial end": "end SECR",
		"overlap":     "SESECRET",
	}
	for name, in := range cases {
		want := strings.ReplaceAll(in, "SECRET", "[vakhter]")
		for rname, wrap := range map[string]func(io.Reader) io.Reader{
			"whole": func(r io.Reader) io.Reader { return r },
			"byte":  iotest.OneByteReader,
			"half":  iotest.HalfReader,
		} {
			got, err := io.ReadAll(newScrubReader(wrap(strings.NewReader(in)), "SECRET", "[vakhter]"))
			if err != nil || string(got) != want {
				t.Errorf("%s/%s: got %q want %q (%v)", name, rname, got, want, err)
			}
		}
	}
}
