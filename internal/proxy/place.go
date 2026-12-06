package proxy

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/glebglazov/vakhter/internal/policy"
)

// tokenPlace is where a tool's caller puts its gateway token, and so where the
// secret goes. find reads the token out of a request; the found it returns
// remembers the place, so apply can put the secret back there. A tool gets the
// forward steps find and apply from its place; authorize is the same for all.
type tokenPlace interface {
	find(r *http.Request) (found, bool)
}

// found is a gateway token in a request, with what apply needs to replace it.
type found struct {
	word tokenWord
	// apply sets secret in out, the outgoing request, in the token's place. It
	// returns the scrub list: every value that the answer must not carry.
	apply func(out *http.Request, secret string) (scrub []string)
}

// placeOf is the token place of a tool.
func placeOf(t policy.Tool) tokenPlace {
	if t.Token.Place.Kind == policy.InQuery {
		return queryPlace{name: t.Token.Place.Name}
	}
	return headerPlace{name: t.Token.Place.Name}
}

// headerPlace takes the token from one header, in one of the three shapes that
// readCredential knows, and puts the secret in the same shape.
type headerPlace struct{ name string }

func (p headerPlace) find(r *http.Request) (found, bool) {
	cred, ok := readCredential(r.Header.Get(p.name))
	if !ok {
		return found{}, false
	}
	return found{word: cred.word, apply: func(out *http.Request, secret string) []string {
		header, encoded := cred.with(secret)
		out.Header.Set(p.name, header)
		if encoded != "" {
			return []string{secret, encoded}
		}
		return []string{secret}
	}}, true
}

// queryPlace takes the token from the URL-decoded value of one query
// parameter, so a caller sends "?api_key=vkt_…%23you" (a URL cannot hold '#').
// It puts the secret in the same parameter and leaves every other pair as the
// caller wrote it. A second pair of the same parameter is dropped: it could
// hold a gateway token of its own.
type queryPlace struct{ name string }

func (p queryPlace) find(r *http.Request) (found, bool) {
	var value string
	for _, pair := range strings.Split(r.URL.RawQuery, "&") {
		if key, v, _ := strings.Cut(pair, "="); queryKey(key) == p.name {
			value, _ = url.QueryUnescape(v)
			break
		}
	}
	if value == "" {
		return found{}, false
	}
	return found{word: parseTokenWord(value), apply: func(out *http.Request, secret string) []string {
		escaped := url.QueryEscape(secret)
		pairs := strings.Split(out.URL.RawQuery, "&")
		kept := pairs[:0]
		placed := false
		for _, pair := range pairs {
			if key, _, _ := strings.Cut(pair, "="); queryKey(key) != p.name {
				kept = append(kept, pair)
			} else if !placed {
				kept = append(kept, p.name+"="+escaped)
				placed = true
			}
		}
		out.URL.RawQuery = strings.Join(kept, "&")
		// An answer may echo the URL, escaped either way.
		scrub := []string{secret}
		for _, form := range []string{escaped, url.PathEscape(secret)} {
			if form != secret && !slices.Contains(scrub, form) {
				scrub = append(scrub, form)
			}
		}
		return scrub
	}}, true
}

func queryKey(raw string) string {
	k, err := url.QueryUnescape(raw)
	if err != nil {
		return raw
	}
	return k
}
