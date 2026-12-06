package policy

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func toolDoc(place string) string {
	return "tools:\n  weather:\n    hosts: [api.weather.example]\n    " + place + "\n    secrets: {you: op://Gateway/weather/key}\n"
}

func TestATokenPlaceIsAHeaderOrAQueryParameter(t *testing.T) {
	for place, want := range map[string]Place{
		"header: Authorization":          {InHeader, "Authorization"},
		"token: {header: Authorization}": {InHeader, "Authorization"},
		"token: {query: api_key}":        {InQuery, "api_key"},
		"token: {query: api-key.v2~}":    {InQuery, "api-key.v2~"},
	} {
		p, err := LoadFiles(map[string][]byte{"a.yaml": []byte(toolDoc(place))})
		if err != nil {
			t.Fatalf("%s: %v", place, err)
		}
		if got := p.Tools[0].Token.Place; got != want {
			t.Errorf("%s: place %+v, want %+v", place, got, want)
		}
	}
}

func TestAToolWithTwoTokenPlacesOrNoneOrABadNameDoesNotLoad(t *testing.T) {
	for place, want := range map[string]string{
		"header: A\n    token: {query: q}": "name one token place",
		"token: {header: A, query: q}":     "name one token place",
		"token: {}":                        "header: or token: is required",
		"token: {query: 'a&b'}":            "not a valid query parameter name",
		"token: {header: 'a b'}":           "not a valid header name",
		"token: {cookie: sid}":             "field cookie not found",
	} {
		_, err := LoadFiles(map[string][]byte{"a.yaml": []byte(toolDoc(place))})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", place, err, want)
		}
	}
}

func TestFilesKeepsAQueryPlaceAndTheShortHeader(t *testing.T) {
	doc := toolDoc("token: {query: api_key}") + "  github:\n    hosts: [api.github.com]\n    header: Authorization\n    secrets: {you: op://Gateway/github/key}\n"
	p := mustLoad(t, doc)
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	back, err := LoadFiles(files)
	if err != nil || !Equal(p, back) {
		t.Fatalf("round trip: %v\n%s", err, files["a.yaml"])
	}
	if !strings.Contains(string(files["a.yaml"]), "header: Authorization") {
		t.Fatalf("the short form is gone:\n%s", files["a.yaml"])
	}
}

func mustLoad(t *testing.T, doc string) Policy {
	t.Helper()
	p, err := LoadFiles(map[string][]byte{"a.yaml": []byte(doc)})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAChangeOfTheTokenPlaceIsAnAdditionAndWaitsForAProof(t *testing.T) {
	header := mustLoad(t, toolDoc("header: Authorization"))
	query := mustLoad(t, toolDoc("token: {query: api_key}"))
	other := mustLoad(t, toolDoc("token: {query: key}"))
	for _, c := range []struct {
		old, next Policy
		line      string
	}{
		{header, query, "~tool weather: token header Authorization -> query parameter api_key"},
		{query, header, "~tool weather: token query parameter api_key -> header Authorization"},
		{query, other, "~tool weather: token query parameter api_key -> query parameter key"},
	} {
		d := Compare(c.old, c.next)
		if !slices.Equal(d.Additions, []string{c.line}) || len(d.Removals) != 0 {
			t.Errorf("diff %+v, want addition %q", d, c.line)
		}
		if m := Meet(c.old, c.next); !reflect.DeepEqual(m.Tools[0].Token, c.old.Tools[0].Token) {
			t.Errorf("meet took the new place: %+v", m.Tools[0].Token)
		}
	}
	if d := Compare(query, query); len(d.Additions)+len(d.Removals) != 0 {
		t.Errorf("no change, diff %+v", d)
	}
}
