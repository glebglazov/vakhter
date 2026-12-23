package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/glebglazov/vakhter/internal/policy"
)

// maxCheckedBody is the largest body that a rule with a GraphQL field reads.
// A larger body cannot be checked, so the rule refuses it.
const maxCheckedBody = 1 << 20

// deniedBy finds the first deny rule of a grant that a call matches, so the
// call is refused before it asks for an approval or gets the secret. why is
// the audit reason, and names the rule. A rule with a field reads the body,
// and puts it back for the call to go on. When the body cannot be read as a
// GraphQL document, a rule with a field refuses the call: the gateway cannot
// tell that the field is not in it.
func deniedBy(r *http.Request, rules []policy.Rule) (why string, denied bool) {
	var names map[string]bool
	var unreadable string
	read := false
	for _, rule := range rules {
		if !rule.MatchesCall(r.Method, r.URL.Path) {
			continue
		}
		if rule.Field == "" {
			return "deny rule " + rule.String(), true
		}
		if !read {
			read = true
			names, unreadable = graphQLNamesOf(r)
		}
		if unreadable != "" {
			return "deny rule " + rule.String() + ": " + unreadable, true
		}
		if names[rule.Field] {
			return "deny rule " + rule.String(), true
		}
	}
	return "", false
}

// graphQLNamesOf reads the body of a GraphQL call, puts it back, and gives the
// names in each of its documents. unreadable says why it could not.
func graphQLNamesOf(r *http.Request) (names map[string]bool, unreadable string) {
	if enc := r.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return nil, "the body is encoded, so it cannot be checked"
	}
	if r.Body == nil || r.Body == http.NoBody {
		return nil, "the call has no GraphQL document"
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxCheckedBody+1))
	r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	if err != nil {
		return nil, "the body could not be read"
	}
	if len(body) > maxCheckedBody {
		return nil, "the body is too large to check"
	}
	docs, err := graphQLDocuments(body)
	if err != nil || len(docs) == 0 {
		return nil, "the call has no GraphQL document"
	}
	names = map[string]bool{}
	for _, doc := range docs {
		found, err := policy.GraphQLNames(doc)
		if err != nil {
			return nil, "the GraphQL document cannot be read: " + err.Error()
		}
		for n := range found {
			names[n] = true
		}
	}
	return names, ""
}

// graphQLDocuments gives every "query" value of a GraphQL body: one object, or
// an array of objects for a batch. It reads each key of each object, so a
// "query" key that comes twice gives both values.
func graphQLDocuments(body []byte) ([]string, error) {
	trimmed := bytes.TrimSpace(body)
	var objects []json.RawMessage
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &objects); err != nil {
			return nil, err
		}
	} else {
		objects = []json.RawMessage{trimmed}
	}
	var docs []string
	for _, obj := range objects {
		dec := json.NewDecoder(bytes.NewReader(obj))
		if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
			return nil, errors.New("not a JSON object")
		}
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			var value json.RawMessage
			if err := dec.Decode(&value); err != nil {
				return nil, err
			}
			if tok != "query" {
				continue
			}
			var doc string
			if err := json.Unmarshal(value, &doc); err != nil {
				return nil, errors.New("query is not a string")
			}
			docs = append(docs, doc)
		}
	}
	return docs, nil
}
