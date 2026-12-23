package policy

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Rule is one operation rule of a grant: an HTTP method and a path pattern,
// and for a GraphQL endpoint the name of a field. A deny rule refuses each
// call of the grant that it matches (ADR 0069).
//
// The text form is "METHOD /path" or "METHOD /path field": "POST /orgs/*/repos",
// "POST /graphql createRepository". METHOD is an HTTP method in capitals, or
// * for any. Each * of the path is one whole segment.
type Rule struct {
	Method string
	// Segments are the parts of the path between the slashes; "*" is any one.
	Segments []string
	// Field is a GraphQL field name. When it is set, the rule matches only a
	// call whose GraphQL document names it (see GraphQLNames).
	Field string
}

var (
	ruleMethod = regexp.MustCompile(`^(\*|[A-Z]+)$`)
	// A path segment as the rule writes it: no space, no *, no ? and no #.
	ruleSegment  = regexp.MustCompile(`^[^\s*?#/]+$`)
	graphQLName  = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]*$`)
	ruleFormText = `"METHOD /path" or "METHOD /path field", for example "POST /orgs/*/repos" or "POST /graphql createRepository"`
)

// ParseRule reads the text form of a rule.
func ParseRule(text string) (Rule, error) {
	words := strings.Fields(text)
	if len(words) < 2 || len(words) > 3 {
		return Rule{}, fmt.Errorf("rule %q must be %s", text, ruleFormText)
	}
	r := Rule{Method: words[0]}
	if !ruleMethod.MatchString(r.Method) {
		return Rule{}, fmt.Errorf("rule %q: the method must be an HTTP method in capitals, such as POST, or * for any", text)
	}
	p := words[1]
	if !strings.HasPrefix(p, "/") {
		return Rule{}, fmt.Errorf("rule %q: the path must start with /", text)
	}
	if p != "/" {
		for _, s := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
			if s != "*" && !ruleSegment.MatchString(s) {
				return Rule{}, fmt.Errorf("rule %q: each part of the path must be a name or a whole *, with no ? or #", text)
			}
			r.Segments = append(r.Segments, s)
		}
	}
	if len(words) == 3 {
		if !graphQLName.MatchString(words[2]) {
			return Rule{}, fmt.Errorf("rule %q: %q is not a GraphQL field name", text, words[2])
		}
		r.Field = words[2]
	}
	return r, nil
}

func (r Rule) String() string {
	s := r.Method + " /" + strings.Join(r.Segments, "/")
	if r.Field != "" {
		s += " " + r.Field
	}
	return s
}

// MarshalText writes the rule as the policy files write it.
func (r Rule) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

func (r *Rule) UnmarshalText(b []byte) error {
	parsed, err := ParseRule(string(b))
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

// MatchesCall says whether the method and the path of a call match the rule.
// A rule with a Field matches the call only when the GraphQL document of the
// call names the field too; the caller of MatchesCall checks that part.
//
// The path is cleaned first ("//" and ".." go, and a slash at the end), and
// the segments compare with no regard to case, so a spelling of the same path
// that the API would take does not pass the rule.
func (r Rule) MatchesCall(method, urlPath string) bool {
	if r.Method != "*" && !strings.EqualFold(r.Method, method) {
		return false
	}
	clean := path.Clean("/" + urlPath)
	var segs []string
	if clean != "/" {
		segs = strings.Split(strings.TrimPrefix(clean, "/"), "/")
	}
	if len(segs) != len(r.Segments) {
		return false
	}
	for i, s := range r.Segments {
		if s != "*" && !strings.EqualFold(s, segs[i]) {
			return false
		}
	}
	return true
}

// GraphQLNames gives each name in a GraphQL document: every word of letters,
// digits and _ outside strings and comments. A field name, an alias, a
// fragment name and a variable all count, so a rule cannot miss a field that
// hides in a fragment or under an alias. It fails when a string does not end,
// because then it cannot tell names from text.
func GraphQLNames(doc string) (map[string]bool, error) {
	names := map[string]bool{}
	for i := 0; i < len(doc); {
		c := doc[i]
		switch {
		case c == '#':
			for i < len(doc) && doc[i] != '\n' && doc[i] != '\r' {
				i++
			}
		case strings.HasPrefix(doc[i:], `"""`):
			end := blockStringEnd(doc, i+3)
			if end < 0 {
				return nil, fmt.Errorf("a block string does not end")
			}
			i = end
		case c == '"':
			i++
			for i < len(doc) && doc[i] != '"' {
				if doc[i] == '\\' {
					i++
				} else if doc[i] == '\n' || doc[i] == '\r' {
					return nil, fmt.Errorf("a string does not end on its line")
				}
				i++
			}
			if i >= len(doc) {
				return nil, fmt.Errorf("a string does not end")
			}
			i++
		case isNameByte(c):
			start := i
			for i < len(doc) && isNameByte(doc[i]) {
				i++
			}
			names[doc[start:i]] = true
		default:
			i++
		}
	}
	return names, nil
}

// blockStringEnd is the index after the """ that ends a block string whose
// text starts at i, or -1. \""" is part of the text.
func blockStringEnd(doc string, i int) int {
	for i < len(doc) {
		if strings.HasPrefix(doc[i:], `\"""`) {
			i += 4
			continue
		}
		if strings.HasPrefix(doc[i:], `"""`) {
			return i + 3
		}
		i++
	}
	return -1
}

func isNameByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// parseRules reads the deny list of one grant: sorted, with no rule twice.
func parseRules(texts []string) ([]Rule, error) {
	if len(texts) == 0 {
		return nil, fmt.Errorf("deny lists no rule; remove the grant's operations, or list rules as %s", ruleFormText)
	}
	rules := make([]Rule, 0, len(texts))
	for _, text := range texts {
		r, err := ParseRule(text)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(rules, func(o Rule) bool { return o.String() == r.String() }) {
			return nil, fmt.Errorf("rule %q is listed twice", r)
		}
		rules = append(rules, r)
	}
	sortRules(rules)
	return rules, nil
}

func sortRules(rules []Rule) {
	slices.SortFunc(rules, func(a, b Rule) int { return strings.Compare(a.String(), b.String()) })
}

// unionRules is every rule of a and of b, once, sorted.
func unionRules(a, b []Rule) []Rule {
	out := slices.Clone(a)
	for _, r := range b {
		if !slices.ContainsFunc(out, func(o Rule) bool { return o.String() == r.String() }) {
			out = append(out, r)
		}
	}
	sortRules(out)
	return out
}
