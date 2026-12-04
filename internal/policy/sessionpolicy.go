package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// maxSessionPolicy is the most characters that STS takes in the plain text of
// a session policy.
const maxSessionPolicy = 2048

// statementKeys are the IAM keys that a statement of a session policy may
// have. Principal is for resource policies, so it is not here.
var statementKeys = []string{"Action", "Condition", "Effect", "NotAction", "NotResource", "Resource", "Sid"}

var sidText = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// statement is one IAM statement of a session policy, as JSON decodes it.
type statement map[string]any

// sessionPolicyDoc is the JSON document that STS gets. vakhter adds Version
// and the Statement wrapper to the list in the policy file.
type sessionPolicyDoc struct {
	Version   string      `json:"Version"`
	Statement []statement `json:"Statement"`
}

// parseSessionPolicy checks the session_policy list of a secret and writes it
// as compact JSON. The keys of each JSON object come out sorted, so the same
// YAML always gives the same text.
func parseSessionPolicy(n *yaml.Node) (string, error) {
	if n.Kind != yaml.SequenceNode {
		return "", errors.New("must be a list of IAM statements")
	}
	if len(n.Content) == 0 {
		return "", errors.New("is empty, and a session with no policy statement has no rights; remove session_policy or add a statement")
	}
	doc := sessionPolicyDoc{Version: "2012-10-17"}
	for i, sn := range n.Content {
		v, err := nodeValue(sn)
		if err != nil {
			return "", fmt.Errorf("statement %d: %w", i+1, err)
		}
		s, ok := v.(map[string]any)
		if !ok {
			return "", fmt.Errorf("statement %d: must be a map such as {Effect: Allow, Action: s3:GetObject, Resource: arn:aws:s3:::bucket/*}", i+1)
		}
		if err := checkStatement(s); err != nil {
			return "", fmt.Errorf("statement %d: %w", i+1, err)
		}
		doc.Statement = append(doc.Statement, s)
	}
	text := compactJSON(doc)
	if len(text) > maxSessionPolicy {
		return "", fmt.Errorf("is %d characters as JSON, and STS takes at most %d", len(text), maxSessionPolicy)
	}
	return text, nil
}

func checkStatement(s statement) error {
	for k := range s {
		if !slices.Contains(statementKeys, k) {
			return fmt.Errorf("key %q is not one of %s", k, strings.Join(statementKeys, ", "))
		}
	}
	if e := s["Effect"]; e != "Allow" && e != "Deny" {
		return fmt.Errorf("Effect must be Allow or Deny, got %v", e)
	}
	for _, pair := range [][2]string{{"Action", "NotAction"}, {"Resource", "NotResource"}} {
		_, has := s[pair[0]]
		_, hasNot := s[pair[1]]
		if has == hasNot {
			return fmt.Errorf("must have one of %s and %s", pair[0], pair[1])
		}
		key := pair[0]
		if hasNot {
			key = pair[1]
		}
		if !isStringOrList(s[key]) {
			return fmt.Errorf("%s must be a text or a list of texts", key)
		}
	}
	if c, ok := s["Condition"]; ok {
		if _, isMap := c.(map[string]any); !isMap {
			return errors.New("Condition must be a map, such as {StringLike: {s3:prefix: [dir/*]}}")
		}
	}
	if sid, ok := s["Sid"]; ok {
		if text, isText := sid.(string); !isText || !sidText.MatchString(text) {
			return fmt.Errorf("Sid must be letters and digits, got %v", sid)
		}
	}
	return nil
}

func isStringOrList(v any) bool {
	switch v := v.(type) {
	case string:
		return v != ""
	case []any:
		for _, e := range v {
			if text, ok := e.(string); !ok || text == "" {
				return false
			}
		}
		return len(v) > 0
	}
	return false
}

// nodeValue turns a YAML node into the value that JSON writes. A date stays
// the text that the file has, and a map key must be a text.
func nodeValue(n *yaml.Node) (any, error) {
	switch n.Kind {
	case yaml.AliasNode:
		return nodeValue(n.Alias)
	case yaml.SequenceNode:
		list := make([]any, len(n.Content))
		for i, e := range n.Content {
			v, err := nodeValue(e)
			if err != nil {
				return nil, err
			}
			list[i] = v
		}
		return list, nil
	case yaml.MappingNode:
		m := make(map[string]any, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("line %d: a map key must be a text", k.Line)
			}
			if _, dup := m[k.Value]; dup {
				return nil, fmt.Errorf("line %d: key %s is given twice", k.Line, k.Value)
			}
			val, err := nodeValue(v)
			if err != nil {
				return nil, err
			}
			m[k.Value] = val
		}
		return m, nil
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!str", "!!timestamp", "!!binary":
			return n.Value, nil
		}
		var v any
		if err := n.Decode(&v); err != nil {
			return nil, fmt.Errorf("line %d: %w", n.Line, err)
		}
		if f, ok := v.(float64); ok && (math.IsNaN(f) || math.IsInf(f, 0)) {
			return nil, fmt.Errorf("line %d: %s is not a number that JSON can hold", n.Line, n.Value)
		}
		return v, nil
	}
	return nil, fmt.Errorf("line %d: not a value that JSON can hold", n.Line)
}

// compactJSON writes v with no spaces, and with <, > and & as they are.
func compactJSON(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(fmt.Sprintf("policy: a checked session policy is not JSON: %v", err))
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// statements reads the session policy back. Load checked it, so it is valid.
func (k AWSKey) statements() []statement {
	if k.SessionPolicy == "" {
		return nil
	}
	var doc sessionPolicyDoc
	if err := json.Unmarshal([]byte(k.SessionPolicy), &doc); err != nil {
		panic(fmt.Sprintf("policy: a checked session policy is not JSON: %v", err))
	}
	return doc.Statement
}

// StatementCount is the number of statements in the session policy, 0 when
// the secret has none.
func (k AWSKey) StatementCount() int { return len(k.statements()) }

// sessionPolicyNode is the session_policy list that Files writes, so that
// Load reads back the same JSON.
func (k AWSKey) sessionPolicyNode() (yaml.Node, error) {
	var n yaml.Node
	if k.SessionPolicy == "" {
		return n, nil
	}
	err := n.Encode(k.statements())
	return n, err
}

// String is the statement in a short form for the person who approves:
// "Allow s3:GetObject on arn:aws:s3:::bucket/*", with the condition as JSON.
func (s statement) String() string {
	var b strings.Builder
	if sid, ok := s["Sid"]; ok {
		fmt.Fprintf(&b, "%s: ", sid)
	}
	b.WriteString(s["Effect"].(string))
	if a, ok := s["Action"]; ok {
		b.WriteString(" " + listText(a))
	} else {
		b.WriteString(" all but " + listText(s["NotAction"]))
	}
	if r, ok := s["Resource"]; ok {
		b.WriteString(" on " + listText(r))
	} else {
		b.WriteString(" on all but " + listText(s["NotResource"]))
	}
	if c, ok := s["Condition"]; ok {
		b.WriteString(" if " + compactJSON(c))
	}
	return b.String()
}

func listText(v any) string {
	if text, ok := v.(string); ok {
		return text
	}
	var parts []string
	for _, e := range v.([]any) {
		parts = append(parts, e.(string))
	}
	return strings.Join(parts, ", ")
}

// statementsText is the short form of each statement, joined with "; ".
func statementsText(list []statement) string {
	texts := make([]string, len(list))
	for i, s := range list {
		texts[i] = s.String()
	}
	return strings.Join(texts, "; ")
}

// countText is "1 statement" or "2 statements".
func countText(n int) string {
	if n == 1 {
		return "1 statement"
	}
	return fmt.Sprintf("%d statements", n)
}
