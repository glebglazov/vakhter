package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/glebglazov/vakhter/internal/secrets"
)

// This file reads the form that a caller had before ADR 0100: the names of its
// secrets in grants, and their rules in ask and deny. A gateway needs it to
// start on a policy that was approved in that form. It goes away when every
// gateway runs a policy in the new form.

// oldRules are the keys of a caller that only the old form has.
type oldRules struct {
	// Ask has, by tool/secret, a mark for the whole grant or a map from rule
	// to mark.
	Ask map[string]fileAsk `yaml:"ask,omitempty"`
	// Approvals is the older name of ask, with marks for whole grants only.
	Approvals map[string]string `yaml:"approvals,omitempty"`
	// Deny has the deny rules of each grant, by tool/secret.
	Deny map[string][]string `yaml:"deny,omitempty"`
}

// isOld says whether the caller has the old form: a key that only the old form
// has, or a tool in grants with no secret in its name. Only the new form has
// names with a slash.
func (fc fileCaller) isOld() bool {
	n := resolved(&fc.Grants)
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			if strings.Contains(n.Content[i].Value, "/") {
				return false
			}
		}
	}
	return n.Kind == yaml.MappingNode && len(n.Content) > 0 || fc.Ask != nil || fc.Approvals != nil || fc.Deny != nil
}

// oldFormError refuses a staged policy in the old form, with the new grants of
// each caller, ready to paste.
func oldFormError(callers []Caller) error {
	slices.SortFunc(callers, func(a, b Caller) int { return strings.Compare(a.Name, b.Name) })
	var b strings.Builder
	b.WriteString("grants now has one entry for each secret with its whole rule, and ask, deny and approvals are gone\n")
	for _, c := range callers {
		text, err := GrantsText(c)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "\npolicy %s: caller %s: put this in place of its grants, ask, deny and approvals:\n\n", c.File, c.Name)
		for line := range strings.Lines(text) {
			b.WriteString("    " + line)
		}
	}
	return errors.New(strings.TrimRight(b.String(), "\n"))
}

// grantNames is a grant in a policy file: one secret name or a list of them.
type grantNames []string

func (g *grantNames) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*g = grantNames{n.Value}
		return nil
	}
	var names []string
	if err := n.Decode(&names); err != nil {
		return err
	}
	*g = names
	return nil
}

// fileAsk is the ask of one grant as a policy file writes it: a mark for the
// whole grant ("15m"), or a map from rule to mark.
type fileAsk struct {
	Mark   string
	ByRule bool // the file wrote a map, even an empty one
	Rules  []fileAskRule
}

type fileAskRule struct{ Rule, Mark string }

func (a *fileAsk) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Decode(&a.Mark)
	case yaml.MappingNode:
		a.ByRule = true
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode || v.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: each rule of an ask maps to a mark, such as POST /orgs/*/repos: command", k.Line)
			}
			a.Rules = append(a.Rules, fileAskRule{Rule: k.Value, Mark: v.Value})
		}
		return nil
	}
	return fmt.Errorf("line %d: an ask is a mark for the whole grant, such as 15m, or a map from rule to mark", n.Line)
}

// parseAskRules reads the map form of one grant's ask: sorted by rule, with
// no rule twice.
func parseAskRules(in []fileAskRule) ([]AskRule, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("the ask lists no rule; give the whole grant a mark, such as 15m, or list rules as %s", ruleFormText)
	}
	out := make([]AskRule, 0, len(in))
	for _, fr := range in {
		r, err := ParseRule(fr.Rule)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(out, func(o AskRule) bool { return o.Rule.String() == r.String() }) {
			return nil, fmt.Errorf("rule %q is listed twice", r)
		}
		a, err := parseApproval(fr.Mark)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", r, err)
		}
		out = append(out, AskRule{Rule: r, Approval: a})
	}
	sortAskRules(out)
	return out, nil
}

// parseRules reads the deny list of one grant: sorted, with no rule twice.
func parseRules(texts []string) ([]Rule, error) {
	if len(texts) == 0 {
		return nil, fmt.Errorf("deny lists no rule; list rules as %s", ruleFormText)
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

// readOldGrants joins the three lists of the old form into one grant for each
// secret.
func (fc fileCaller) readOldGrants(n *yaml.Node) (map[SecretID]Grant, error) {
	var byTool map[string]grantNames
	if !n.IsZero() {
		if err := n.Decode(&byTool); err != nil {
			return nil, err
		}
	}
	grants := map[SecretID]Grant{}
	for tool, names := range byTool {
		if len(names) == 0 {
			return nil, fmt.Errorf("grant to tool %s names no secret", tool)
		}
		for _, secret := range names {
			id := SecretID{Tool: tool, Name: secret}
			if _, twice := grants[id]; twice {
				return nil, fmt.Errorf("grant to tool %s names secret %s twice", tool, secret)
			}
			grants[id] = Grant{}
		}
	}
	// change sets a part of the grant that ref, an entry of key, names.
	change := func(key, ref string, set func(*Grant) error) error {
		id, err := secrets.ParseID(ref)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		g, ok := grants[id]
		if !ok {
			return fmt.Errorf("%s: %s is not a grant of this caller", key, id)
		}
		if err := set(&g); err != nil {
			return fmt.Errorf("%s: %s: %w", key, id, err)
		}
		grants[id] = g
		return nil
	}
	if len(fc.Ask) > 0 && len(fc.Approvals) > 0 {
		return nil, errors.New("ask and approvals are one key with two names")
	}
	for ref, mark := range fc.Approvals {
		if err := change("approvals", ref, func(g *Grant) (err error) {
			g.Approval, err = parseApproval(mark)
			return err
		}); err != nil {
			return nil, err
		}
	}
	for ref, fa := range fc.Ask {
		if err := change("ask", ref, func(g *Grant) (err error) {
			if fa.ByRule {
				g.AskRules, err = parseAskRules(fa.Rules)
			} else {
				g.Approval, err = parseApproval(fa.Mark)
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	for ref, texts := range fc.Deny {
		if err := change("deny", ref, func(g *Grant) (err error) {
			g.Deny, err = parseRules(texts)
			// The old form could list one rule in ask and in deny.
			g.AskRules = withoutDenied(g.AskRules, g.Deny)
			return err
		}); err != nil {
			return nil, err
		}
	}
	return grants, nil
}
