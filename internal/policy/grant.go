package policy

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/glebglazov/vakhter/internal/secrets"
)

// The words of a grant besides the marks: free lets a call through with no
// approval, deny refuses the calls of a rule, and default is the key of what
// happens to the calls that no rule matches (ADR 0100).
const (
	freeWord   = "free"
	denyWord   = "deny"
	defaultKey = "default"
)

// GrantsText is the grants of c as a policy file writes them, from the
// "grants:" line on. The files that the gateway writes, policy show and the
// refusal of the old form all use this one form.
func GrantsText(c Caller) (string, error) {
	n := grantsNode(c)
	if n.IsZero() {
		return "grants: {}\n", nil
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	err := enc.Encode(struct {
		Grants yaml.Node `yaml:"grants"`
	}{n})
	return buf.String(), errors.Join(err, enc.Close())
}

// grantsNode writes one entry for each secret: its mark or free, or a map with
// the default first, then the ask rules, then the deny rules. It is zero for a
// caller with no grant.
func grantsNode(c Caller) yaml.Node {
	if len(c.Grants) == 0 {
		return yaml.Node{}
	}
	word := func(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Value: s} }
	out := yaml.Node{Kind: yaml.MappingNode}
	for _, id := range c.SecretIDs() {
		g := c.Grants[id]
		value := word(freeWord)
		if g.Approval.Needed() {
			value = word(g.Approval.String())
		}
		if len(g.AskRules)+len(g.Deny) > 0 {
			value = &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{word(defaultKey), value}}
			for _, r := range g.AskRules {
				value.Content = append(value.Content, word(r.Rule.String()), word(r.Approval.String()))
			}
			for _, r := range g.Deny {
				value.Content = append(value.Content, word(r.String()), word(denyWord))
			}
		}
		out.Content = append(out.Content, word(id.String()), value)
	}
	return out
}

// resolved follows a YAML alias to the node that it names.
func resolved(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

// readGrants reads the grants of one caller. It walks the YAML itself, because
// a decode into a map takes an entry with no value as a valid empty one.
func readGrants(n *yaml.Node) (map[SecretID]Grant, error) {
	n = resolved(n)
	if n.IsZero() || n.ShortTag() == "!!null" {
		return nil, nil
	}
	if n.Kind != yaml.MappingNode {
		return nil, errors.New("must be a map from TOOL/SECRET to its rule, such as github/work: 15m")
	}
	var out map[SecretID]Grant
	for i := 0; i+1 < len(n.Content); i += 2 {
		id, err := secrets.ParseID(n.Content[i].Value)
		if err != nil {
			return nil, err
		}
		if id.Part != "" {
			return nil, fmt.Errorf("%s is a part of a secret: grant %s/%s", id, id.Tool, id.Name)
		}
		if _, twice := out[id]; twice {
			return nil, fmt.Errorf("%s is listed twice", id)
		}
		g, err := readGrant(resolved(n.Content[i+1]))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		if out == nil {
			out = map[SecretID]Grant{}
		}
		out[id] = g
	}
	return out, nil
}

// readGrant reads the rule of one secret: a mark or free for every call, or a
// map with a default and the calls that ask or are refused.
func readGrant(n *yaml.Node) (Grant, error) {
	var g Grant
	switch n.Kind {
	case yaml.ScalarNode:
		var err error
		g.Approval, err = readDefault(n)
		return g, err
	case yaml.MappingNode:
	default:
		return Grant{}, errors.New("the rule must be free, a mark such as 15m, or a map with a default and rules")
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i].Value, resolved(n.Content[i+1])
		if value.Kind != yaml.ScalarNode {
			return Grant{}, fmt.Errorf("%q must have a mark such as command, or deny", key)
		}
		if key == defaultKey {
			if seen[key] {
				return Grant{}, errors.New("default is listed twice")
			}
			seen[key] = true
			var err error
			if g.Approval, err = readDefault(value); err != nil {
				return Grant{}, fmt.Errorf("default: %w", err)
			}
			continue
		}
		r, err := ParseRule(key)
		if err != nil {
			return Grant{}, err
		}
		if seen[r.String()] {
			return Grant{}, fmt.Errorf("rule %q is listed twice", r)
		}
		seen[r.String()] = true
		switch value.Value {
		case denyWord:
			g.Deny = append(g.Deny, r)
			continue
		case freeWord:
			return Grant{}, fmt.Errorf("rule %q cannot be free: a rule only takes calls away, with a mark such as command, or deny", r)
		}
		a, err := parseApproval(value.Value)
		if err != nil {
			return Grant{}, fmt.Errorf("rule %q: %w, or deny", r, err)
		}
		g.AskRules = append(g.AskRules, AskRule{Rule: r, Approval: a})
	}
	if !seen[defaultKey] {
		return Grant{}, errors.New("has no default: write default: free to let the calls that no rule matches go through, or default: 15m to ask for them")
	}
	if g.Approval.Needed() && len(g.AskRules) > 0 {
		return Grant{}, fmt.Errorf("default is %s and rule %q has a mark too: with a mark on a rule, default must be free", g.Approval, g.AskRules[0].Rule)
	}
	sortAskRules(g.AskRules)
	sortRules(g.Deny)
	return g, nil
}

// readDefault reads what happens to the calls that no rule matches.
func readDefault(n *yaml.Node) (Approval, error) {
	switch {
	case n.Value == "" || n.ShortTag() == "!!null":
		return Approval{}, errors.New("has no rule: write free to let its calls through, or a mark such as 15m to ask before them")
	case n.Value == freeWord:
		return Approval{}, nil
	case n.Value == denyWord:
		return Approval{}, errors.New("deny is for a rule only: vakhter has no list of allowed calls, so to refuse every call take the secret out of grants")
	}
	a, err := parseApproval(n.Value)
	if err != nil {
		return Approval{}, fmt.Errorf("%w, or free", err)
	}
	return a, nil
}

// withoutDenied drops the ask rules that are deny rules too. The gateway
// checks the deny rules first, so such an ask rule never asks, and a file has
// one line for each rule.
func withoutDenied(asks []AskRule, deny []Rule) []AskRule {
	var out []AskRule
	for _, a := range asks {
		if !slices.ContainsFunc(deny, func(r Rule) bool { return r.String() == a.Rule.String() }) {
			out = append(out, a)
		}
	}
	return out
}
