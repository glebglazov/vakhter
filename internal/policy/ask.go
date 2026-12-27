package policy

import (
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// AskRule is one rule of a grant's ask: the calls that the rule matches wait
// for an approval on the phone, which holds as its mark says (ADR 0070).
type AskRule struct {
	Rule     Rule
	Approval Approval
}

func (a AskRule) String() string { return a.Rule.String() + ": " + a.Approval.String() }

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

func (a fileAsk) MarshalYAML() (any, error) {
	if !a.ByRule {
		return a.Mark, nil
	}
	n := &yaml.Node{Kind: yaml.MappingNode}
	for _, r := range a.Rules {
		n.Content = append(n.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: r.Rule},
			&yaml.Node{Kind: yaml.ScalarNode, Value: r.Mark})
	}
	return n, nil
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

func sortAskRules(rules []AskRule) {
	slices.SortFunc(rules, func(a, b AskRule) int { return strings.Compare(a.Rule.String(), b.Rule.String()) })
}

// unionAskRules is every rule of a and of b, once, sorted. A rule in both
// gets the stricter of its two marks, so neither side lets through more than
// it says.
func unionAskRules(a, b []AskRule) []AskRule {
	out := slices.Clone(a)
	for _, r := range b {
		i := slices.IndexFunc(out, func(o AskRule) bool { return o.Rule.String() == r.Rule.String() })
		if i < 0 {
			out = append(out, r)
			continue
		}
		out[i].Approval = stricterOf(out[i].Approval, r.Approval)
	}
	sortAskRules(out)
	return out
}

// Stricter says whether a lets through less than b: a narrower scope, or the
// same scope with a shorter hold. No approval lets through the most. A hold of 0 (until the token ends) is the
// longest. Two equal marks are not stricter than each other.
func (a Approval) Stricter(b Approval) bool {
	if !a.Needed() || !b.Needed() {
		return a.Needed() && !b.Needed()
	}
	if a.scope != b.scope {
		return a.scope < b.scope
	}
	switch {
	case a.hold == b.hold:
		return false
	case a.hold == 0:
		return false
	case b.hold == 0:
		return true
	}
	return a.hold < b.hold
}

// Deprecations lists, for files that LoadFiles reads, the words that still
// work but go away in a later version, each with what to write instead. A
// file that does not parse gives none: LoadFiles reports it.
func Deprecations(files map[string][]byte) []string {
	var out []string
	for _, path := range sortedNames(files) {
		if !IsPolicyFile(path) || isAdapterFile(path) {
			continue
		}
		f, err := parseFile(path, files[path])
		if err != nil {
			continue
		}
		noTouchID := func(where string, proofs []string) {
			if slices.Contains(proofs, touchID) {
				out = append(out, fmt.Sprintf("policy %s: %s: proofs: touch_id does nothing any more: remove it, because a later version of vakhter will not read it; the vakhter app on the Mac asks for the finger, and it needs no word in the policy", path, where))
			}
		}
		if f.Gateway != nil {
			noTouchID("gateway", f.Gateway.Proofs)
		}
		for _, name := range sortedNames(f.Members) {
			noTouchID("gateways: "+name, f.Members[name].Proofs)
		}
		for _, name := range sortedNames(f.Callers) {
			if len(f.Callers[name].Approvals) > 0 {
				out = append(out, fmt.Sprintf("policy %s: caller %s: approvals is the old name of ask; rename it to ask, because a later version of vakhter will not read approvals", path, name))
			}
		}
	}
	return out
}
