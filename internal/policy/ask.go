package policy

import (
	"fmt"
	"slices"
	"strings"
)

// AskRule is one rule of a grant's ask: the calls that the rule matches wait
// for an approval on the phone, which holds as its mark says (ADR 0070).
type AskRule struct {
	Rule     Rule
	Approval Approval
}

func (a AskRule) String() string { return a.Rule.String() + ": " + a.Approval.String() }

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
	}
	return out
}
