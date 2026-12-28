package main

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/glebglazov/vakhter/internal/policy"
)

// printPolicy writes the policy with the file each entry came from. A
// reference is a pointer, not a secret, so it may be printed.
func printPolicy(pol policy.Policy, stdout io.Writer) {
	if pol.Gateway.NoticesTo != "" {
		fmt.Fprintf(stdout, "notices of every gateway to: %s\n", pol.Gateway.NoticesTo)
	}
	if len(pol.Members) > 0 {
		fmt.Fprintln(stdout, "gateways:")
		for _, m := range pol.Members {
			fmt.Fprintf(stdout, "  %s (%s)\n    key: %s\n", m.Name, m.File, m.Key)
			if m.SecretsFrom != "" {
				fmt.Fprintf(stdout, "    secrets from: %s\n    owner load: %s\n", m.SecretsFrom, m.OwnerLoad)
			}
			if m.NoticesTo != "" {
				fmt.Fprintf(stdout, "    notices to: %s\n", m.NoticesTo)
			}
		}
	}
	if len(pol.Sources) > 0 {
		fmt.Fprintln(stdout, "sources:")
		for _, src := range pol.Sources {
			fmt.Fprintf(stdout, "  %s (%s)\n    1password account: %s\n", src.Name, src.File, src.Account)
		}
	}
	fmt.Fprintln(stdout, "tools:")
	for _, t := range pol.Tools {
		if t.Kind != policy.ToolHTTP {
			fmt.Fprintf(stdout, "  %s (%s)\n    kind: %s\n    secrets:\n", t.Name, t.File, t.Kind)
		} else {
			fmt.Fprintf(stdout, "  %s (%s)\n    hosts: %s%s\n", t.Name, t.File, strings.Join(t.Hosts, ", "), connectText(t))
			if a := t.Token.Adapter; a.Name != "" {
				fmt.Fprintf(stdout, "    adapter: %s\n", a.Name)
				if a.Body {
					fmt.Fprintln(stdout, "    adapter_body: true")
				}
			} else {
				fmt.Fprintf(stdout, "    %s: %s\n", t.Token.Place.Kind, t.Token.Place.Name)
			}
			if !t.Token.Exchange.IsZero() {
				fmt.Fprintf(stdout, "    exchange: %s\n", t.Token.Exchange)
			}
			fmt.Fprintln(stdout, "    secrets:")
		}
		for _, name := range sortedKeys(t.Secrets) {
			fmt.Fprintf(stdout, "      %s: %s", name, t.Secrets[name])
			if key, ok := t.AWS[name]; ok {
				fmt.Fprintf(stdout, " (access key ID %s, %s, %s", key.AccessKeyID, stsCallText(key), key.DurationText())
				if key.HasMFA() {
					fmt.Fprintf(stdout, ", MFA seed %s", key.MFA.Seed)
				}
				fmt.Fprint(stdout, ")")
			}
			if key, ok := t.SSH[name]; ok {
				fmt.Fprintf(stdout, " (key %s, %s)", key.Fingerprint(), key.UsesText())
			}
			if with := t.With[name]; len(with) > 0 {
				var parts []string
				for _, w := range sortedKeys(with) {
					parts = append(parts, w+" "+string(with[w]))
				}
				fmt.Fprintf(stdout, " (with %s)", strings.Join(parts, ", "))
			}
			if title, ok := t.Titles[name]; ok {
				fmt.Fprintf(stdout, " (title %q)", title)
			}
			if gateways, ok := t.Gateways[name]; ok {
				fmt.Fprintf(stdout, " (only on %s)", strings.Join(gateways, ", "))
			}
			fmt.Fprintln(stdout)
			if key, ok := t.SSH[name]; ok {
				fmt.Fprintf(stdout, "        public key: %s\n", key.PublicKey)
			}
		}
	}
	fmt.Fprintln(stdout, "callers:")
	for _, c := range pol.Callers {
		fmt.Fprintf(stdout, "  %s (%s)\n    kind: %s\n", c.Name, c.File, c.Kind)
		if c.Kind == policy.Agent {
			fmt.Fprintf(stdout, "    session_ttl: %s\n", c.SessionTTL)
		}
		fmt.Fprintf(stdout, "    proof: %s\n    grants:\n", c.Proof)
		for _, tool := range sortedKeys(c.Grants) {
			fmt.Fprintf(stdout, "      %s: %s\n", tool, strings.Join(c.Grants[tool], ", "))
		}
		if len(c.Approvals) > 0 || len(c.AskRules) > 0 {
			fmt.Fprintln(stdout, "    ask:")
			marks, rules := approvalNames(c.Approvals), askRules(c.AskRules)
			for _, id := range sortedKeys(marks) {
				fmt.Fprintf(stdout, "      %s: %s\n", id, marks[id])
			}
			for _, id := range sortedKeys(rules) {
				fmt.Fprintf(stdout, "      %s:\n", id)
				for _, r := range rules[id] {
					fmt.Fprintf(stdout, "        %s\n", r)
				}
			}
		}
		if len(c.Deny) > 0 {
			fmt.Fprintln(stdout, "    deny:")
			for _, id := range sortedKeys(denyRules(c.Deny)) {
				fmt.Fprintf(stdout, "      %s:\n", id)
				for _, r := range denyRules(c.Deny)[id] {
					fmt.Fprintf(stdout, "        %s\n", r)
				}
			}
		}
	}
}

func approvalNames(m map[policy.SecretID]policy.Approval) map[string]string {
	out := make(map[string]string, len(m))
	for id, a := range m {
		out[id.String()] = a.String()
	}
	return out
}

func askRules(m map[policy.SecretID][]policy.AskRule) map[string][]policy.AskRule {
	out := make(map[string][]policy.AskRule, len(m))
	for id, rules := range m {
		out[id.String()] = rules
	}
	return out
}

func denyRules(m map[policy.SecretID][]policy.Rule) map[string][]policy.Rule {
	out := make(map[string][]policy.Rule, len(m))
	for id, rules := range m {
		out[id.String()] = rules
	}
	return out
}

// showPolicyAs prints what a call of one caller gets at each host.
func showPolicyAs(pol policy.Policy, name string, stdout io.Writer) error {
	caller, ok := pol.Caller(name)
	if !ok {
		return fmt.Errorf("--as: the policy has no caller %q", name)
	}
	for _, t := range pol.Tools {
		names, ok := caller.Grants[t.Name]
		switch t.Kind {
		case policy.ToolAWS:
			showAWSAs(t, caller, names, stdout)
			continue
		case policy.ToolSSH:
			showSSHAs(t, caller, names, stdout)
			continue
		}
		hosts := strings.Join(t.Hosts, ", ") + connectText(t)
		switch {
		case ok && len(names) == 1:
			fmt.Fprintf(stdout, "%s: gateway token %s → %s/%s%s%s\n", hosts, placeText(t.Token), t.Name, names[0], exchangeText(t), needsApproval(caller, t.Name, names[:1])+denyText(caller, t.Name, names[:1]))
		case ok:
			fmt.Fprintf(stdout, "%s: gateway token %s → %s/<pick>, pick #%s%s%s\n", hosts, placeText(t.Token), t.Name, strings.Join(names, " or #"), exchangeText(t), needsApproval(caller, t.Name, names)+denyText(caller, t.Name, names))
		default:
			fmt.Fprintf(stdout, "%s: 403, no grant\n", hosts)
		}
	}
	fmt.Fprintln(stdout, "other hosts: blind tunnel")
	return nil
}

// connectText says, after the hosts of a tool, where the gateway connects.
func connectText(t policy.Tool) string {
	if t.Connect.IsZero() {
		return ""
	}
	return " via " + t.Connect.String()
}

// exchangeText says, for the line of a call, that the secret goes through an
// exchange before it is placed.
func exchangeText(t policy.Tool) string {
	if t.Token.Exchange.IsZero() {
		return ""
	}
	return ", exchanged at " + t.Token.Exchange.URL
}

// placeText names where a gateway token is: a header by its name, as ADR 0017
// shows it, and a query parameter in words.
func placeText(t policy.Token) string {
	switch {
	case t.Adapter.Name != "":
		return "found by " + t.String()
	case t.Place.Kind == policy.InHeader:
		return "in " + t.Place.Name
	}
	return "in " + t.Place.String()
}

// showAWSAs prints what each secret of an aws tool gives the caller: the
// helper asks the gateway, which calls STS. No host is involved.
func showAWSAs(t policy.Tool, caller policy.Caller, granted []string, stdout io.Writer) {
	if len(granted) == 0 {
		fmt.Fprintf(stdout, "%s: 403, no grant\n", t.Name)
		return
	}
	for _, name := range granted {
		key := t.AWS[name]
		fmt.Fprintf(stdout, "%s/%s: credential_process → STS %s, %s%s\n", t.Name, name, stsCallText(key), key.DurationText(), needsApproval(caller, t.Name, []string{name}))
	}
}

// showSSHAs prints what each key of an ssh tool signs for the caller, through
// the SSH agent that vakhter run starts. No host is involved.
func showSSHAs(t policy.Tool, caller policy.Caller, granted []string, stdout io.Writer) {
	if len(granted) == 0 {
		fmt.Fprintf(stdout, "%s: 403, no grant\n", t.Name)
		return
	}
	for _, name := range granted {
		key := t.SSH[name]
		fmt.Fprintf(stdout, "%s/%s: SSH agent → key %s, %s%s\n", t.Name, name, key.Fingerprint(), key.UsesText(), needsApproval(caller, t.Name, []string{name}))
	}
}

// stsCallText names the STS call of an aws secret, the role it assumes, and
// the size of its session policy.
func stsCallText(key policy.AWSKey) string {
	text := key.Call()
	if key.RoleARN != "" {
		text += " " + key.RoleARN
	}
	if key.HasMFA() {
		text += " with MFA " + key.MFA.Serial
	}
	switch n := key.StatementCount(); n {
	case 0:
	case 1:
		text += " with a session policy (1 statement)"
	default:
		text += fmt.Sprintf(" with a session policy (%d statements)", n)
	}
	return text
}

// needsApproval says which of the picks wait for an approval on the phone:
// each call, by the mark of the whole grant, or the calls of its ask rules.
func needsApproval(c policy.Caller, tool string, names []string) string {
	var marks []string
	for _, n := range names {
		id := policy.SecretID{Tool: tool, Name: n}
		if a := c.Approvals[id]; a.Needed() {
			marks = append(marks, fmt.Sprintf("%s (%s)", n, a))
		}
		if rules := c.AskRules[id]; len(rules) > 0 {
			texts := make([]string, len(rules))
			for i, r := range rules {
				texts[i] = fmt.Sprintf("%s (%s)", r.Rule, r.Approval)
			}
			marks = append(marks, n+" asks before "+strings.Join(texts, ", "))
		}
	}
	if len(marks) == 0 {
		return ""
	}
	return "; ask: " + strings.Join(marks, "; ")
}

// denyText lists, for each pick, the calls that its deny rules refuse.
func denyText(c policy.Caller, tool string, names []string) string {
	var parts []string
	for _, n := range names {
		rules := c.Deny[policy.SecretID{Tool: tool, Name: n}]
		if len(rules) == 0 {
			continue
		}
		texts := make([]string, len(rules))
		for i, r := range rules {
			texts[i] = r.String()
		}
		parts = append(parts, n+" refuses "+strings.Join(texts, ", "))
	}
	if len(parts) == 0 {
		return ""
	}
	return "; deny: " + strings.Join(parts, "; ")
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
