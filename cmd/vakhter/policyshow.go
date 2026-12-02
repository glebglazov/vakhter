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
	if len(pol.Sources) > 0 {
		fmt.Fprintln(stdout, "sources:")
		for _, src := range pol.Sources {
			fmt.Fprintf(stdout, "  %s (%s)\n    1password account: %s\n", src.Name, src.File, src.Account)
		}
	}
	fmt.Fprintln(stdout, "tools:")
	for _, t := range pol.Tools {
		fmt.Fprintf(stdout, "  %s (%s)\n    hosts: %s\n    header: %s\n    secrets:\n", t.Name, t.File, strings.Join(t.Hosts, ", "), t.Header)
		for _, name := range sortedKeys(t.Secrets) {
			fmt.Fprintf(stdout, "      %s: %s\n", name, t.Secrets[name])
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
	}
}

// showPolicyAs prints what a call of one caller gets at each host.
func showPolicyAs(pol policy.Policy, name string, stdout io.Writer) error {
	caller, ok := pol.Caller(name)
	if !ok {
		return fmt.Errorf("--as: the policy has no caller %q", name)
	}
	for _, t := range pol.Tools {
		hosts := strings.Join(t.Hosts, ", ")
		names, ok := caller.Grants[t.Name]
		switch {
		case ok && len(names) == 1:
			fmt.Fprintf(stdout, "%s: gateway token in %s → %s/%s\n", hosts, t.Header, t.Name, names[0])
		case ok:
			fmt.Fprintf(stdout, "%s: gateway token in %s → %s/<pick>, pick #%s\n", hosts, t.Header, t.Name, strings.Join(names, " or #"))
		default:
			fmt.Fprintf(stdout, "%s: 403, no grant\n", hosts)
		}
	}
	fmt.Fprintln(stdout, "other hosts: blind tunnel")
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
