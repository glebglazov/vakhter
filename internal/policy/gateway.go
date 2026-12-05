package policy

import (
	"maps"
	"slices"
)

// OnGateway is the part of p for the named gateways. Each secret whose
// gateways list none of names is gone, with the grants and the approvals on
// use that name it, and so is a tool with no secret left. A gateway loads and
// checks only the part for itself and for the gateways it sends secrets to, so
// a secret that is for another gateway is never in its memory. Adding a name
// to the gateways of a secret is then an addition on that gateway, and it
// waits for a proof there.
func (p Policy) OnGateway(names ...string) Policy {
	out := p
	out.Tools = nil
	for _, t := range p.Tools {
		if kept, ok := t.onGateway(names); ok {
			out.Tools = append(out.Tools, kept)
		}
	}
	out.Callers = make([]Caller, len(p.Callers))
	for i, c := range p.Callers {
		out.Callers[i] = c.servedBy(out)
	}
	return out
}

// onGateway reports false when the tool keeps no secret.
func (t Tool) onGateway(names []string) (Tool, bool) {
	if len(t.Gateways) == 0 {
		return t, true
	}
	kept := t
	kept.Secrets = maps.Clone(t.Secrets)
	kept.AWS = maps.Clone(t.AWS)
	kept.Gateways = maps.Clone(t.Gateways)
	for sname, gateways := range t.Gateways {
		if !slices.ContainsFunc(gateways, func(g string) bool { return slices.Contains(names, g) }) {
			delete(kept.Secrets, sname)
			delete(kept.AWS, sname)
			delete(kept.Gateways, sname)
		}
	}
	if len(kept.Gateways) == 0 {
		kept.Gateways = nil
	}
	return kept, len(kept.Secrets) > 0
}

// servedBy keeps the grants and the approvals of c that name a secret of p.
func (c Caller) servedBy(p Policy) Caller {
	has := func(tool, secret string) bool {
		t, ok := p.Tool(tool)
		_, has := t.Secrets[secret]
		return ok && has
	}
	kept := c
	kept.Grants = nil
	for tool, names := range c.Grants {
		names = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !has(tool, n) })
		if len(names) > 0 {
			if kept.Grants == nil {
				kept.Grants = map[string][]string{}
			}
			kept.Grants[tool] = names
		}
	}
	kept.Approvals = maps.Clone(c.Approvals)
	maps.DeleteFunc(kept.Approvals, func(id SecretID, _ Approval) bool { return !has(id.Tool, id.Name) })
	return kept
}
