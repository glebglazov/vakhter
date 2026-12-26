package policy

import (
	"maps"
	"slices"

	"github.com/glebglazov/vakhter/internal/secrets"
)

// OnGateway is the part of p that the gateway named name serves. Each secret
// whose gateways do not list name is gone, with the grants and the approvals
// on use that name it, and so is a tool with no secret left. A secret for
// another gateway is then never granted or served here. Adding name to the
// gateways of a secret is an addition on that gateway, and it waits for a
// proof there.
func (p Policy) OnGateway(name string) Policy {
	return p.keep(func(gateways []string, _ secrets.Location) bool { return slices.Contains(gateways, name) })
}

// Holds is the part of p that the gateway named name keeps in memory: the
// part that it serves, and each secret of a source that the owner reads that
// is for a gateway that gets its secrets from this one. A gateway loads and
// checks only this part, so a secret for another gateway is never in its
// memory, and a secret that it holds only to send on waits for a proof here
// too. OnGateway(name) of the result is what it serves.
//
// The proofs of the result are the ones of its own entry in gateways:, when
// the entry lists any. No entry of the result keeps its proofs: the proofs of
// another gateway are not a right of this one, so their change is no change
// here.
func (p Policy) Holds(name string) Policy {
	var relayed []string
	if name != "" {
		relayed = p.RelayedTo(name)
	}
	out := p.keep(func(gateways []string, loc secrets.Location) bool {
		if slices.Contains(gateways, name) {
			return true
		}
		return loc.Source.ReadBy == secrets.ByOwner && slices.ContainsFunc(gateways, func(g string) bool { return slices.Contains(relayed, g) })
	})
	out.Members = slices.Clone(p.Members)
	for i, m := range out.Members {
		if m.Name == name && m.Proofs != nil {
			out.Gateway.Proofs, out.Gateway.File = m.Proofs, m.File
		}
		out.Members[i].Proofs = nil
	}
	return out
}

// keep is p with only the secrets that a secret with no gateways (which is
// for every gateway) or keep allows.
func (p Policy) keep(keep func(gateways []string, loc secrets.Location) bool) Policy {
	out := p
	out.Tools = nil
	for _, t := range p.Tools {
		if kept, ok := t.keep(keep); ok {
			out.Tools = append(out.Tools, kept)
		}
	}
	out.Callers = make([]Caller, len(p.Callers))
	for i, c := range p.Callers {
		out.Callers[i] = c.servedBy(out)
	}
	return out
}

// keep reports false when the tool keeps no secret.
func (t Tool) keep(keep func(gateways []string, loc secrets.Location) bool) (Tool, bool) {
	if len(t.Gateways) == 0 {
		return t, true
	}
	kept := t
	kept.Secrets = maps.Clone(t.Secrets)
	kept.AWS = maps.Clone(t.AWS)
	kept.SSH = maps.Clone(t.SSH)
	kept.With = maps.Clone(t.With)
	kept.Gateways = maps.Clone(t.Gateways)
	for sname, gateways := range t.Gateways {
		if !keep(gateways, t.Secrets[sname]) {
			delete(kept.Secrets, sname)
			delete(kept.AWS, sname)
			delete(kept.SSH, sname)
			delete(kept.With, sname)
			delete(kept.Gateways, sname)
		}
	}
	if len(kept.Gateways) == 0 {
		kept.Gateways = nil
	}
	return kept, len(kept.Secrets) > 0
}

// servedBy keeps the grants, the asks and the deny rules of c that name a secret of p.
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
	kept.AskRules = maps.Clone(c.AskRules)
	maps.DeleteFunc(kept.AskRules, func(id SecretID, _ []AskRule) bool { return !has(id.Tool, id.Name) })
	kept.Deny = maps.Clone(c.Deny)
	maps.DeleteFunc(kept.Deny, func(id SecretID, _ []Rule) bool { return !has(id.Tool, id.Name) })
	return kept
}
