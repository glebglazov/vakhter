package policy

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/glebglazov/vakhter/internal/gatewaykey"
)

// Member is one gateway that the `gateways:` key of the policy lists. The
// policy is the same file on each gateway, so each gateway learns from it the
// key of every other one, and which gateway sends it its owner secrets.
type Member struct {
	Name string
	Key  gatewaykey.PublicKey
	// Role is RoleLead for a gateway that sends each other one its owner
	// secrets. It takes the place of SecretsFrom: a policy has one of the two.
	Role Role
	// SecretsFrom names the gateway that holds this gateway's owner secrets
	// and sends them after a proof on its own page. Empty: only the owner
	// loads them, with vakhter secrets load on this gateway.
	SecretsFrom string
	// OwnerLoad says whether vakhter secrets load on this gateway may still
	// read a source itself, for the times when SecretsFrom does not answer.
	OwnerLoad OwnerLoad
	// NoticesTo names the notice hub: the gateway that sends this gateway's
	// notices to the phones that subscribed on its own page. Empty: the one
	// of the gateway: key, and with none there, this gateway sends its own.
	NoticesTo string
	// Proofs are the proofs that this gateway accepts, in place of the ones
	// of the gateway: key. Empty: those.
	Proofs []ProofKind
	File   string
}

// Role says what a gateway may do for the others.
type Role string

// RoleLead: this gateway holds the owner secrets of every gateway and sends
// them, and the owner opens 1Password there.
const RoleLead Role = "lead"

type OwnerLoad string

const (
	OwnerLoadAllowed OwnerLoad = "allowed"
	// OwnerLoadRefused: values reach this gateway only from another gateway, so
	// the owner never types the 1Password password on it. It is the default of a
	// gateway that is no lead, when the policy names a lead.
	OwnerLoadRefused OwnerLoad = "refused"
)

type fileMember struct {
	Key         string   `yaml:"key"`
	Role        string   `yaml:"role,omitempty"`
	SecretsFrom string   `yaml:"secrets_from,omitempty"`
	OwnerLoad   string   `yaml:"owner_load,omitempty"`
	NoticesTo   string   `yaml:"notices_to,omitempty"`
	Proofs      []string `yaml:"proofs,omitempty"`
}

func checkMember(name string, fm fileMember, path string) (Member, error) {
	if !gatewayName.MatchString(name) {
		return Member{}, fmt.Errorf("policy %s: gateways: %q is not a gateway name: use its tailnet machine name, such as macbook-tds-1", path, name)
	}
	key, err := gatewaykey.ParsePublic(fm.Key)
	if err != nil {
		return Member{}, fmt.Errorf("policy %s: gateways: %s: key: %w (vakhter status on that gateway prints it)", path, name, err)
	}
	m := Member{Name: name, Key: key, Role: Role(fm.Role), SecretsFrom: fm.SecretsFrom, OwnerLoad: OwnerLoad(fm.OwnerLoad), NoticesTo: fm.NoticesTo, File: path}
	if fm.Proofs != nil {
		proofs, err := checkProofs(fm.Proofs)
		if err != nil {
			return Member{}, fmt.Errorf("policy %s: gateways: %s: %w", path, name, err)
		}
		m.Proofs = proofs
	}
	switch m.Role {
	case "", RoleLead:
	default:
		return Member{}, fmt.Errorf("policy %s: gateways: %s: role must be lead or absent, got %q", path, name, fm.Role)
	}
	switch m.OwnerLoad {
	case "", OwnerLoadAllowed, OwnerLoadRefused: // checkMembers gives the default
	default:
		return Member{}, fmt.Errorf("policy %s: gateways: %s: owner_load must be allowed or refused, got %q", path, name, fm.OwnerLoad)
	}
	return m, nil
}

// checkMembers runs when every file is read. secrets_from must name another
// member that gets its own secrets from no one, so a value passes through at
// most one other gateway. notices_to must name another member that sends its
// own notices, so a notice passes through at most one other gateway.
func (p Policy) checkMembers() error {
	if err := p.checkHub(); err != nil {
		return err
	}
	for i, m := range p.Members {
		if leads := p.Leads(); len(leads) > 0 && m.SecretsFrom != "" {
			return fmt.Errorf("policy %s: gateways: %s: secrets_from does not go with role: lead (%s): each lead gateway sends the secrets already, so remove secrets_from", m.File, m.Name, strings.Join(leads, ", "))
		}
		if m.NoticesTo != "" && p.Gateway.NoticesTo != "" {
			return fmt.Errorf("policy %s: gateways: %s: notices_to is under gateway: too (%s), for every gateway: keep only that one", m.File, m.Name, p.Gateway.File)
		}
		if err := p.checkLink(m, "secrets_from", m.SecretsFrom, func(o Member) string { return o.SecretsFrom }, "gets its own secrets from"); err != nil {
			return err
		}
		if err := p.checkLink(m, "notices_to", m.NoticesTo, func(o Member) string { return o.NoticesTo }, "sends its own notices to"); err != nil {
			return err
		}
		if p.Members[i].OwnerLoad == "" {
			p.Members[i].OwnerLoad = p.defaultOwnerLoad(m)
		}
		switch {
		case m.OwnerLoad != OwnerLoadRefused:
		case m.Role == RoleLead:
			return fmt.Errorf("policy %s: gateways: %s: owner_load: refused does not go with role: lead, because you load the secrets on a lead gateway", m.File, m.Name)
		case len(p.Senders(m.Name)) == 0:
			return fmt.Errorf("policy %s: gateways: %s: owner_load: refused needs secrets_from or a gateway with role: lead, or no load can give this gateway its owner secrets", m.File, m.Name)
		}
	}
	return nil
}

// checkHub checks that notices_to of the gateway: key is in gateways:. With no
// such key, the gateways are on the roster only, and any name passes.
func (p Policy) checkHub() error {
	if hub := p.Gateway.NoticesTo; hub != "" && len(p.Members) > 0 {
		if _, ok := p.Member(hub); !ok {
			return fmt.Errorf("policy %s: gateway: notices_to: %s is not in gateways", p.Gateway.File, hub)
		}
	}
	return nil
}

// checkLink checks that the field of m names another member whose own field,
// as own gives it, is empty.
func (p Policy) checkLink(m Member, field, to string, own func(Member) string, verb string) error {
	if to == "" {
		return nil
	}
	o, ok := p.Member(to)
	switch {
	case to == m.Name:
		return fmt.Errorf("policy %s: gateways: %s: %s names the gateway itself", m.File, m.Name, field)
	case !ok:
		return fmt.Errorf("policy %s: gateways: %s: %s: %s is not in gateways", m.File, m.Name, field, to)
	case own(o) != "":
		return fmt.Errorf("policy %s: gateways: %s: %s: %s %s %s, and a chain is not allowed", m.File, m.Name, field, o.Name, verb, own(o))
	}
	return nil
}

// Member finds a gateway of the `gateways:` key by its name.
func (p Policy) Member(name string) (Member, bool) {
	i := slices.IndexFunc(p.Members, func(m Member) bool { return m.Name == name })
	if i < 0 {
		return Member{}, false
	}
	return p.Members[i], true
}

// Leads names the gateways with role: lead, sorted.
func (p Policy) Leads() []string {
	return p.names(func(m Member) bool { return m.Role == RoleLead })
}

// SendsTo says if the gateway from sends the owner secrets of the gateway to.
func (p Policy) SendsTo(from, to string) bool {
	f, isListed := p.Member(from)
	t, ok := p.Member(to)
	return isListed && ok && from != to && (f.Role == RoleLead || t.SecretsFrom == from)
}

// RelayedTo names the gateways that get their owner secrets from the gateway
// from, sorted.
func (p Policy) RelayedTo(from string) []string {
	return p.names(func(m Member) bool { return p.SendsTo(from, m.Name) })
}

// Senders names the gateways that send the gateway to its owner secrets, sorted.
func (p Policy) Senders(to string) []string {
	return p.names(func(m Member) bool { return p.SendsTo(m.Name, to) })
}

func (p Policy) names(of func(Member) bool) []string {
	var out []string
	for _, m := range p.Members {
		if of(m) {
			out = append(out, m.Name)
		}
	}
	slices.Sort(out)
	return out
}

// defaultOwnerLoad: with a lead, the owner opens 1Password only there.
func (p Policy) defaultOwnerLoad(m Member) OwnerLoad {
	if m.Role != RoleLead && len(p.Leads()) > 0 {
		return OwnerLoadRefused
	}
	return OwnerLoadAllowed
}

// NoticeHub names the gateway that sends the notices of the gateway name.
// Empty: that one sends its own.
func (p Policy) NoticeHub(name string) string {
	if m, ok := p.Member(name); ok && m.NoticesTo != "" {
		return m.NoticesTo
	}
	if p.Gateway.NoticesTo == name {
		return ""
	}
	return p.Gateway.NoticesTo
}

// CheckGatewayNames refuses a secret whose gateways name a gateway that the
// `gateways:` key does not list. With more than one gateway there, it also
// refuses a secret with no gateways, which would else load on each of them,
// also on one that the owner did not think of. With no such key, any name
// passes, as before gateways had keys. A gateway runs it on the whole staged
// policy, before it keeps only its own part: a name with a typo would else
// take the secret off every gateway with no word. It is not part of the load,
// so an approved policy from before this rule still runs.
func (p Policy) CheckGatewayNames() error {
	if len(p.Members) == 0 {
		return nil
	}
	var open []string
	for _, t := range p.Tools {
		for _, sname := range sortedNames(t.Secrets) {
			gateways := t.Gateways[sname]
			if len(gateways) == 0 {
				open = append(open, t.Name+"/"+sname)
			}
			for _, g := range gateways {
				if _, ok := p.Member(g); !ok {
					return fmt.Errorf("policy %s: tool %s: secret %s: gateway %s is not in gateways", t.File, t.Name, sname, g)
				}
			}
		}
	}
	if len(p.Members) > 1 && len(open) > 0 {
		names := make([]string, len(p.Members))
		for i, m := range p.Members {
			names[i] = m.Name
		}
		slices.Sort(names)
		slices.Sort(open)
		return fmt.Errorf("policy: these secrets do not say which gateways load them: %s; give each one a gateways list, with names from: %s", strings.Join(open, ", "), strings.Join(names, ", "))
	}
	return nil
}

// meetMembers keeps each gateway that old and next both list. The key,
// secrets_from and notices_to are old's when they differ, because each one
// says whom this gateway trusts with values or with the text of its notices;
// one that next takes away is gone. owner_load is refused when either says
// so. A secrets_from or notices_to whose gateway the meet does not keep is
// gone too. A gateway that old lets send keeps that right while next still lets
// somebody send to the same gateway, because next can name the senders in the
// other form: secrets_from or role: lead.
func meetMembers(old, next Policy) []Member {
	var out []Member
	for _, om := range old.Members {
		nm, ok := next.Member(om.Name)
		if !ok {
			continue
		}
		m := om
		m.File = nm.File
		if len(next.Senders(om.Name)) == 0 {
			m.SecretsFrom = ""
		}
		if nm.NoticesTo == "" {
			m.NoticesTo = ""
		}
		if nm.OwnerLoad == OwnerLoadRefused {
			m.OwnerLoad = OwnerLoadRefused
		}
		out = append(out, m)
	}
	meetLeads(out, next)
	// A source or a hub that next takes out of gateways is gone, so no one
	// sends.
	kept := func(name string) bool { return slices.ContainsFunc(out, func(o Member) bool { return o.Name == name }) }
	for i, m := range out {
		if m.SecretsFrom != "" && !kept(m.SecretsFrom) {
			out[i].SecretsFrom = ""
		}
		if m.NoticesTo != "" && !kept(m.NoticesTo) {
			out[i].NoticesTo = ""
		}
	}
	// With nobody left to send, only the owner can load. A lead that stays until
	// the approval still loads too.
	met := Policy{Members: out}
	for i, m := range out {
		if m.OwnerLoad == OwnerLoadRefused && (m.Role == RoleLead || len(met.Senders(m.Name)) == 0) {
			out[i].OwnerLoad = OwnerLoadAllowed
		}
	}
	return out
}

// meetLeads takes the role from each lead of out that sends to nobody in next.
// When next names only other senders, the leads stay until the owner approves it,
// as a secrets_from that next changes does.
func meetLeads(out []Member, next Policy) {
	stays := func(m Member) bool { return m.Role == RoleLead && len(next.RelayedTo(m.Name)) > 0 }
	if !slices.ContainsFunc(out, stays) && slices.ContainsFunc(next.Members, func(m Member) bool { return len(next.Senders(m.Name)) > 0 }) {
		return
	}
	for i, m := range out {
		if !stays(m) {
			out[i].Role = ""
		}
	}
}

func sortMembers(ms []Member) {
	sort.Slice(ms, func(i, j int) bool { return ms[i].Name < ms[j].Name })
}
