package policy

import (
	"fmt"
	"slices"
	"sort"

	"github.com/glebglazov/vakhter/internal/gatewaykey"
)

// Member is one gateway that the `gateways:` key of the policy lists. The
// policy is the same file on each gateway, so each gateway learns from it the
// key of every other one, and which gateway sends it its owner secrets.
type Member struct {
	Name string
	Key  gatewaykey.PublicKey
	// SecretsFrom names the gateway that holds this gateway's owner secrets
	// and sends them after a proof on its own page. Empty: only the owner
	// loads them, with vakhter secrets load on this gateway.
	SecretsFrom string
	// OwnerLoad says whether vakhter secrets load on this gateway may still
	// read a source itself, for the times when SecretsFrom does not answer.
	OwnerLoad OwnerLoad
	// NoticesTo names the notice hub: the gateway that sends this gateway's
	// notices to the phones that subscribed on its own page. Empty: this
	// gateway sends its own notices.
	NoticesTo string
	// Proofs are the proofs that this gateway accepts, in place of the ones
	// of the gateway: key. Empty: those. Thus one set of policy files, which
	// one signed policy can cover, gives the Mac touch_id and a Linux
	// gateway the passkey only.
	Proofs []ProofKind
	File   string
}

type OwnerLoad string

const (
	OwnerLoadAllowed OwnerLoad = "allowed"
	// OwnerLoadRefused: values reach this gateway only from SecretsFrom, so
	// the owner never types the 1Password password on it.
	OwnerLoadRefused OwnerLoad = "refused"
)

type fileMember struct {
	Key         string   `yaml:"key"`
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
	m := Member{Name: name, Key: key, SecretsFrom: fm.SecretsFrom, OwnerLoad: OwnerLoadAllowed, NoticesTo: fm.NoticesTo, File: path}
	if fm.Proofs != nil {
		proofs, err := checkProofs(fm.Proofs)
		if err != nil {
			return Member{}, fmt.Errorf("policy %s: gateways: %s: %w", path, name, err)
		}
		m.Proofs = proofs
	}
	switch OwnerLoad(fm.OwnerLoad) {
	case "", OwnerLoadAllowed:
	case OwnerLoadRefused:
		if fm.SecretsFrom == "" {
			return Member{}, fmt.Errorf("policy %s: gateways: %s: owner_load: refused needs secrets_from, or no load can give this gateway its owner secrets", path, name)
		}
		m.OwnerLoad = OwnerLoadRefused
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
	for _, m := range p.Members {
		if err := p.checkLink(m, "secrets_from", m.SecretsFrom, func(o Member) string { return o.SecretsFrom }, "gets its own secrets from"); err != nil {
			return err
		}
		if err := p.checkLink(m, "notices_to", m.NoticesTo, func(o Member) string { return o.NoticesTo }, "sends its own notices to"); err != nil {
			return err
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

// RelayedTo names the gateways that get their owner secrets from the gateway
// from, sorted.
func (p Policy) RelayedTo(from string) []string {
	var out []string
	for _, m := range p.Members {
		if m.SecretsFrom == from {
			out = append(out, m.Name)
		}
	}
	return out
}

// NoticesFor names the gateways whose notice hub is the gateway hub, sorted.
func (p Policy) NoticesFor(hub string) []string {
	var out []string
	for _, m := range p.Members {
		if hub != "" && m.NoticesTo == hub {
			out = append(out, m.Name)
		}
	}
	return out
}

// CheckGatewayNames refuses a secret whose gateways name a gateway that the
// `gateways:` key does not list. With no such key, any name passes, as before
// gateways had keys. A gateway runs it on the whole staged policy, before it
// keeps only its own part: a name with a typo would else take the secret off
// every gateway with no word.
func (p Policy) CheckGatewayNames() error {
	if len(p.Members) == 0 {
		return nil
	}
	for _, t := range p.Tools {
		for _, sname := range sortedNames(t.Gateways) {
			for _, g := range t.Gateways[sname] {
				if _, ok := p.Member(g); !ok {
					return fmt.Errorf("policy %s: tool %s: secret %s: gateway %s is not in gateways", t.File, t.Name, sname, g)
				}
			}
		}
	}
	return nil
}

// meetMembers keeps each gateway that old and next both list. The key,
// secrets_from and notices_to are old's when they differ, because each one
// says whom this gateway trusts with values or with the text of its notices;
// one that next takes away is gone. owner_load is refused when either says
// so. A secrets_from or notices_to whose gateway the meet does not keep is
// gone too.
func meetMembers(old, next Policy) []Member {
	var out []Member
	for _, om := range old.Members {
		nm, ok := next.Member(om.Name)
		if !ok {
			continue
		}
		m := om
		m.File = nm.File
		if nm.SecretsFrom == "" {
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
	return out
}

func (d *Diff) compareMembers(old, next Policy) {
	for _, om := range old.Members {
		if _, ok := next.Member(om.Name); !ok {
			d.remove("-gateway %s", om.Name)
		}
	}
	for _, nm := range next.Members {
		om, ok := old.Member(nm.Name)
		if !ok {
			d.add("+gateway %s (key %s)", nm.Name, nm.Key)
			continue
		}
		if !om.Key.Equal(nm.Key) {
			d.add("~gateway %s: key %s -> %s", nm.Name, om.Key, nm.Key)
		}
		switch {
		case om.SecretsFrom == nm.SecretsFrom:
		case nm.SecretsFrom == "":
			d.remove("~gateway %s: secrets_from %s -> none", nm.Name, om.SecretsFrom)
		default:
			d.add("~gateway %s: secrets_from %s -> %s", nm.Name, orNone(om.SecretsFrom), nm.SecretsFrom)
		}
		// A hub gets the first line of the text of each operation of this
		// gateway, and the right to show it on the owner's phone, so a new or
		// changed hub is an addition.
		switch {
		case om.NoticesTo == nm.NoticesTo:
		case nm.NoticesTo == "":
			d.remove("~gateway %s: notices_to %s -> none", nm.Name, om.NoticesTo)
		default:
			d.add("~gateway %s: notices_to %s -> %s", nm.Name, orNone(om.NoticesTo), nm.NoticesTo)
		}
		switch {
		case om.OwnerLoad == nm.OwnerLoad:
		case nm.OwnerLoad == OwnerLoadRefused:
			d.remove("~gateway %s: owner_load %s -> %s", nm.Name, om.OwnerLoad, nm.OwnerLoad)
		default:
			d.add("~gateway %s: owner_load %s -> %s", nm.Name, om.OwnerLoad, nm.OwnerLoad)
		}
	}
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func sortMembers(ms []Member) {
	sort.Slice(ms, func(i, j int) bool { return ms[i].Name < ms[j].Name })
}
