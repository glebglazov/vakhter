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
	File      string
}

type OwnerLoad string

const (
	OwnerLoadAllowed OwnerLoad = "allowed"
	// OwnerLoadRefused: values reach this gateway only from SecretsFrom, so
	// the owner never types the 1Password password on it.
	OwnerLoadRefused OwnerLoad = "refused"
)

type fileMember struct {
	Key         string `yaml:"key"`
	SecretsFrom string `yaml:"secrets_from,omitempty"`
	OwnerLoad   string `yaml:"owner_load,omitempty"`
}

func checkMember(name string, fm fileMember, path string) (Member, error) {
	if !gatewayName.MatchString(name) {
		return Member{}, fmt.Errorf("policy %s: gateways: %q is not a gateway name: use its tailnet machine name, such as macbook-tds-1", path, name)
	}
	key, err := gatewaykey.ParsePublic(fm.Key)
	if err != nil {
		return Member{}, fmt.Errorf("policy %s: gateways: %s: key: %w (vakhter status on that gateway prints it)", path, name, err)
	}
	m := Member{Name: name, Key: key, SecretsFrom: fm.SecretsFrom, OwnerLoad: OwnerLoadAllowed, File: path}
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

// checkMembers runs when every file is read: secrets_from must name another
// member that gets its own secrets from no one, so a value passes through at
// most one other gateway.
func (p Policy) checkMembers() error {
	for _, m := range p.Members {
		if m.SecretsFrom == "" {
			continue
		}
		from, ok := p.Member(m.SecretsFrom)
		switch {
		case m.SecretsFrom == m.Name:
			return fmt.Errorf("policy %s: gateways: %s: secrets_from names the gateway itself", m.File, m.Name)
		case !ok:
			return fmt.Errorf("policy %s: gateways: %s: secrets_from: %s is not in gateways", m.File, m.Name, m.SecretsFrom)
		case from.SecretsFrom != "":
			return fmt.Errorf("policy %s: gateways: %s: secrets_from: %s gets its own secrets from %s, and a chain is not allowed", m.File, m.Name, from.Name, from.SecretsFrom)
		}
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

// meetMembers keeps each gateway that old and next both list. The key and
// secrets_from are old's when they differ, because each one says whom this
// gateway trusts with values; a secrets_from that next takes away is gone.
// owner_load is refused when either says so. A secrets_from whose gateway the
// meet does not keep is gone too.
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
		if nm.OwnerLoad == OwnerLoadRefused {
			m.OwnerLoad = OwnerLoadRefused
		}
		out = append(out, m)
	}
	// A source that next takes out of gateways is gone, so no one sends.
	for i, m := range out {
		if m.SecretsFrom != "" && !slices.ContainsFunc(out, func(o Member) bool { return o.Name == m.SecretsFrom }) {
			out[i].SecretsFrom = ""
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
