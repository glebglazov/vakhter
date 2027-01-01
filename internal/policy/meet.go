package policy

import (
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/secrets"
)

// Meet is the part of next that applies with no proof: every right that both
// old and next give, and nothing that only next gives. It lets a staged policy
// that only takes rights away apply at once while the rest waits.
//
// Per entity:
//   - A tool in both keeps the hosts of both, and the secrets of both. Its
//     token place and the location of each secret are next's when equal, else old's.
//     A tool only in old or only in next is absent, and so is a tool of
//     another kind in next, and so is a tool that ends with no secrets, or
//     with no hosts when it is an http tool, with the grants to it. An ssh
//     secret keeps its public key when equal, else old's, and only the uses
//     that both give (see meetSSH); a secret with no use left is absent. For an aws
//     secret, the access key ID and the role are next's when equal, else
//     old's, and the duration is the shorter. The session policy is next's
//     when old has none, because a session policy only takes rights away;
//     else it is old's, because vakhter cannot tell whether a changed policy
//     gives more rights. The MFA device is none when next has none, because
//     without it the keys lose IAM; else it is old's. A secret is for the
//     gateways of both, and it is absent when no gateway is in both. The list
//     gives a right also on a gateway that is in it already: that one may hold
//     the secret only to send it on, or send it to the others.
//     The title of a secret is old's: the owner reads it in a request, so it
//     must be one that they approved.
//   - A caller in both keeps the grants of both that the meet can still serve,
//     the shorter session_ttl, the proof "approval" when either asks for it,
//     for each grant the stricter of the two approvals on use, and the deny
//     rules of both. A kind that differs stays old's, with old's session_ttl.
//     A caller only in old or only in next is absent.
//   - A source keeps old's account and read_by when they differ. A source only in
//     old stays while a location of the meet uses it.
//   - The gateway is old's, but it has no notices_to when next has none, or
//     when the meet does not keep that gateway.
//   - A gateway of the gateways: key in both keeps old's key and old's
//     secrets_from, unless nobody sends it secrets in next. It is a lead when
//     old and next both let it send; owner_load is refused when either refuses
//     and somebody can still send. A gateway only in old or only in next is absent.
//
// The result passes the checks that Load makes.
func Meet(old, next Policy) Policy {
	m := Policy{Gateway: old.Gateway, Members: meetMembers(old, next)}
	if next.Gateway.NoticesTo == "" || m.checkHub() != nil {
		m.Gateway.NoticesTo = ""
	}
	for _, ot := range old.Tools {
		if nt, ok := next.Tool(ot.Name); ok {
			if t, ok := meetTool(ot, nt); ok {
				m.Tools = append(m.Tools, t)
			}
		}
	}
	for _, oc := range old.Callers {
		if nc, ok := next.Caller(oc.Name); ok {
			m.Callers = append(m.Callers, meetCaller(m, oc, nc))
		}
	}
	m.Adapters = meetAdapters(m, old, next)
	m.Sources = meetSources(m, old, next)
	return m
}

// meetTool reports false when the tool has nothing left to serve.
func meetTool(old, next Tool) (Tool, bool) {
	if old.Kind != next.Kind {
		return Tool{}, false
	}
	t := Tool{Name: old.Name, Kind: old.Kind, Token: old.Token, File: old.File, Secrets: map[string]secrets.Location{}}
	// Any change of the token place or the exchange is held back, with the
	// with: values that the old exchange reads.
	if reflect.DeepEqual(next.Token, old.Token) {
		t.Token = next.Token
	}
	// Any change of the connect address is held back: it moves the secret.
	t.Connect = old.Connect
	for _, h := range old.Hosts {
		if slices.Contains(next.Hosts, h) {
			t.Hosts = append(t.Hosts, h)
		}
	}
	switch t.Kind {
	case ToolAWS:
		t.AWS = map[string]AWSKey{}
	case ToolSSH:
		t.SSH = map[string]SSHKey{}
	}
	for name, loc := range old.Secrets {
		nloc, ok := next.Secrets[name]
		if !ok {
			continue
		}
		gateways, ok := meetGateways(old.Gateways[name], next.Gateways[name])
		if !ok {
			continue
		}
		if t.Kind == ToolSSH {
			key, ok := meetSSH(old.SSH[name], next.SSH[name])
			if !ok {
				continue
			}
			t.SSH[name] = key
		}
		if nloc == loc {
			t.Secrets[name] = nloc
		} else {
			t.Secrets[name] = loc
		}
		// The with: values of a secret go whole: any difference keeps old's.
		if len(old.With[name]) > 0 {
			if t.With == nil {
				t.With = map[string]map[string]secrets.Reference{}
			}
			t.With[name] = old.With[name]
		}
		if gateways != nil {
			if t.Gateways == nil {
				t.Gateways = map[string][]string{}
			}
			t.Gateways[name] = gateways
		}
		if title := old.Titles[name]; title != "" {
			if t.Titles == nil {
				t.Titles = map[string]string{}
			}
			t.Titles[name] = title
		}
		if t.Kind == ToolAWS {
			// A key ID, role or session policy that differs stays old's, so the equal case is old's too.
			key := old.AWS[name]
			key.Duration = min(key.Duration, next.AWS[name].Duration)
			if key.SessionPolicy == "" {
				key.SessionPolicy = next.AWS[name].SessionPolicy
			}
			if !next.AWS[name].HasMFA() {
				key.MFA = MFADevice{}
			}
			t.AWS[name] = key
		}
	}
	return t, len(t.Secrets) > 0 && (t.Kind != ToolHTTP || len(t.Hosts) > 0)
}

// meetGateways gives the gateways in both lists. An empty list is for every
// gateway, so with no gateway in both it reports false: the secret must go.
func meetGateways(old, next []string) ([]string, bool) {
	if len(old) == 0 {
		return next, true
	}
	if len(next) == 0 {
		return old, true
	}
	var both []string
	for _, g := range next {
		if slices.Contains(old, g) {
			both = append(both, g)
		}
	}
	return both, len(both) > 0
}

func meetCaller(m Policy, old, next Caller) Caller {
	c := Caller{Name: old.Name, Kind: old.Kind, SessionTTL: old.SessionTTL, Proof: old.Proof, File: old.File}
	if old.Kind == next.Kind {
		c.SessionTTL = min(old.SessionTTL, next.SessionTTL)
	}
	if next.Proof == ProofApproval {
		c.Proof = ProofApproval
	}
	for id, og := range old.Grants {
		mt, _ := m.Tool(id.Tool)
		_, has := mt.Secrets[id.Name]
		ng, both := next.Grants[id]
		if !has || !both {
			continue
		}
		if c.Grants == nil {
			c.Grants = map[SecretID]Grant{}
		}
		c.Grants[id] = meetGrant(og, ng)
	}
	return c
}

// meetGrant keeps what asks and what refuses in either grant, because an ask
// and a deny rule only take rights away: a new rule or a stricter mark applies
// at once, and a dropped or looser one waits.
func meetGrant(old, next Grant) Grant {
	g := Grant{
		Approval: stricterOf(old.Approval, next.Approval),
		AskRules: unionAskRules(old.AskRules, next.AskRules),
		Deny:     unionRules(old.Deny, next.Deny),
	}
	if g.Approval.Needed() && len(g.AskRules) > 0 {
		// The grant moves between a mark for every call and marks for some. A
		// grant has one of the two, so it keeps the ask it has, and the move
		// waits whole for an approval.
		g.Approval, g.AskRules = old.Approval, old.AskRules
	}
	g.AskRules = withoutDenied(g.AskRules, g.Deny)
	return g
}

func meetSources(m, old, next Policy) []Source {
	used := map[string]bool{}
	for _, t := range m.Tools {
		for _, loc := range t.Secrets {
			used[loc.Source.Name] = true
		}
	}
	var out []Source
	for _, s := range old.Sources {
		if _, kept := next.source(s.Name); kept || used[s.Name] {
			out = append(out, s)
		}
	}
	for _, s := range next.Sources {
		if _, inOld := old.source(s.Name); !inOld {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// shortDuration prints 8h, not 8h0m0s.
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// Equal compares two policies by meaning: the files they came from and the
// order of the hosts of a tool do not count.
func Equal(a, b Policy) bool {
	return reflect.DeepEqual(meaning(a), meaning(b))
}

// meaning is p with no file names, the hosts sorted, and an empty list or map
// as nil, so that DeepEqual sees only what a policy says.
func meaning(p Policy) Policy {
	p.Gateway.File = ""
	p.Members = slices.Clone(p.Members)
	for i := range p.Members {
		p.Members[i].File = ""
	}
	if len(p.Members) == 0 {
		p.Members = nil
	}
	p.Sources = slices.Clone(p.Sources)
	for i := range p.Sources {
		p.Sources[i].File = ""
	}
	p.Adapters = slices.Clone(p.Adapters)
	for i := range p.Adapters {
		p.Adapters[i].File, p.Adapters[i].Program = "", nil
	}
	if len(p.Adapters) == 0 {
		p.Adapters = nil
	}
	p.Tools = slices.Clone(p.Tools)
	for i := range p.Tools {
		p.Tools[i].File = ""
		p.Tools[i].Hosts = slices.Sorted(slices.Values(p.Tools[i].Hosts))
		if len(p.Tools[i].Gateways) == 0 {
			p.Tools[i].Gateways = nil
		}
		if len(p.Tools[i].Titles) == 0 {
			p.Tools[i].Titles = nil
		}
	}
	p.Callers = slices.Clone(p.Callers)
	for i := range p.Callers {
		p.Callers[i].File = ""
		if len(p.Callers[i].Grants) == 0 {
			p.Callers[i].Grants = nil
		}
	}
	if len(p.Sources) == 0 {
		p.Sources = nil
	}
	if len(p.Tools) == 0 {
		p.Tools = nil
	}
	if len(p.Callers) == 0 {
		p.Callers = nil
	}
	return p
}
