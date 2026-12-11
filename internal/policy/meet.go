package policy

import (
	"fmt"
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
//     without it the keys lose IAM; else it is old's. The gateways of a
//     secret are next's: on a gateway that runs OnGateway, a secret in both
//     is for that gateway in both, so the list gives it no right.
//   - A caller in both keeps the grants of both that the meet can still serve,
//     the shorter session_ttl, the proof "approval" when either asks for it,
//     and for each grant the stricter of the two approvals on use. A kind
//     that differs stays old's, with old's session_ttl. A caller only in old or
//     only in next is absent.
//   - A source keeps old's account and read_by when they differ. A source only in
//     old stays while a location of the meet uses it.
//   - The gateway is old's.
//   - A gateway of the gateways: key in both keeps old's key and old's
//     secrets_from, unless next has no secrets_from; owner_load is refused
//     when either refuses. A gateway only in old or only in next is absent.
//
// The result passes the checks that Load makes.
func Meet(old, next Policy) Policy {
	m := Policy{Gateway: old.Gateway, Members: meetMembers(old, next)}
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
		if gateways, ok := next.Gateways[name]; ok {
			if t.Gateways == nil {
				t.Gateways = map[string][]string{}
			}
			t.Gateways[name] = gateways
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

func meetCaller(m Policy, old, next Caller) Caller {
	c := Caller{Name: old.Name, Kind: old.Kind, SessionTTL: old.SessionTTL, Proof: old.Proof, File: old.File}
	if old.Kind == next.Kind {
		c.SessionTTL = min(old.SessionTTL, next.SessionTTL)
	}
	if next.Proof == ProofApproval {
		c.Proof = ProofApproval
	}
	for tool, names := range old.Grants {
		mt, ok := m.Tool(tool)
		if !ok {
			continue
		}
		for _, name := range names {
			if _, has := mt.Secrets[name]; has && slices.Contains(next.Grants[tool], name) {
				if c.Grants == nil {
					c.Grants = map[string][]string{}
				}
				c.Grants[tool] = append(c.Grants[tool], name)
				id := SecretID{Tool: tool, Name: name}
				if a := stricterOf(old.Approvals[id], next.Approvals[id]); a.Needed() {
					if c.Approvals == nil {
						c.Approvals = map[SecretID]Approval{}
					}
					c.Approvals[id] = a
				}
			}
		}
	}
	return c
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

// Diff says what next changes against old, in words for the prompt and the
// audit log. Additions are exactly what Meet holds back, so Additions is empty
// if and only if Equal(Meet(old, next), next). Each line is sorted.
type Diff struct {
	Removals  []string
	Additions []string
}

// Compare lists the changes of next against old. A line holds names and
// references, which are pointers, never a secret.
func Compare(old, next Policy) Diff {
	var d Diff
	if !slices.Equal(old.Gateway.Proofs, next.Gateway.Proofs) {
		d.add("~gateway: proofs %v -> %v", old.Gateway.Proofs, next.Gateway.Proofs)
	}
	for _, ns := range next.Sources {
		if os, ok := old.source(ns.Name); ok && os.Account != ns.Account {
			d.add("~source %s: account %s -> %s", ns.Name, os.Account, ns.Account)
		}
		if os, ok := old.source(ns.Name); ok && os.ReadBy != ns.ReadBy {
			d.add("~source %s: read_by %s -> %s", ns.Name, os.ReadBy, ns.ReadBy)
		}
	}
	d.compareMembers(old, next)
	d.compareAdapters(old, next)
	d.compareTools(old, next)
	d.compareCallers(old, next)
	sort.Strings(d.Removals)
	sort.Strings(d.Additions)
	return d
}

func (d *Diff) add(format string, args ...any) {
	d.Additions = append(d.Additions, fmt.Sprintf(format, args...))
}

func (d *Diff) remove(format string, args ...any) {
	d.Removals = append(d.Removals, fmt.Sprintf(format, args...))
}

func (d *Diff) compareTools(old, next Policy) {
	for _, ot := range old.Tools {
		nt, ok := next.Tool(ot.Name)
		if !ok {
			d.remove("-tool %s", ot.Name)
			continue
		}
		if ot.Kind != nt.Kind {
			d.add("~tool %s: kind %s -> %s", ot.Name, ot.Kind, nt.Kind)
			continue
		}
		d.compareToken(ot, nt)
		if ot.Connect != nt.Connect {
			d.add("~tool %s: connect %s -> %s", ot.Name, ot.Connect.Text(), nt.Connect.Text())
		}
		for _, h := range ot.Hosts {
			if !slices.Contains(nt.Hosts, h) {
				d.remove("-tool %s: host %s", ot.Name, h)
			}
		}
		for _, h := range nt.Hosts {
			if !slices.Contains(ot.Hosts, h) {
				d.add("+tool %s: host %s", ot.Name, h)
			}
		}
		for name, oloc := range ot.Secrets {
			if nloc, ok := nt.Secrets[name]; !ok {
				d.remove("-tool %s: secret %s", ot.Name, name)
			} else {
				if place(nloc) != place(oloc) {
					d.add("~tool %s: secret %s now reads %s", ot.Name, name, where(nloc))
				}
				d.compareWith(ot.Name, name, ot.With[name], nt.With[name])
				d.compareAWS(ot.Name, name, ot.AWS[name], nt.AWS[name])
				d.compareSSH(ot.Name, name, ot.SSH[name], nt.SSH[name])
			}
		}
		for name := range nt.Secrets {
			if _, ok := ot.Secrets[name]; !ok {
				d.add("+tool %s: secret %s reads %s%s", ot.Name, name, where(nt.Secrets[name]), awsNote(nt.AWS[name])+sshNote(nt.SSH[name])+withNote(nt.With[name]))
			}
		}
	}
	for _, nt := range next.Tools {
		if _, ok := old.Tool(nt.Name); !ok {
			for _, h := range nt.Hosts {
				d.add("+tool %s: host %s", nt.Name, h)
			}
			if nt.Token.Place.Kind == InQuery {
				d.add("+tool %s: token in %s", nt.Name, nt.Token.Place)
			}
			if nt.Token.Adapter.Name != "" {
				d.add("+tool %s: token by %s", nt.Name, nt.Token)
			}
			if !nt.Token.Exchange.IsZero() {
				d.add("+tool %s: exchange at %s", nt.Name, nt.Token.Exchange)
			}
			if !nt.Connect.IsZero() {
				d.add("+tool %s: connect %s", nt.Name, nt.Connect)
			}
			for name, loc := range nt.Secrets {
				d.add("+tool %s: secret %s reads %s%s", nt.Name, name, where(loc), awsNote(nt.AWS[name])+sshNote(nt.SSH[name])+withNote(nt.With[name]))
			}
		}
	}
}

// compareToken lists the changes of the token of a tool that both policies
// have. Each is an addition: the secret then goes to another place or takes
// another path, and vakhter cannot tell that the new one is safer.
func (d *Diff) compareToken(old, next Tool) {
	if o, n := old.Token, next.Token; o.Place != n.Place || o.Adapter != n.Adapter {
		if o.Place.Kind == InHeader && n.Place.Kind == InHeader {
			d.add("~tool %s: header %s -> %s", old.Name, o.Place.Name, n.Place.Name)
		} else {
			d.add("~tool %s: token %s -> %s", old.Name, o, n)
		}
	}
	if o, n := old.Token.Exchange, next.Token.Exchange; !reflect.DeepEqual(o, n) {
		d.add("~tool %s: exchange %s -> %s", old.Name, exchangeText(o), exchangeText(n))
	}
}

func exchangeText(e Exchange) string {
	if e.IsZero() {
		return "(none)"
	}
	return e.String()
}

// compareWith lists each with: value of a secret that differs. A new value
// reads one more reference, a changed one reads another, and a dropped one may
// change what an exchange or a script does, so all are additions.
func (d *Diff) compareWith(tool, secret string, old, next map[string]secrets.Reference) {
	for _, name := range sortedNames(next) {
		switch o, had := old[name]; {
		case !had:
			d.add("+tool %s: secret %s with %s reads %s", tool, secret, name, next[name])
		case o != next[name]:
			d.add("~tool %s: secret %s with %s now reads %s", tool, secret, name, next[name])
		}
	}
	for _, name := range sortedNames(old) {
		if _, kept := next[name]; !kept {
			d.add("~tool %s: secret %s with %s dropped", tool, secret, name)
		}
	}
}

// withNote tells the person who approves which other references a new secret reads.
func withNote(with map[string]secrets.Reference) string {
	var note string
	for _, name := range sortedNames(with) {
		note += fmt.Sprintf(", with %s reads %s", name, with[name])
	}
	return note
}

// compareAWS covers the aws fields of a secret that both policies have. A new
// key ID or role is an addition, as is a longer duration, because a leaked key
// then works longer. A session policy where none was is a removal; any other
// change of its text is an addition, because vakhter cannot prove that one IAM
// policy gives fewer rights than another. An MFA device where none was is an
// addition, because the keys then may call IAM, and so is another device or
// seed. A removed one is a removal.
func (d *Diff) compareAWS(tool, secret string, old, next AWSKey) {
	if old.AccessKeyID != next.AccessKeyID {
		d.add("~tool %s: secret %s access_key_id %s -> %s", tool, secret, old.AccessKeyID, next.AccessKeyID)
	}
	if old.RoleARN != next.RoleARN {
		d.add("~tool %s: secret %s role_arn %s -> %s", tool, secret, roleText(old.RoleARN), roleText(next.RoleARN))
	}
	if old.Duration != next.Duration {
		line := fmt.Sprintf("~tool %s: secret %s duration %s -> %s", tool, secret, shortDuration(old.Duration), shortDuration(next.Duration))
		if next.Duration > old.Duration {
			d.Additions = append(d.Additions, line)
		} else {
			d.Removals = append(d.Removals, line)
		}
	}
	switch {
	case old.SessionPolicy == next.SessionPolicy:
	case old.SessionPolicy == "":
		d.remove("-tool %s: secret %s gets a session policy (%s), so its rights get smaller: %s", tool, secret, countText(next.StatementCount()), statementsText(next.statements()))
	case next.SessionPolicy == "":
		d.add("+tool %s: secret %s loses its session policy (%s), so its rights get larger", tool, secret, countText(old.StatementCount()))
	default:
		d.add("~tool %s: secret %s session_policy changed: %s", tool, secret, statementChanges(old.statements(), next.statements()))
	}
	switch {
	case old.MFA == next.MFA:
	case !old.HasMFA():
		d.add("+tool %s: secret %s gets MFA %s (seed %s), so its keys may call IAM", tool, secret, next.MFA.Serial, next.MFA.Seed)
	case !next.HasMFA():
		d.remove("-tool %s: secret %s loses MFA %s, so its keys may not call IAM", tool, secret, old.MFA.Serial)
	default:
		d.add("~tool %s: secret %s mfa %s (seed %s) -> %s (seed %s)", tool, secret, old.MFA.Serial, old.MFA.Seed, next.MFA.Serial, next.MFA.Seed)
	}
}

// statementChanges names the statements that only next has ("+ ") and those
// that only old has ("- ").
func statementChanges(old, next []statement) string {
	has := func(list []statement, s statement) bool {
		return slices.ContainsFunc(list, func(o statement) bool { return compactJSON(o) == compactJSON(s) })
	}
	var changes []string
	for _, s := range next {
		if !has(old, s) {
			changes = append(changes, "+ "+s.String())
		}
	}
	for _, s := range old {
		if !has(next, s) {
			changes = append(changes, "- "+s.String())
		}
	}
	if len(changes) == 0 {
		return "the same statements in another order"
	}
	return strings.Join(changes, "; ")
}

// awsNote tells the person who approves which STS call a new aws secret makes,
// for how long, and with which session policy. It is empty for the secret of
// an http tool.
func awsNote(k AWSKey) string {
	var note string
	switch k.Call() {
	case "AssumeRole":
		note = ", assumes " + k.RoleARN
	case "GetFederationToken":
		note = ", gets federation keys (GetFederationToken)"
	default:
		if k == (AWSKey{}) {
			return ""
		}
		note = ", gets the IAM user's own keys (GetSessionToken)"
	}
	note += fmt.Sprintf(" with access key ID %s for %s", k.AccessKeyID, shortDuration(k.Duration))
	if k.HasMFA() {
		note += fmt.Sprintf(", with MFA %s (seed %s), so the keys may call IAM", k.MFA.Serial, k.MFA.Seed)
	}
	if k.SessionPolicy != "" {
		note += fmt.Sprintf(", session policy (%s): %s", countText(k.StatementCount()), statementsText(k.statements()))
	}
	return note
}

// roleText names a role_arn in a diff line, where an empty one would read as nothing.
func roleText(arn string) string {
	if arn == "" {
		return "(none)"
	}
	return arn
}

// place is loc without who reads its source. A change of read_by is its own
// line, so it is not also a line for each secret of the source.
func place(loc secrets.Location) secrets.Location {
	loc.Source.ReadBy = ""
	return loc
}

// where names a secret's location with its account, so that the person who
// approves sees which 1Password account a new reference reads from.
func where(loc secrets.Location) string {
	if loc.Source.Account == "" {
		return loc.String()
	}
	return loc.String() + " (" + loc.Source.Account + ")"
}

func (d *Diff) compareCallers(old, next Policy) {
	for _, oc := range old.Callers {
		nc, ok := next.Caller(oc.Name)
		if !ok {
			d.remove("-caller %s", oc.Name)
			continue
		}
		if oc.Kind != nc.Kind {
			d.add("~caller %s: kind %s -> %s", oc.Name, oc.Kind, nc.Kind)
		} else if oc.SessionTTL != nc.SessionTTL {
			line := fmt.Sprintf("~caller %s: session_ttl %s -> %s", oc.Name, shortDuration(oc.SessionTTL), shortDuration(nc.SessionTTL))
			if nc.SessionTTL > oc.SessionTTL {
				d.Additions = append(d.Additions, line)
			} else {
				d.Removals = append(d.Removals, line)
			}
		}
		if oc.Proof != nc.Proof {
			line := fmt.Sprintf("~caller %s: proof %s -> %s", oc.Name, oc.Proof, nc.Proof)
			if nc.Proof == ProofNone {
				d.Additions = append(d.Additions, line)
			} else {
				d.Removals = append(d.Removals, line)
			}
		}
		d.compareGrants(oc, nc)
	}
	for _, nc := range next.Callers {
		if _, ok := old.Caller(nc.Name); !ok {
			d.add("+caller %s (%s)", nc.Name, nc.Kind)
			d.compareGrants(Caller{Name: nc.Name}, nc)
		}
	}
}

func (d *Diff) compareGrants(old, next Caller) {
	d.compareApprovals(old, next)
	for tool, names := range old.Grants {
		for _, name := range names {
			if !slices.Contains(next.Grants[tool], name) {
				d.remove("-caller %s: grant %s/%s", old.Name, tool, name)
			}
		}
	}
	for tool, names := range next.Grants {
		for _, name := range names {
			if !slices.Contains(old.Grants[tool], name) {
				line := fmt.Sprintf("+caller %s: grant %s/%s", next.Name, tool, name)
				if a := next.Approvals[SecretID{Tool: tool, Name: name}]; a.Needed() {
					line += " (approval on use: " + a.String() + ")"
				}
				d.Additions = append(d.Additions, line)
			}
		}
	}
}

// compareApprovals covers a grant that both have. An approval on use that
// lets more through than before, or none where one stood, is an addition. A
// new grant brings its own approval, so it has no line here.
func (d *Diff) compareApprovals(old, next Caller) {
	for tool, names := range next.Grants {
		for _, name := range names {
			id := SecretID{Tool: tool, Name: name}
			if !slices.Contains(old.Grants[tool], name) {
				continue
			}
			o, n := old.Approvals[id], next.Approvals[id]
			switch {
			case o == n:
			case n.reach() > o.reach():
				d.add("~caller %s: approval of %s %s -> %s", next.Name, id, o, n)
			default:
				d.remove("~caller %s: approval of %s %s -> %s", next.Name, id, o, n)
			}
		}
	}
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
	}
	p.Callers = slices.Clone(p.Callers)
	for i := range p.Callers {
		p.Callers[i].File = ""
		if len(p.Callers[i].Grants) == 0 {
			p.Callers[i].Grants = nil
		}
		if len(p.Callers[i].Approvals) == 0 {
			p.Callers[i].Approvals = nil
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
