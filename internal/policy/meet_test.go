package policy

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/textdiff"
)

const base = `tools:
  github:
    hosts: [api.github.com]
    header: Authorization
    secrets:
      agent: op://Gateway/github-agent/token
      work: op://Gateway/github-work/token
callers:
  gleb: {kind: human, grants: {github: [agent, work]}}
  coding: {kind: agent, session_ttl: 8h, grants: {github: agent}}
`

const newrelic = `  newrelic:
    hosts: [api.newrelic.com]
    header: Api-Key
    secrets: {default: op://Gateway/newrelic/key}
`

const awsTool = `  aws:
    kind: aws
    secrets:
      tds:
        reference: op://TDS/aws/secret_access_key
        access_key_id: AKIAEXAMPLEKEYID0001
        role_arn: arn:aws:iam::123456789012:role/agent
        duration: 1h
`

var withAWS = strings.Replace(base, "callers:", awsTool+"callers:", 1) + "  agent2: {kind: human, grants: {aws: tds}}\n"

// sessionPolicy is the session_policy of aws/tds in withPolicy.
const sessionPolicy = `        session_policy:
          - Effect: Allow
            Action: s3:GetObject
            Resource: arn:aws:s3:::state/github/*
          - Effect: Allow
            Action: s3:ListBucket
            Resource: arn:aws:s3:::state
            Condition: {StringLike: {s3:prefix: [github/*]}}
`

// mfa is the MFA device of aws/tds in the pairs that have one.
const mfa = `        mfa:
          serial: arn:aws:iam::412041701469:mfa/1Password
          reference: op://TDS/aws-mfa/one-time password
`

var withPolicy = strings.Replace(withAWS, "        duration: 1h\n", "        duration: 1h\n"+sessionPolicy, 1)

const withSource = `sources:
  work: {kind: 1password, read_by: gateway, account: work.1password.com}
` + base

// edit returns doc with each (old, new) pair of replacements made.
func edit(t *testing.T, doc string, pairs ...string) string {
	t.Helper()
	for i := 0; i < len(pairs); i += 2 {
		if !strings.Contains(doc, pairs[i]) {
			t.Fatalf("%q is not in the document", pairs[i])
		}
		doc = strings.Replace(doc, pairs[i], pairs[i+1], 1)
	}
	return doc
}

func parse(t *testing.T, doc string) Policy {
	t.Helper()
	p, err := LoadFiles(map[string][]byte{"p.yaml": []byte(doc)})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// pair is a staged change: next staged over old. removes says that some of
// it takes rights away and applies at once, and adds that some of it gives
// rights and waits for a proof. oldStar and nextStar are the scripts of the
// adapter sig, when the pair has one.
type pair struct {
	name              string
	old, next         string
	oldStar, nextStar string
	removes, adds     bool
}

// load parses both sides of c.
func (c pair) load(t *testing.T) (old, next Policy) {
	t.Helper()
	side := func(doc, star string) Policy {
		files := map[string][]byte{"p.yaml": []byte(doc)}
		if star != "" {
			files["adapters/sig.star"] = []byte(star)
		}
		p, err := LoadFiles(files)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	return side(c.old, c.oldStar), side(c.next, c.nextStar)
}

func pairs(t *testing.T) []pair {
	narrow := edit(t, base, "grants: {github: [agent, work]}", "grants: {github: agent}")
	withOps := base + "  ops: {kind: human, grants: {github: work}}\n"
	twoHosts := edit(t, base, "[api.github.com]", "[api.github.com, uploads.github.com]")
	withTool := edit(t, base, "callers:", newrelic+"callers:")
	approval := edit(t, base, "session_ttl: 8h,", "session_ttl: 8h, proof: approval,")
	marked := edit(t, base, "grants: {github: [agent, work]}}", "grants: {github: [agent, work]}, approvals: {github/work: 15m}}")
	markedSession := edit(t, marked, "15m", "session")
	markedCommand := edit(t, marked, "15m", "command")
	markedHour := edit(t, marked, "15m", "1h")
	markedReason := edit(t, marked, "15m", "reason 15m")
	markedReasonHour := edit(t, marked, "15m", "reason 1h")
	markedReasonSession := edit(t, marked, "15m", "reason")
	withMarkedOps := base + "  ops: {kind: human, grants: {github: work}, approvals: {github/work: session}}\n"
	awsNext := func(pairs ...string) string { return edit(t, withAWS, pairs...) }
	userKeys := awsNext("        role_arn: arn:aws:iam::123456789012:role/agent\n", "", "grants: {aws: tds}}", "grants: {aws: tds}, approvals: {aws/tds: 15m}}")
	withMFA := edit(t, userKeys, "        duration: 1h\n", "        duration: 1h\n"+mfa)
	return append(sshPairs(t), []pair{
		{name: "aws mfa added", old: userKeys, next: withMFA,
			adds: true},
		{name: "aws mfa removed", old: withMFA, next: userKeys,
			removes: true},
		{name: "aws mfa serial changed", old: withMFA, next: edit(t, withMFA, "mfa/1Password", "mfa/other"),
			adds: true},
		{name: "aws mfa seed reference changed", old: withMFA, next: edit(t, withMFA, "aws-mfa", "aws-mfa2"),
			adds: true},
		{name: "aws tool with mfa added", old: base, next: withMFA,
			adds: true},
		{name: "same", old: base, next: base},
		{name: "aws tool same", old: withAWS, next: withAWS},
		{name: "aws tool added", old: base, next: withAWS,
			adds: true},
		{name: "aws tool removed", old: withAWS, next: base,
			removes: true},
		{name: "aws access key ID changed", old: withAWS, next: awsNext("AKIAEXAMPLEKEYID0001", "AKIAEXAMPLEKEYID0002"),
			adds: true},
		{name: "aws role removed", old: withAWS, next: awsNext("        role_arn: arn:aws:iam::123456789012:role/agent\n", ""),
			adds: true},
		{name: "aws role added", old: awsNext("        role_arn: arn:aws:iam::123456789012:role/agent\n", ""), next: withAWS,
			adds: true},
		{name: "aws role changed", old: withAWS, next: awsNext("role/agent", "role/admin"),
			adds: true},
		{name: "aws duration longer", old: withAWS, next: awsNext("duration: 1h", "duration: 12h"),
			adds: true},
		{name: "aws duration shorter", old: withAWS, next: awsNext("duration: 1h", "duration: 15m"),
			removes: true},
		{name: "aws tool with a session policy added", old: base, next: edit(t, withPolicy, "        role_arn: arn:aws:iam::123456789012:role/agent\n", ""),
			adds: true},
		{name: "aws session policy added", old: withAWS, next: withPolicy,
			removes: true},
		{name: "aws session policy removed", old: withPolicy, next: withAWS,
			adds: true},
		{name: "aws session policy statement added", old: withPolicy,
			next: edit(t, withPolicy, "            Action: s3:GetObject\n", "            Action: [s3:GetObject, s3:PutObject]\n"),
			adds: true},
		{name: "aws session policy statement removed", old: withPolicy,
			next: edit(t, withPolicy, "            Condition: {StringLike: {s3:prefix: [github/*]}}\n", "", "            Action: s3:ListBucket\n            Resource: arn:aws:s3:::state\n", "            Action: s3:GetObject\n            Resource: arn:aws:s3:::state/github/*\n"),
			adds: true},
		{name: "aws secret reference changed", old: withAWS, next: awsNext("secret_access_key", "other"),
			adds: true},
		{name: "http tool becomes aws", old: edit(t, base, "callers:", newrelic+"callers:"),
			next: edit(t, base, "callers:", "  newrelic:\n    kind: aws\n    secrets:\n      default:\n        reference: op://Gateway/newrelic/key\n        access_key_id: AKIAEXAMPLEKEYID0001\n        role_arn: arn:aws:iam::123456789012:role/agent\ncallers:"),
			// The http tool goes at once, and the aws tool of the same name waits.
			removes: true, adds: true},
		{name: "approval on use marked", old: base, next: marked,
			removes: true},
		{name: "approval on use unmarked", old: marked, next: base,
			adds: true},
		{name: "approval on use longer", old: marked, next: markedHour,
			adds: true},
		{name: "approval on use shorter", old: markedHour, next: marked,
			removes: true},
		{name: "approval on use becomes the session", old: marked, next: markedSession,
			adds: true},
		{name: "approval on use leaves the session", old: markedSession, next: marked,
			removes: true},
		{name: "approval on use narrows to one command", old: marked, next: markedCommand,
			removes: true},
		{name: "approval on use widens from one command", old: markedCommand, next: markedSession,
			adds: true},
		{name: "approval on use narrows to one reason", old: marked, next: markedReason,
			removes: true},
		{name: "approval on use widens from one reason", old: markedReason, next: marked,
			adds: true},
		{name: "approval on use for one reason holds longer", old: markedReason, next: markedReasonHour,
			adds: true},
		{name: "approval on use for one reason holds shorter", old: markedReasonHour, next: markedReason,
			removes: true},
		{name: "approval on use for one reason holds until the session ends", old: markedReason, next: markedReasonSession,
			adds: true},
		{name: "approval on use narrows from one reason to one command", old: markedReasonSession, next: markedCommand,
			removes: true},
		{name: "approval on use widens from one command to one reason", old: markedCommand, next: markedReason,
			adds: true},
		{name: "caller added with a marked grant", old: base, next: withMarkedOps,
			adds: true},
		{name: "grant removed", old: base, next: narrow, removes: true},
		{name: "grant added", old: narrow, next: base, adds: true},
		{name: "caller added", old: base, next: withOps, adds: true},
		{name: "caller removed", old: withOps, next: base, removes: true},
		{name: "host added", old: base, next: twoHosts, adds: true},
		{name: "host removed", old: twoHosts, next: base, removes: true},
		{name: "hosts reordered", old: twoHosts, next: edit(t, twoHosts, "[api.github.com, uploads.github.com]", "[uploads.github.com, api.github.com]")},
		{name: "hosts swapped", old: base, next: edit(t, base, "[api.github.com]", "[other.github.com]"),
			removes: true, adds: true},
		{name: "tool added", old: base, next: withTool, adds: true},
		{name: "tool removed", old: withTool, next: base, removes: true},
		{name: "reference changed", old: base, next: edit(t, base, "github-agent", "github-broad"),
			adds: true},
		{name: "header changed", old: base, next: edit(t, base, "Authorization", "X-Api-Key"),
			adds: true},
		{name: "secret added", old: base, next: edit(t, base, "      work:", "      spare: op://Gateway/github-spare/token\n      work:"),
			adds: true},
		{name: "secret removed", old: base,
			next:    edit(t, base, "      work: op://Gateway/github-work/token\n", "", "[agent, work]", "agent"),
			removes: true},
		{name: "ttl longer", old: base, next: edit(t, base, "8h", "12h"),
			adds: true},
		{name: "ttl shorter", old: base, next: edit(t, base, "8h", "90m"),
			removes: true},
		{name: "agent becomes human", old: base,
			next: edit(t, base, "kind: agent, session_ttl: 8h,", "kind: human,"),
			adds: true},
		{name: "human becomes agent", old: base,
			next: edit(t, base, "gleb: {kind: human,", "gleb: {kind: agent,"),
			adds: true},
		{name: "approval dropped", old: approval, next: base,
			adds: true},
		{name: "approval added", old: base, next: approval,
			removes: true},
		{name: "Touch ID added", old: base, next: "gateway: {proofs: [passkey, touch_id]}\n" + base,
			adds: true},
		{name: "proofs narrowed", old: "gateway: {proofs: [passkey, touch_id]}\n" + base, next: base,
			adds: true},
		{name: "source account changed", old: withSource,
			next: edit(t, withSource, "work.1password.com", "other.1password.com"),
			adds: true},
		{name: "source read by the owner instead of the gateway", old: withSource,
			next: edit(t, withSource, "read_by: gateway", "read_by: owner"),
			adds: true},
	}...)
}

// TestTheApprovalDiffOverPolicyPairs checks Meet and Changes together. What
// applies at once is the diff from old to the meet, and what waits is the diff
// from the meet to next. Each diff, applied as a patch, gives the other side,
// so the text that the owner reads holds the whole change and nothing else.
func TestTheApprovalDiffOverPolicyPairs(t *testing.T) {
	for _, c := range allPairs(t) {
		t.Run(c.name, func(t *testing.T) {
			old, next := c.load(t)
			m := Meet(old, next)
			applied, waits := changes(t, old, m), changes(t, m, next)
			if (len(applied) > 0) != c.removes || (len(waits) > 0) != c.adds {
				t.Fatalf("applied at once:\n%s\nwaits:\n%s", strings.Join(applied, "\n"), strings.Join(waits, "\n"))
			}
			if (len(waits) == 0) != Equal(m, next) {
				t.Fatalf("the diff of what waits has %d lines, but Equal(Meet, next) is %v", len(waits), Equal(m, next))
			}
			assertPatch(t, old, m, applied)
			assertPatch(t, m, next, waits)
			for _, p := range []Policy{old, next} {
				if !Equal(Meet(p, p), p) {
					t.Fatalf("Meet(p, p) is not p: %+v", Meet(p, p))
				}
			}
			if d := changes(t, m, m); len(d) != 0 {
				t.Fatalf("meet differs from itself: %q", d)
			}
			assertNothingNew(t, old, m)
			assertGrantsServable(t, m)
		})
	}
}

// waits is the approval diff of next staged over old: what the owner reads
// before the proof.
func waits(t *testing.T, old, next Policy) []string {
	t.Helper()
	return changes(t, Meet(old, next), next)
}

// applied is the diff of what applies at once when next is staged over old.
func applied(t *testing.T, old, next Policy) []string {
	t.Helper()
	return changes(t, old, Meet(old, next))
}

// hasLines reports whether diff has each of want as a whole line.
func hasLines(diff []string, want ...string) bool {
	for _, w := range want {
		if !slices.Contains(diff, w) {
			return false
		}
	}
	return true
}

func changes(t *testing.T, old, next Policy) []string {
	t.Helper()
	d, err := Changes(old, next)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// assertPatch checks that diff, applied to the text of old, gives the text of
// next, line for line.
func assertPatch(t *testing.T, old, next Policy, diff []string) {
	t.Helper()
	from, err := Text(old)
	if err != nil {
		t.Fatal(err)
	}
	to, err := Text(next)
	if err != nil {
		t.Fatal(err)
	}
	if Equal(old, next) {
		return // Changes is empty, though the file names may differ
	}
	got, err := textdiff.Apply(from, diff)
	if err != nil {
		t.Fatalf("the diff does not apply: %v\n%s", err, strings.Join(diff, "\n"))
	}
	want, err := textdiff.Apply(to, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the diff gives\n%q\nwant\n%q\ndiff:\n%s", got, want, strings.Join(diff, "\n"))
	}
}

// assertNothingNew checks that m gives no host and no grant that old lacks.
func assertNothingNew(t *testing.T, old, m Policy) {
	t.Helper()
	for _, h := range m.Hosts() {
		if _, ok := old.ToolFor(h); !ok {
			t.Errorf("meet has host %s that old lacks", h)
		}
	}
	for _, c := range m.Callers {
		oc, ok := old.Caller(c.Name)
		if !ok {
			t.Errorf("meet has caller %s that old lacks", c.Name)
		}
		for tool, names := range c.Grants {
			for _, name := range names {
				if !slices.Contains(oc.Grants[tool], name) {
					t.Errorf("meet grants %s/%s to %s, old does not", tool, name, c.Name)
				}
			}
		}
	}
}

// assertGrantsServable checks that every grant of m names a tool and a secret of m.
func assertGrantsServable(t *testing.T, m Policy) {
	t.Helper()
	for _, c := range m.Callers {
		for tool, names := range c.Grants {
			mt, ok := m.Tool(tool)
			if !ok {
				t.Errorf("caller %s has a grant to missing tool %s", c.Name, tool)
			}
			for _, name := range names {
				if _, ok := mt.Secrets[name]; !ok {
					t.Errorf("caller %s has a grant to missing secret %s/%s", c.Name, tool, name)
				}
			}
		}
	}
	for _, tool := range m.Tools {
		if (tool.Kind == ToolHTTP && len(tool.Hosts) == 0) || len(tool.Secrets) == 0 {
			t.Errorf("tool %s has no hosts or no secrets", tool.Name)
		}
	}
}

func TestMeetKeepsOldReferenceAndHeaderUntilProven(t *testing.T) {
	old := parse(t, base)
	next := parse(t, edit(t, base, "github-agent", "github-broad", "Authorization", "X-Api-Key"))
	tool, _ := Meet(old, next).ToolFor("api.github.com")
	if tool.Token.Place.Name != "Authorization" || tool.Secrets["agent"].Reference != "op://Gateway/github-agent/token" {
		t.Fatalf("meet took the change: %+v", tool)
	}
}

func TestMeetTakesAwayRightsAtOnce(t *testing.T) {
	old := parse(t, base)
	next := parse(t, edit(t, base, "grants: {github: [agent, work]}", "grants: {github: agent}", "8h", "1h"))
	if m := Meet(old, next); !Equal(m, next) {
		t.Fatalf("a change that only removes rights is held back: %+v", m)
	}
}

func TestMeetKeepsOldKindAndGrantsOfAChangedCaller(t *testing.T) {
	old := parse(t, base)
	next := parse(t, edit(t, base, "kind: agent, session_ttl: 8h,", "kind: human,"))
	c, _ := Meet(old, next).Caller("coding")
	if c.Kind != Agent || c.SessionTTL == 0 {
		t.Fatalf("%+v", c)
	}
}

func TestEqualIgnoresFiles(t *testing.T) {
	a, err := LoadFiles(map[string][]byte{"a.yaml": []byte(base)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadFiles(map[string][]byte{"x/b.yaml": []byte(base)})
	if err != nil {
		t.Fatal(err)
	}
	if !Equal(a, b) {
		t.Fatal("same policy in two files is not equal")
	}
}

func TestMeetKeepsTheStricterApprovalOnUse(t *testing.T) {
	marked := parse(t, edit(t, base, "grants: {github: [agent, work]}}", "grants: {github: [agent, work]}, approvals: {github/work: 15m}}"))
	plain := parse(t, base)
	id := SecretID{Tool: "github", Name: "work"}
	for _, c := range []struct {
		name      string
		old, next Policy
		want      Approval
	}{
		{"dropped", marked, plain, ApprovalFor(15 * time.Minute)},
		{"added", plain, marked, ApprovalFor(15 * time.Minute)},
		// Neither holds less than the other: the meet takes the one reason
		// and the shorter hold.
		{"one reason for longer", marked, parse(t, edit(t, base, "grants: {github: [agent, work]}}", "grants: {github: [agent, work]}, approvals: {github/work: reason 1h}}")), ApprovalForReason(15 * time.Minute)},
		{"one command", parse(t, edit(t, base, "grants: {github: [agent, work]}}", "grants: {github: [agent, work]}, approvals: {github/work: command}}")), parse(t, edit(t, base, "grants: {github: [agent, work]}}", "grants: {github: [agent, work]}, approvals: {github/work: reason 1h}}")), ApprovalCommand},
	} {
		got, _ := Meet(c.old, c.next).Caller("gleb")
		if got.Approvals[id] != c.want {
			t.Errorf("%s: meet has %v, want %v", c.name, got.Approvals[id], c.want)
		}
	}
}

func TestMeetTakesANewSessionPolicyAndKeepsAChangedOne(t *testing.T) {
	policyOf := func(p Policy) string { tool, _ := p.Tool("aws"); return tool.AWS["tds"].SessionPolicy }
	none, some := parse(t, withAWS), parse(t, withPolicy)
	other := parse(t, edit(t, withPolicy, "s3:GetObject", "s3:PutObject"))
	if got := policyOf(Meet(none, some)); got != policyOf(some) || got == "" {
		t.Fatalf("a new session policy waits: %q", got)
	}
	if got := policyOf(Meet(some, none)); got != policyOf(some) {
		t.Fatalf("a removed session policy applies at once: %q", got)
	}
	if got := policyOf(Meet(some, other)); got != policyOf(some) {
		t.Fatalf("a changed session policy applies at once: %q", got)
	}
}

func TestMeetKeepsAnAWSToolWithTheShorterDurationAndTheOldRole(t *testing.T) {
	old := parse(t, withAWS)
	next := parse(t, edit(t, withAWS, "role/agent", "role/admin", "AKIAEXAMPLEKEYID0001", "AKIAEXAMPLEKEYID0002", "duration: 1h", "duration: 12h"))
	meetKey := func(p Policy) AWSKey { tool, _ := p.Tool("aws"); return tool.AWS["tds"] }
	got, want := meetKey(Meet(old, next)), meetKey(old)
	if got != want || got.Duration != time.Hour {
		t.Fatalf("meet took the change: %+v, want %+v", got, want)
	}
	shorter := parse(t, edit(t, withAWS, "duration: 1h", "duration: 20m"))
	if got := meetKey(Meet(old, shorter)).Duration; got != 20*time.Minute {
		t.Fatalf("duration %v", got)
	}
}
