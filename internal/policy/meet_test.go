package policy

import (
	"slices"
	"strings"
	"testing"
	"time"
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

type pair struct {
	name      string
	old, next string
	removals  []string
	additions []string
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
	withMarkedOps := base + "  ops: {kind: human, grants: {github: work}, approvals: {github/work: session}}\n"
	awsNext := func(pairs ...string) string { return edit(t, withAWS, pairs...) }
	userKeys := awsNext("        role_arn: arn:aws:iam::123456789012:role/agent\n", "", "grants: {aws: tds}}", "grants: {aws: tds}, approvals: {aws/tds: 15m}}")
	withMFA := edit(t, userKeys, "        duration: 1h\n", "        duration: 1h\n"+mfa)
	return append(sshPairs(t), []pair{
		{name: "aws mfa added", old: userKeys, next: withMFA,
			additions: []string{"+tool aws: secret tds gets MFA arn:aws:iam::412041701469:mfa/1Password (seed op://TDS/aws-mfa/one-time password), so its keys may call IAM"}},
		{name: "aws mfa removed", old: withMFA, next: userKeys,
			removals: []string{"-tool aws: secret tds loses MFA arn:aws:iam::412041701469:mfa/1Password, so its keys may not call IAM"}},
		{name: "aws mfa serial changed", old: withMFA, next: edit(t, withMFA, "mfa/1Password", "mfa/other"),
			additions: []string{"~tool aws: secret tds mfa arn:aws:iam::412041701469:mfa/1Password (seed op://TDS/aws-mfa/one-time password) -> arn:aws:iam::412041701469:mfa/other (seed op://TDS/aws-mfa/one-time password)"}},
		{name: "aws mfa seed reference changed", old: withMFA, next: edit(t, withMFA, "aws-mfa", "aws-mfa2"),
			additions: []string{"~tool aws: secret tds mfa arn:aws:iam::412041701469:mfa/1Password (seed op://TDS/aws-mfa/one-time password) -> arn:aws:iam::412041701469:mfa/1Password (seed op://TDS/aws-mfa2/one-time password)"}},
		{name: "aws tool with mfa added", old: base, next: withMFA,
			additions: []string{
				"+caller agent2 (human)",
				"+caller agent2: grant aws/tds (approval on use: 15m)",
				"+tool aws: secret tds reads op://TDS/aws/secret_access_key, gets the IAM user's own keys (GetSessionToken) with access key ID AKIAEXAMPLEKEYID0001 for 1h, with MFA arn:aws:iam::412041701469:mfa/1Password (seed op://TDS/aws-mfa/one-time password), so the keys may call IAM",
			}},
		{name: "same", old: base, next: base},
		{name: "aws tool same", old: withAWS, next: withAWS},
		{name: "aws tool added", old: base, next: withAWS,
			additions: []string{
				"+caller agent2 (human)",
				"+caller agent2: grant aws/tds",
				"+tool aws: secret tds reads op://TDS/aws/secret_access_key, assumes arn:aws:iam::123456789012:role/agent with access key ID AKIAEXAMPLEKEYID0001 for 1h",
			}},
		{name: "aws tool removed", old: withAWS, next: base,
			removals: []string{"-caller agent2", "-tool aws"}},
		{name: "aws access key ID changed", old: withAWS, next: awsNext("AKIAEXAMPLEKEYID0001", "AKIAEXAMPLEKEYID0002"),
			additions: []string{"~tool aws: secret tds access_key_id AKIAEXAMPLEKEYID0001 -> AKIAEXAMPLEKEYID0002"}},
		{name: "aws role removed", old: withAWS, next: awsNext("        role_arn: arn:aws:iam::123456789012:role/agent\n", ""),
			additions: []string{"~tool aws: secret tds role_arn arn:aws:iam::123456789012:role/agent -> (none)"}},
		{name: "aws role added", old: awsNext("        role_arn: arn:aws:iam::123456789012:role/agent\n", ""), next: withAWS,
			additions: []string{"~tool aws: secret tds role_arn (none) -> arn:aws:iam::123456789012:role/agent"}},
		{name: "aws role changed", old: withAWS, next: awsNext("role/agent", "role/admin"),
			additions: []string{"~tool aws: secret tds role_arn arn:aws:iam::123456789012:role/agent -> arn:aws:iam::123456789012:role/admin"}},
		{name: "aws duration longer", old: withAWS, next: awsNext("duration: 1h", "duration: 12h"),
			additions: []string{"~tool aws: secret tds duration 1h -> 12h"}},
		{name: "aws duration shorter", old: withAWS, next: awsNext("duration: 1h", "duration: 15m"),
			removals: []string{"~tool aws: secret tds duration 1h -> 15m"}},
		{name: "aws tool with a session policy added", old: base, next: edit(t, withPolicy, "        role_arn: arn:aws:iam::123456789012:role/agent\n", ""),
			additions: []string{
				"+caller agent2 (human)",
				"+caller agent2: grant aws/tds",
				"+tool aws: secret tds reads op://TDS/aws/secret_access_key, gets federation keys (GetFederationToken) with access key ID AKIAEXAMPLEKEYID0001 for 1h, session policy (2 statements): " +
					"Allow s3:GetObject on arn:aws:s3:::state/github/*; Allow s3:ListBucket on arn:aws:s3:::state if {\"StringLike\":{\"s3:prefix\":[\"github/*\"]}}",
			}},
		{name: "aws session policy added", old: withAWS, next: withPolicy,
			removals: []string{"-tool aws: secret tds gets a session policy (2 statements), so its rights get smaller: " +
				"Allow s3:GetObject on arn:aws:s3:::state/github/*; Allow s3:ListBucket on arn:aws:s3:::state if {\"StringLike\":{\"s3:prefix\":[\"github/*\"]}}"}},
		{name: "aws session policy removed", old: withPolicy, next: withAWS,
			additions: []string{"+tool aws: secret tds loses its session policy (2 statements), so its rights get larger"}},
		{name: "aws session policy statement added", old: withPolicy,
			next:      edit(t, withPolicy, "            Action: s3:GetObject\n", "            Action: [s3:GetObject, s3:PutObject]\n"),
			additions: []string{"~tool aws: secret tds session_policy changed: + Allow s3:GetObject, s3:PutObject on arn:aws:s3:::state/github/*; - Allow s3:GetObject on arn:aws:s3:::state/github/*"}},
		{name: "aws session policy statement removed", old: withPolicy,
			next:      edit(t, withPolicy, "            Condition: {StringLike: {s3:prefix: [github/*]}}\n", "", "            Action: s3:ListBucket\n            Resource: arn:aws:s3:::state\n", "            Action: s3:GetObject\n            Resource: arn:aws:s3:::state/github/*\n"),
			additions: []string{"~tool aws: secret tds session_policy changed: - Allow s3:ListBucket on arn:aws:s3:::state if {\"StringLike\":{\"s3:prefix\":[\"github/*\"]}}"}},
		{name: "aws secret reference changed", old: withAWS, next: awsNext("secret_access_key", "other"),
			additions: []string{"~tool aws: secret tds now reads op://TDS/aws/other"}},
		{name: "http tool becomes aws", old: edit(t, base, "callers:", newrelic+"callers:"),
			next:      edit(t, base, "callers:", "  newrelic:\n    kind: aws\n    secrets:\n      default:\n        reference: op://Gateway/newrelic/key\n        access_key_id: AKIAEXAMPLEKEYID0001\n        role_arn: arn:aws:iam::123456789012:role/agent\ncallers:"),
			additions: []string{"~tool newrelic: kind http -> aws"}},
		{name: "approval on use marked", old: base, next: marked,
			removals: []string{"~caller gleb: approval of github/work none -> 15m"}},
		{name: "approval on use unmarked", old: marked, next: base,
			additions: []string{"~caller gleb: approval of github/work 15m -> none"}},
		{name: "approval on use longer", old: marked, next: markedHour,
			additions: []string{"~caller gleb: approval of github/work 15m -> 1h"}},
		{name: "approval on use shorter", old: markedHour, next: marked,
			removals: []string{"~caller gleb: approval of github/work 1h -> 15m"}},
		{name: "approval on use becomes the session", old: marked, next: markedSession,
			additions: []string{"~caller gleb: approval of github/work 15m -> session"}},
		{name: "approval on use leaves the session", old: markedSession, next: marked,
			removals: []string{"~caller gleb: approval of github/work session -> 15m"}},
		{name: "approval on use narrows to one command", old: marked, next: markedCommand,
			removals: []string{"~caller gleb: approval of github/work 15m -> command"}},
		{name: "approval on use widens from one command", old: markedCommand, next: markedSession,
			additions: []string{"~caller gleb: approval of github/work command -> session"}},
		{name: "caller added with a marked grant", old: base, next: withMarkedOps,
			additions: []string{"+caller ops (human)", "+caller ops: grant github/work (approval on use: session)"}},
		{name: "grant removed", old: base, next: narrow, removals: []string{"-caller gleb: grant github/work"}},
		{name: "grant added", old: narrow, next: base, additions: []string{"+caller gleb: grant github/work"}},
		{name: "caller added", old: base, next: withOps, additions: []string{"+caller ops (human)", "+caller ops: grant github/work"}},
		{name: "caller removed", old: withOps, next: base, removals: []string{"-caller ops"}},
		{name: "host added", old: base, next: twoHosts, additions: []string{"+tool github: host uploads.github.com"}},
		{name: "host removed", old: twoHosts, next: base, removals: []string{"-tool github: host uploads.github.com"}},
		{name: "hosts reordered", old: twoHosts, next: edit(t, twoHosts, "[api.github.com, uploads.github.com]", "[uploads.github.com, api.github.com]")},
		{name: "hosts swapped", old: base, next: edit(t, base, "[api.github.com]", "[other.github.com]"),
			removals: []string{"-tool github: host api.github.com"}, additions: []string{"+tool github: host other.github.com"}},
		{name: "tool added", old: base, next: withTool, additions: []string{"+tool newrelic: host api.newrelic.com", "+tool newrelic: secret default reads op://Gateway/newrelic/key"}},
		{name: "tool removed", old: withTool, next: base, removals: []string{"-tool newrelic"}},
		{name: "reference changed", old: base, next: edit(t, base, "github-agent", "github-broad"),
			additions: []string{"~tool github: secret agent now reads op://Gateway/github-broad/token"}},
		{name: "header changed", old: base, next: edit(t, base, "Authorization", "X-Api-Key"),
			additions: []string{"~tool github: header Authorization -> X-Api-Key"}},
		{name: "secret added", old: base, next: edit(t, base, "      work:", "      spare: op://Gateway/github-spare/token\n      work:"),
			additions: []string{"+tool github: secret spare reads op://Gateway/github-spare/token"}},
		{name: "secret removed", old: base,
			next:     edit(t, base, "      work: op://Gateway/github-work/token\n", "", "[agent, work]", "agent"),
			removals: []string{"-caller gleb: grant github/work", "-tool github: secret work"}},
		{name: "ttl longer", old: base, next: edit(t, base, "8h", "12h"),
			additions: []string{"~caller coding: session_ttl 8h -> 12h"}},
		{name: "ttl shorter", old: base, next: edit(t, base, "8h", "90m"),
			removals: []string{"~caller coding: session_ttl 8h -> 1h30m"}},
		{name: "agent becomes human", old: base,
			next:      edit(t, base, "kind: agent, session_ttl: 8h,", "kind: human,"),
			additions: []string{"~caller coding: kind agent -> human"}},
		{name: "human becomes agent", old: base,
			next:      edit(t, base, "gleb: {kind: human,", "gleb: {kind: agent,"),
			additions: []string{"~caller gleb: kind human -> agent"}},
		{name: "approval dropped", old: approval, next: base,
			additions: []string{"~caller coding: proof approval -> none"}},
		{name: "approval added", old: base, next: approval,
			removals: []string{"~caller coding: proof none -> approval"}},
		{name: "proofs widened", old: base, next: "gateway: {proofs: [passkey, sudo_password]}\n" + base,
			additions: []string{"~gateway: proofs [passkey] -> [passkey sudo_password]"}},
		{name: "Touch ID added", old: base, next: "gateway: {proofs: [passkey, touch_id]}\n" + base,
			additions: []string{"~gateway: proofs [passkey] -> [passkey touch_id]"}},
		{name: "proofs narrowed", old: "gateway: {proofs: [passkey, sudo_password]}\n" + base, next: base,
			additions: []string{"~gateway: proofs [passkey sudo_password] -> [passkey]"}},
		{name: "source account changed", old: withSource,
			next: edit(t, withSource, "work.1password.com", "other.1password.com"),
			additions: []string{
				"~source work: account work.1password.com -> other.1password.com",
				"~tool github: secret agent now reads op://Gateway/github-agent/token in work (other.1password.com)",
				"~tool github: secret work now reads op://Gateway/github-work/token in work (other.1password.com)",
			}},
		{name: "source read by the owner instead of the gateway", old: withSource,
			next:      edit(t, withSource, "read_by: gateway", "read_by: owner"),
			additions: []string{"~source work: read_by gateway -> owner"}},
	}...)
}

func TestCompareAndMeetOverPolicyPairs(t *testing.T) {
	for _, c := range append(append(pairs(t), memberPairs(t)...), connectPairs(t)...) {
		t.Run(c.name, func(t *testing.T) {
			old, next := parse(t, c.old), parse(t, c.next)
			d := Compare(old, next)
			if !slices.Equal(d.Removals, c.removals) || !slices.Equal(d.Additions, c.additions) {
				t.Fatalf("removals %q additions %q", d.Removals, d.Additions)
			}
			m := Meet(old, next)
			if (len(d.Additions) == 0) != Equal(m, next) {
				t.Fatalf("%d additions, but Equal(Meet, next) is %v", len(d.Additions), Equal(m, next))
			}
			for _, p := range []Policy{old, next} {
				if !Equal(Meet(p, p), p) {
					t.Fatalf("Meet(p, p) is not p: %+v", Meet(p, p))
				}
			}
			if d := Compare(m, m); len(d.Additions)+len(d.Removals) != 0 {
				t.Fatalf("meet differs from itself: %+v", d)
			}
			assertNothingNew(t, old, m)
			assertGrantsServable(t, m)
		})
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
		{"dropped", marked, plain, Approval(15 * time.Minute)},
		{"added", plain, marked, Approval(15 * time.Minute)},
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
