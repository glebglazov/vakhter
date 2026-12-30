package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/secrets"
)

// folder writes files (path under the folder -> body) and returns the folder.
func folder(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const github = `
tools:
  github:
    hosts: [api.github.com, uploads.github.com]
    header: Authorization
    secrets:
      agent: op://Gateway/github-agent/token
      you: op://Gateway/github-you/token
      spare: op://Gateway/github-spare/token
`

func TestLoadJoinsFilesAtAnyDepth(t *testing.T) {
	dir := folder(t, map[string]string{
		"tools.yaml": github + `
  newrelic:
    hosts: [api.newrelic.com]
    header: Api-Key
    secrets: {default: op://Gateway/newrelic/key}
`,
		"callers/gleb.yaml":        "callers:\n  gleb: {kind: human, grants: {github/you: free}}\n",
		"callers/deep/coding.yaml": "callers:\n  coding: {kind: agent, session_ttl: 12h, grants: {github/agent: free}}\n",
		"callers/ops.yaml":         "callers:\n  ops: {kind: human, grants: {github/you: free, github/agent: free}}\n",
		"callers/triage.yaml":      "callers:\n  triage: {kind: agent, proof: approval}\n",
		"notes.txt":                "not yaml, not read",
	})
	p, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	tool, ok := p.ToolFor("uploads.github.com")
	if !ok || tool.Name != "github" || tool.Token.Place.Name != "Authorization" || tool.File != filepath.Join(dir, "tools.yaml") {
		t.Fatalf("got %+v %v", tool, ok)
	}
	if tool, _ := p.ToolFor("api.newrelic.com"); tool.Token.Place.Name != "Api-Key" {
		t.Fatalf("header %q", tool.Token.Place.Name)
	}
	if _, ok := p.ToolFor("example.com"); ok || len(p.Hosts()) != 3 {
		t.Fatalf("hosts %v", p.Hosts())
	}
	gleb, _ := p.Caller("gleb")
	coding, _ := p.Caller("coding")
	triage, _ := p.Caller("triage")
	if gleb.Kind != Human || gleb.Proof != ProofNone || gleb.SessionTTL != 0 ||
		coding.Kind != Agent || coding.SessionTTL != 12*time.Hour ||
		triage.Proof != ProofApproval || triage.SessionTTL != DefaultSessionTTL ||
		coding.File != filepath.Join(dir, "callers", "deep", "coding.yaml") {
		t.Fatalf("callers %+v %+v %+v", gleb, coding, triage)
	}
	if id, refusal := coding.Secret("github", ""); refusal != "" || id.String() != "github/agent" {
		t.Fatalf("secret %v %q", id, refusal)
	}
	if _, refusal := coding.Secret("newrelic", ""); refusal != NoGrant {
		t.Fatalf("refusal %q for a tool that was not granted", refusal)
	}
	if _, ok := p.Caller("nobody"); ok {
		t.Fatal("unknown caller found")
	}
}

func TestAGrantOfSeveralSecretsNeedsAPick(t *testing.T) {
	p, err := Load(folder(t, map[string]string{
		"a.yaml": github + "callers:\n  ops: {kind: human, grants: {github/you: free, github/agent: free}}\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	ops, _ := p.Caller("ops")
	for pick, want := range map[string]struct {
		id      string
		refusal Refusal
	}{
		"":      {"", PickRequired},
		"you":   {"github/you", ""},
		"agent": {"github/agent", ""},
		"spare": {"", PickNotGranted},
	} {
		id, refusal := ops.Secret("github", pick)
		if refusal != want.refusal || (want.id != "" && id.String() != want.id) {
			t.Errorf("pick %q: %v %q", pick, id, refusal)
		}
	}
	if got := p.GrantedLocations(); len(got) != 2 {
		t.Fatalf("granted %v", got)
	}
}

func TestGrantedReferencesHoldOnlySecretsThatAGrantNames(t *testing.T) {
	p, err := Load(folder(t, map[string]string{
		"a.yaml": github + "callers:\n  gleb: {kind: human, grants: {github/you: free}}\n  coding: {kind: agent, grants: {github/agent: free}}\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := map[SecretID]secrets.Location{
		{Tool: "github", Name: "you"}:   {Reference: "op://Gateway/github-you/token"},
		{Tool: "github", Name: "agent"}: {Reference: "op://Gateway/github-agent/token"},
	}
	got := p.GrantedLocations()
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for id, ref := range want {
		if got[id] != ref {
			t.Fatalf("got %v", got)
		}
	}
}

func TestLoadRejects(t *testing.T) {
	cases := map[string]map[string]string{
		"duplicate host":       {"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: op://a/b/c}}\n b: {hosts: [x.com], header: Authorization, secrets: {s: op://a/b/c}}\n"},
		"uppercase host":       {"a.yaml": "tools:\n a: {hosts: [X.com], header: Authorization, secrets: {s: op://a/b/c}}\n"},
		"host with port":       {"a.yaml": "tools:\n a: {hosts: ['x.com:443'], header: Authorization, secrets: {s: op://a/b/c}}\n"},
		"plain secret":         {"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: hunter2}}\n"},
		"no secrets":           {"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization}\n"},
		"old single secret":    {"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secret: op://a/b/c}\n"},
		"bad header":           {"a.yaml": "tools:\n a: {hosts: [x.com], secrets: {s: op://a/b/c}, header: 'Bad Header'}\n"},
		"no header":            {"a.yaml": "tools:\n a: {hosts: [x.com], secrets: {s: op://a/b/c}}\n"},
		"no files":             {"a.txt": "tools: {}"},
		"unknown key":          {"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: op://a/b/c}, extra: 1}\n"},
		"title of two lines":   {"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: {reference: op://a/b/c, title: \"x\\ny\"}}}\n"},
		"title turned around":  {"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: {reference: op://a/b/c, title: \"x\\u202Ey\"}}}\n"},
		"long title":           {"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: {reference: op://a/b/c, title: " + strings.Repeat("x", 61) + "}}}\n"},
		"bad kind":             {"a.yaml": github + "callers:\n c: {kind: robot}\n"},
		"no kind":              {"a.yaml": github + "callers:\n c: {}\n"},
		"ttl on a human":       {"a.yaml": github + "callers:\n c: {kind: human, session_ttl: 1h}\n"},
		"bad ttl":              {"a.yaml": github + "callers:\n c: {kind: agent, session_ttl: soon}\n"},
		"bad proof":            {"a.yaml": github + "callers:\n c: {kind: agent, proof: password}\n"},
		"grant unknown tool":   {"a.yaml": github + "callers:\n c: {kind: agent, grants: {todoist/default: free}}\n"},
		"grant unknown secret": {"a.yaml": github + "callers:\n c: {kind: agent, grants: {github/root: free}}\n"},
		"unknown in a list":    {"a.yaml": github + "callers:\n c: {kind: agent, grants: {github/you: free, github/root: free}}\n"},
		"grant with no rule":   {"a.yaml": github + "callers:\n c: {kind: agent, grants: {github/you: }}\n"},
		"secret twice":         {"a.yaml": github + "callers:\n c: {kind: agent, grants: {github/you: free, github/you: free}}\n"},
		"slash in name":        {"a.yaml": "tools:\n 'a/b': {hosts: [x.com], header: Authorization, secrets: {s: op://a/b/c}}\n"},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(folder(t, files)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestDuplicatesNameBothFiles(t *testing.T) {
	cases := map[string]map[string]string{
		"caller": {
			"one.yaml": github + "callers:\n  c: {kind: human}\n",
			"two.yaml": "callers:\n  c: {kind: agent}\n",
		},
		"tool": {
			"one.yaml": github,
			"two.yaml": "tools:\n  github: {hosts: [other.com], header: Authorization, secrets: {s: op://a/b/c}}\n",
		},
		"host": {
			"one.yaml": github,
			"two.yaml": "tools:\n  other: {hosts: [api.github.com], header: Authorization, secrets: {s: op://a/b/c}}\n",
		},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			dir := folder(t, files)
			_, err := Load(dir)
			if err == nil || !strings.Contains(err.Error(), filepath.Join(dir, "one.yaml")) || !strings.Contains(err.Error(), filepath.Join(dir, "two.yaml")) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestErrorNamesTheFile(t *testing.T) {
	dir := folder(t, map[string]string{"x/bad.yaml": github + "callers:\n c: {kind: robot}\n"})
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), filepath.Join(dir, "x", "bad.yaml")) {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadErrorNamesNoSecret(t *testing.T) {
	_, err := Load(folder(t, map[string]string{"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: hunter2}}\n"}))
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error leaks the value: %v", err)
	}
}

func TestTokenTTL(t *testing.T) {
	agent := Caller{Name: "coding", Kind: Agent, SessionTTL: 12 * time.Hour, Proof: ProofNone}
	human := Caller{Name: "gleb", Kind: Human, Proof: ProofNone}
	for name, tc := range map[string]struct {
		c    Caller
		ask  time.Duration
		want time.Duration
		fail bool
	}{
		"agent default":      {agent, 0, 12 * time.Hour, false},
		"agent shorter":      {agent, time.Hour, time.Hour, false},
		"agent longer":       {agent, 13 * time.Hour, 0, true},
		"human default":      {human, 0, 30 * 24 * time.Hour, false},
		"human with ttl":     {human, time.Hour, time.Hour, false},
		"approval is closed": {Caller{Name: "x", Kind: Agent, SessionTTL: time.Hour, Proof: ProofApproval}, 0, 0, true},
	} {
		got, err := tc.c.TokenTTL(tc.ask)
		if (err != nil) != tc.fail || got != tc.want {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}

func TestToolWithNoHeaderNamesToolAndFile(t *testing.T) {
	dir := folder(t, map[string]string{"x/tools.yaml": "tools:\n github: {hosts: [x.com], secrets: {s: op://a/b/c}}\n"})
	file := filepath.Join(dir, "x", "tools.yaml")
	_, err := Load(dir)
	want := "tool github (" + file + "): header: or token: is required, for example header: Authorization"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %s", err, want)
	}
}

func TestEachSecretReadsFromItsDeclaredSource(t *testing.T) {
	const two = "sources:\n  personal: {kind: 1password, read_by: gateway, account: my.1password.com}\n  work: {kind: 1password, read_by: gateway, account: work.1password.eu}\n"
	const pagerduty = `
tools:
  pagerduty:
    hosts: [api.pagerduty.com]
    header: Authorization
    secrets:
      account: {source: work, reference: op://Backend/pd/password}
      user: %s
`
	personal := secrets.Source{Name: "personal", Kind: "1password", Account: "my.1password.com", ReadBy: secrets.ByGateway}
	work := secrets.Source{Name: "work", Kind: "1password", Account: "work.1password.eu", ReadBy: secrets.ByGateway}
	for name, c := range map[string]struct {
		files   map[string]string
		want    map[string]secrets.Source // secret of pagerduty -> its source
		wantErr string
	}{
		"no source: op's default account": {
			files: map[string]string{"t.yaml": strings.Replace(strings.Replace(pagerduty, "{source: work, reference: op://Backend/pd/password}", "op://Backend/pd/password", 1), "%s", "op://TDS/pd/user", 1)},
			want:  map[string]secrets.Source{"account": {}, "user": {}},
		},
		"one source: a secret that names none reads from it": {
			files: map[string]string{
				"sources.yaml": "sources:\n  work: {kind: 1password, read_by: gateway, account: work.1password.eu}\n",
				"t.yaml":       strings.Replace(pagerduty, "%s", "op://Backend/pd/user", 1),
			},
			want: map[string]secrets.Source{"account": work, "user": work},
		},
		"two sources: each secret names its own": {
			files: map[string]string{"sources.yaml": two, "t.yaml": strings.Replace(pagerduty, "%s", "{source: personal, reference: op://TDS/pd/user}", 1)},
			want:  map[string]secrets.Source{"account": work, "user": personal},
		},
		"two sources: a secret that names none": {
			files:   map[string]string{"sources.yaml": two, "t.yaml": strings.Replace(pagerduty, "%s", "op://TDS/pd/user", 1)},
			wantErr: "secret user names no source, and the policy declares 2 (personal, work); write {source: <name>, reference: op://TDS/pd/user}",
		},
		"an unknown source": {
			files:   map[string]string{"t.yaml": strings.Replace(pagerduty, "%s", "op://TDS/pd/user", 1)},
			wantErr: "secret account names unknown source work",
		},
		"a source in two files": {
			files:   map[string]string{"a.yaml": two, "b.yaml": two + strings.Replace(pagerduty, "%s", "{source: work, reference: op://x/y/z}", 1)},
			wantErr: "is in",
		},
		"a kind that is not 1password": {
			files:   map[string]string{"t.yaml": "sources:\n  aws: {kind: aws, account: x}\n" + strings.Replace(pagerduty, "%s", "op://x/y/z", 1)},
			wantErr: "source aws: kind must be one of 1password",
		},
		"no account": {
			files:   map[string]string{"t.yaml": "sources:\n  work: {kind: 1password, read_by: gateway}\n" + strings.Replace(pagerduty, "%s", "op://x/y/z", 1)},
			wantErr: "source work: account: is required",
		},
	} {
		p, err := Load(folder(t, c.files))
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: err = %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		tool, _ := p.ToolFor("api.pagerduty.com")
		for secret, src := range c.want {
			if got := tool.Secrets[secret].Source; got != src {
				t.Errorf("%s: secret %s reads from %+v, want %+v", name, secret, got, src)
			}
		}
	}
}

func TestGatewayProofs(t *testing.T) {
	cases := []struct {
		name    string
		gateway string
		want    []ProofKind
		file    bool
	}{
		{"absent", "", []ProofKind{Passkey}, false},
		{"passkey", "gateway: {proofs: [passkey]}\n", []ProofKind{Passkey}, true},
		{"passkey and the old word touch_id", "gateway: {proofs: [touch_id, passkey]}\n", []ProofKind{Passkey}, true},
		{"only the old word touch_id", "gateway: {proofs: [touch_id]}\n", []ProofKind{Passkey}, true},
		{"only a notice hub", "gateway: {notices_to: hetzner-workbench}\n", []ProofKind{Passkey}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := LoadFiles(map[string][]byte{"g.yaml": []byte(c.gateway + github)})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(p.Gateway.Proofs, c.want) || (p.Gateway.File != "") != c.file {
				t.Fatalf("%+v", p.Gateway)
			}
		})
	}
}

func TestGatewayRejects(t *testing.T) {
	for name, gateway := range map[string]string{
		"empty list":            "gateway: {proofs: []}\n",
		"no proofs key":         "gateway: {}\n",
		"unknown kind":          "gateway: {proofs: [face_id]}\n",
		"duplicate":             "gateway: {proofs: [passkey, passkey]}\n",
		"empty list with a hub": "gateway: {proofs: [], notices_to: hetzner-workbench}\n",
		"a hub with a bad name": "gateway: {notices_to: https://example.com}\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadFiles(map[string][]byte{"g.yaml": []byte(gateway + github)}); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestTheSudoPasswordIsNotAProof(t *testing.T) {
	for name, gateway := range map[string]string{
		"gateway": "gateway: {proofs: [passkey, sudo_password]}\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadFiles(map[string][]byte{"g.yaml": []byte(gateway + github)})
			if err == nil || !strings.Contains(err.Error(), "proof must be passkey, got \"sudo_password\"") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestGatewayInTwoFilesNamesBoth(t *testing.T) {
	_, err := LoadFiles(map[string][]byte{
		"a.yaml": []byte("gateway: {proofs: [passkey]}\n" + github),
		"b.yaml": []byte("gateway: {proofs: [touch_id]}\n"),
	})
	if err == nil || !strings.Contains(err.Error(), "a.yaml") || !strings.Contains(err.Error(), "b.yaml") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadFilesReadsOnlyYamlAndMatchesLoad(t *testing.T) {
	files := map[string]string{"tools.yaml": github, "callers/gleb.yaml": "callers:\n  gleb: {kind: human, grants: {github/you: free}}\n", "notes.txt": "not yaml"}
	fromDir, err := Load(folder(t, files))
	if err != nil {
		t.Fatal(err)
	}
	mem := map[string][]byte{}
	for name, body := range files {
		mem[name] = []byte(body)
	}
	fromMem, err := LoadFiles(mem)
	if err != nil {
		t.Fatal(err)
	}
	if !Equal(fromDir, fromMem) {
		t.Fatalf("Load and LoadFiles differ:\n%+v\n%+v", fromDir, fromMem)
	}
}

func TestReadByIsRequiredInAStagedPolicyAndGatewayInAnApprovedOne(t *testing.T) {
	const tool = "tools:\n  a: {hosts: [x.com], header: Authorization, secrets: {s: op://a/b/c}}\n"
	files := func(source string) map[string][]byte {
		return map[string][]byte{"p.yaml": []byte("sources:\n  work: {kind: 1password, account: w.1password.eu" + source + "}\n" + tool)}
	}
	if _, err := LoadFiles(files("")); err == nil || !strings.Contains(err.Error(), "source work: read_by: must be owner or gateway") {
		t.Errorf("a staged source with no read_by: err = %v", err)
	}
	if _, err := LoadFiles(files(", read_by: me")); err == nil {
		t.Error("a staged source with read_by: me was accepted")
	}
	p, err := LoadApprovedFiles(files(""))
	if err != nil || p.Sources[0].ReadBy != secrets.ByGateway {
		t.Fatalf("an approved source with no read_by: %+v, %v", p.Sources, err)
	}
	if p, err = LoadApprovedFiles(files(", read_by: owner")); err != nil || p.Sources[0].ReadBy != secrets.ByOwner {
		t.Fatalf("an approved source with read_by: owner: %+v, %v", p.Sources, err)
	}
	if _, err := LoadApprovedFiles(files(", read_by: me")); err == nil {
		t.Error("an approved source with read_by: me was accepted")
	}
}

func TestAnApprovedPolicyWithNoReadByEqualsTheStagedOneThatNamesGateway(t *testing.T) {
	const tool = "tools:\n  a: {hosts: [x.com], header: Authorization, secrets: {s: op://a/b/c}}\n"
	old, err := LoadApprovedFiles(map[string][]byte{"p.yaml": []byte("sources:\n  work: {kind: 1password, account: w.1password.eu}\n" + tool)})
	if err != nil {
		t.Fatal(err)
	}
	next := parse(t, "sources:\n  work: {kind: 1password, account: w.1password.eu, read_by: gateway}\n"+tool)
	if d := changes(t, old, next); len(d) != 0 || !Equal(old, next) {
		t.Errorf("diff = %q", d)
	}
}

const markedPolicy = `tools:
  openai:
    hosts: [api.openai.com]
    header: Authorization
    secrets: {work: op://a/b/c, spare: op://a/b/d, once: op://a/b/e, task: op://a/b/f, job: op://a/b/g}
callers:
  coding:
    kind: agent
    grants: {openai/work: 15m, openai/spare: session, openai/once: command, openai/task: reason 30m, openai/job: reason}
`

// approvalsOf is the mark of each grant of c that has one.
func approvalsOf(c Caller) map[SecretID]Approval {
	out := map[SecretID]Approval{}
	for id, g := range c.Grants {
		if g.Approval.Needed() {
			out[id] = g.Approval
		}
	}
	return out
}

func TestApprovalsOnUseLoadAndRoundTrip(t *testing.T) {
	p, err := LoadFiles(map[string][]byte{"p.yaml": []byte(markedPolicy)})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := p.Caller("coding")
	want := map[SecretID]Approval{
		{Tool: "openai", Name: "work"}:  ApprovalFor(15 * time.Minute),
		{Tool: "openai", Name: "spare"}: ApprovalSession,
		{Tool: "openai", Name: "once"}:  ApprovalCommand,
		{Tool: "openai", Name: "task"}:  ApprovalForReason(30 * time.Minute),
		{Tool: "openai", Name: "job"}:   ApprovalForReason(0),
	}
	if !reflect.DeepEqual(approvalsOf(c), want) {
		t.Fatalf("approvals = %v", approvalsOf(c))
	}
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	back, err := LoadFiles(files)
	if err != nil || !Equal(back, p) {
		t.Fatalf("round trip: %v\n%+v\n%+v", err, back, p)
	}
	// The control socket shows the policy as JSON.
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var viaJSON Policy
	if err := json.Unmarshal(data, &viaJSON); err != nil || !Equal(viaJSON, p) {
		t.Fatalf("json round trip: %v", err)
	}
}

func TestApprovalsOnUseRejects(t *testing.T) {
	for name, c := range map[string]struct{ edit, want string }{
		"unknown secret": {"openai/other: 15m", "tool openai has no secret other"},
		"not a secret":   {"work: 15m", "is not a secret"},
		"no duration":    {"openai/work: soon", "must be command, reason, reason with a positive duration"},
		"zero":           {"openai/work: 0s", "must be command, reason, reason with a positive duration"},
		"negative":       {"openai/work: -5m", "must be command, reason, reason with a positive duration"},
		"unknown tool":   {"nobody/work: 5m", "grant to unknown tool nobody"},
		"reason zero":    {"openai/work: reason 0s", "must be command, reason, reason with a positive duration"},
		"reason word":    {"openai/work: reason soon", "must be command, reason, reason with a positive duration"},
	} {
		doc := strings.Replace(markedPolicy, "openai/work: 15m, openai/spare: session", c.edit, 1)
		if _, err := LoadFiles(map[string][]byte{"p.yaml": []byte(doc)}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

func TestAnApprovedPolicyOfAnOlderVersionHasNoApprovalsAndStagingThemTakesEffectAtOnce(t *testing.T) {
	older := strings.Replace(markedPolicy, "{openai/work: 15m, openai/spare: session, openai/once: command, openai/task: reason 30m, openai/job: reason}", "{openai: [work, spare, once, task, job]}", 1)
	old, err := LoadApprovedFiles(map[string][]byte{"p.yaml": []byte(older)})
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := old.Caller("coding"); len(approvalsOf(c)) != 0 {
		t.Fatalf("an older policy has approvals: %v", approvalsOf(c))
	}
	next := parse(t, markedPolicy)
	if d := waits(t, old, next); len(d) != 0 || len(applied(t, old, next)) == 0 {
		t.Fatalf("marking grants must only take rights away:\n%s", strings.Join(d, "\n"))
	}
	if !Equal(Meet(old, next), next) {
		t.Fatal("marking grants does not apply at once")
	}
}

func TestAnAWSToolLoadsWithItsKeyAndDefaultDuration(t *testing.T) {
	p, err := LoadFiles(map[string][]byte{"a.yaml": []byte(`tools:
  aws:
    kind: aws
    secrets:
      tds:
        source: personal
        reference: op://TDS/aws/secret_access_key
        access_key_id: AKIAEXAMPLEKEYID0001
        role_arn: arn:aws:iam::123456789012:role/agent
      short:
        source: personal
        reference: op://TDS/aws/other
        access_key_id: ASIAEXAMPLEKEYID0001
        role_arn: arn:aws:iam::123456789012:role/path/agent
        duration: 15m
      user:
        source: personal
        reference: op://TDS/aws/user
        access_key_id: AKIAEXAMPLEKEYID0003
sources:
  personal: {kind: 1password, read_by: owner, account: my.1password.com}
callers:
  gleb: {kind: human, grants: {aws/tds: free}}
`)})
	if err != nil {
		t.Fatal(err)
	}
	tool := p.Tools[0]
	if tool.Kind != ToolAWS || len(tool.Hosts) != 0 || !tool.Token.IsZero() {
		t.Fatalf("%+v", tool)
	}
	want := map[string]AWSKey{
		"tds":   {AccessKeyID: "AKIAEXAMPLEKEYID0001", RoleARN: "arn:aws:iam::123456789012:role/agent", Duration: time.Hour},
		"short": {AccessKeyID: "ASIAEXAMPLEKEYID0001", RoleARN: "arn:aws:iam::123456789012:role/path/agent", Duration: 15 * time.Minute},
		"user":  {AccessKeyID: "AKIAEXAMPLEKEYID0003", Duration: time.Hour},
	}
	if !reflect.DeepEqual(tool.AWS, want) {
		t.Fatalf("got %+v", tool.AWS)
	}
	if tool.AWS["tds"].Call() != "AssumeRole" || tool.AWS["user"].Call() != "GetSessionToken" {
		t.Fatalf("calls %s, %s", tool.AWS["tds"].Call(), tool.AWS["user"].Call())
	}
	if got := p.GrantedLocations(); got[SecretID{Tool: "aws", Name: "tds"}].Reference != "op://TDS/aws/secret_access_key" {
		t.Fatalf("granted %v", got)
	}
	if len(p.Hosts()) != 0 {
		t.Fatalf("hosts %v", p.Hosts())
	}
}

func TestAnAWSToolRejectsEachBadField(t *testing.T) {
	const good = "access_key_id: AKIAEXAMPLEKEYID0001, role_arn: 'arn:aws:iam::123456789012:role/agent'"
	tool := func(fields string) map[string]string {
		return map[string]string{"a.yaml": "tools:\n aws:\n  kind: aws\n  secrets: {tds: {reference: op://a/b/c" + fields + "}}\n"}
	}
	cases := map[string]struct {
		files map[string]string
		want  string
	}{
		"no access key ID":      {tool(", role_arn: 'arn:aws:iam::123456789012:role/agent'"), "access_key_id"},
		"lower-case key ID":     {tool(", access_key_id: akiaexamplekeyid0001, role_arn: 'arn:aws:iam::123456789012:role/agent'"), "access_key_id"},
		"role is a user":        {tool(", access_key_id: AKIAEXAMPLEKEYID0001, role_arn: 'arn:aws:iam::123456789012:user/gleb'"), "role_arn"},
		"short account":         {tool(", access_key_id: AKIAEXAMPLEKEYID0001, role_arn: 'arn:aws:iam::1234:role/agent'"), "role_arn"},
		"duration too short":    {tool(", " + good + ", duration: 10m"), "duration"},
		"duration too long":     {tool(", " + good + ", duration: 13h"), "duration"},
		"duration not a time":   {tool(", " + good + ", duration: soon"), "duration"},
		"hosts":                 {map[string]string{"a.yaml": "tools:\n aws: {kind: aws, hosts: [sts.amazonaws.com], secrets: {tds: {reference: op://a/b/c, " + good + "}}}\n"}, "hosts"},
		"header":                {map[string]string{"a.yaml": "tools:\n aws: {kind: aws, header: Authorization, secrets: {tds: {reference: op://a/b/c, " + good + "}}}\n"}, "header"},
		"no secrets":            {map[string]string{"a.yaml": "tools:\n aws: {kind: aws}\n"}, "no secrets"},
		"unknown kind":          {map[string]string{"a.yaml": "tools:\n a: {kind: ftp, hosts: [x.com], header: Authorization, secrets: {s: op://a/b/c}}\n"}, "http, aws"},
		"aws field on http":     {map[string]string{"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: {reference: op://a/b/c, role_arn: 'arn:aws:iam::123456789012:role/agent'}}}\n"}, "role_arn is for tools of kind aws"},
		"duration on http":      {map[string]string{"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: {reference: op://a/b/c, duration: 1h}}}\n"}, "duration is for tools of kind aws"},
		"explicit http no host": {map[string]string{"a.yaml": "tools:\n a: {kind: http, header: Authorization, secrets: {s: op://a/b/c}}\n"}, "no hosts"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(folder(t, c.files))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want an error with %q, got %v", c.want, err)
			}
		})
	}
}

func TestAnExplicitHTTPKindIsTheDefaultKind(t *testing.T) {
	p, err := LoadFiles(map[string][]byte{"a.yaml": []byte("tools:\n a: {kind: http, hosts: [x.com], header: Authorization, secrets: {s: op://a/b/c}}\n")})
	if err != nil || p.Tools[0].Kind != ToolHTTP {
		t.Fatalf("%v %+v", err, p.Tools)
	}
	files, _ := Files(p)
	if strings.Contains(string(files["a.yaml"]), "kind") {
		t.Fatalf("an http tool is written with no kind:\n%s", files["a.yaml"])
	}
}

const awsAgentPolicy = `tools:
  aws:
    kind: aws
    secrets:
      tds: {reference: op://TDS/aws/key, access_key_id: AKIAEXAMPLEKEYID0001}
      agent:
        reference: op://TDS/aws/key
        access_key_id: AKIAEXAMPLEKEYID0001
        session_policy:
          - Effect: Allow
            Action: s3:GetObject
            Resource: arn:aws:s3:::state/github/*
          - Resource: arn:aws:s3:::state
            Condition: {StringLike: {s3:prefix: [github/*]}, DateLessThan: {aws:CurrentTime: 2027-01-01T00:00:00Z}}
            Action: [s3:ListBucket]
            Effect: Allow
      admin:
        reference: op://TDS/aws/key
        access_key_id: AKIAEXAMPLEKEYID0001
        role_arn: arn:aws:iam::123456789012:role/admin
        session_policy: [{Effect: Deny, NotAction: "s3:*", NotResource: ["arn:aws:s3:::a", "arn:aws:s3:::b"]}]
callers:
  gleb: {kind: human, grants: {aws/tds: free, aws/agent: free, aws/admin: free}}
  coding: {kind: agent, grants: {aws/agent: free, aws/admin: free}}
`

func TestASessionPolicyIsKeptAsCompactJSONAndPicksTheSTSCall(t *testing.T) {
	p, err := LoadFiles(map[string][]byte{"a.yaml": []byte(awsAgentPolicy)})
	if err != nil {
		t.Fatal(err)
	}
	keys := p.Tools[0].AWS
	want := `{"Version":"2012-10-17","Statement":[` +
		`{"Action":"s3:GetObject","Effect":"Allow","Resource":"arn:aws:s3:::state/github/*"},` +
		`{"Action":["s3:ListBucket"],"Condition":{"DateLessThan":{"aws:CurrentTime":"2027-01-01T00:00:00Z"},"StringLike":{"s3:prefix":["github/*"]}},"Effect":"Allow","Resource":"arn:aws:s3:::state"}]}`
	if keys["agent"].SessionPolicy != want {
		t.Fatalf("got  %s\nwant %s", keys["agent"].SessionPolicy, want)
	}
	if keys["admin"].SessionPolicy != `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","NotAction":"s3:*","NotResource":["arn:aws:s3:::a","arn:aws:s3:::b"]}]}` {
		t.Fatalf("admin %s", keys["admin"].SessionPolicy)
	}
	for name, call := range map[string]string{"tds": "GetSessionToken", "agent": "GetFederationToken", "admin": "AssumeRole"} {
		if got := keys[name].Call(); got != call {
			t.Errorf("%s calls %s, want %s", name, got, call)
		}
	}
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := LoadFiles(files); err != nil || !Equal(back, p) {
		t.Fatalf("written and read back: %v\n%s", err, files["a.yaml"])
	}
}

func TestASessionPolicyRejectsEachBadStatement(t *testing.T) {
	secret := func(policy string) map[string]string {
		return map[string]string{"a.yaml": "tools:\n aws:\n  kind: aws\n  secrets:\n   tds: {reference: op://a/b/c, access_key_id: AKIAEXAMPLEKEYID0001, session_policy: " + policy + "}\n"}
	}
	long := "[" + strings.Repeat(`{Effect: Allow, Action: s3:GetObject, Resource: "arn:aws:s3:::bucket/a/long/path/*"},`, 30) + "]"
	cases := map[string]struct {
		files map[string]string
		want  string
	}{
		"empty":           {secret("[]"), "session_policy: is empty"},
		"not a list":      {secret("{Effect: Allow}"), "must be a list of IAM statements"},
		"not a map":       {secret("[s3:GetObject]"), "statement 1: must be a map"},
		"no effect":       {secret("[{Action: s3:GetObject, Resource: '*'}]"), "Effect must be Allow or Deny"},
		"bad effect":      {secret("[{Effect: allow, Action: s3:GetObject, Resource: '*'}]"), "Effect must be Allow or Deny"},
		"principal":       {secret("[{Effect: Allow, Principal: '*', Action: s3:GetObject, Resource: '*'}]"), `key "Principal" is not one of`},
		"no action":       {secret("[{Effect: Allow, Resource: '*'}]"), "must have one of Action and NotAction"},
		"two actions":     {secret("[{Effect: Allow, Action: a, NotAction: b, Resource: '*'}]"), "must have one of Action and NotAction"},
		"no resource":     {secret("[{Effect: Allow, Action: s3:GetObject}]"), "must have one of Resource and NotResource"},
		"empty actions":   {secret("[{Effect: Allow, Action: [], Resource: '*'}]"), "Action must be a text or a list of texts"},
		"number resource": {secret("[{Effect: Allow, Action: a, Resource: 3}]"), "Resource must be a text"},
		"condition list":  {secret("[{Effect: Allow, Action: a, Resource: '*', Condition: [x]}]"), "Condition must be a map"},
		"bad sid":         {secret("[{Sid: read state, Effect: Allow, Action: a, Resource: '*'}]"), "Sid must be letters and digits"},
		"second bad":      {secret("[{Effect: Allow, Action: a, Resource: '*'}, {Effect: Allow}]"), "statement 2:"},
		"too long":        {secret(long), "characters as JSON, and STS takes at most 2048"},
		"not a number":    {secret("[{Effect: Allow, Action: a, Resource: '*', Condition: {NumericLessThan: {n: .nan}}}]"), "is not a number that JSON can hold"},
		"on an http tool": {map[string]string{"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: {reference: op://a/b/c, session_policy: [{Effect: Allow}]}}}\n"}, "session_policy is for tools of kind aws"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(folder(t, c.files))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want an error with %q, got %v", c.want, err)
			}
			if err != nil && name != "on an http tool" && !strings.Contains(err.Error(), "tool aws: secret tds: session_policy") {
				t.Fatalf("the error does not name the tool and the secret: %v", err)
			}
		})
	}
}

func TestAnAgentGetsAWSSecretsOnlyWithASessionPolicyOrAnApproval(t *testing.T) {
	const want = "caller coding: grant aws/tds: a caller of kind agent may use an aws secret only with a session_policy or an approval on use"
	for _, grant := range []string{"aws/tds: free", "aws/agent: free, aws/tds: free"} {
		doc := strings.Replace(awsAgentPolicy, "coding: {kind: agent, grants: {aws/agent: free, aws/admin: free}}", "coding: {kind: agent, grants: {"+grant+"}}", 1)
		_, err := LoadFiles(map[string][]byte{"a.yaml": []byte(doc)})
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "for example aws/tds: 15m") {
			t.Fatalf("grant %s: %v", grant, err)
		}
	}
	withRole := strings.Replace(awsAgentPolicy, "tds: {reference: op://TDS/aws/key, access_key_id: AKIAEXAMPLEKEYID0001}",
		"tds: {reference: op://TDS/aws/key, access_key_id: AKIAEXAMPLEKEYID0001, role_arn: 'arn:aws:iam::123456789012:role/read'}", 1)
	withRole = strings.Replace(withRole, "grants: {aws/agent: free, aws/admin: free}", "grants: {aws/tds: free}", 1)
	if _, err := LoadFiles(map[string][]byte{"a.yaml": []byte(withRole)}); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("an agent grant to a role with no session policy and no approval loads: %v", err)
	}

	if _, err := LoadFiles(map[string][]byte{"a.yaml": []byte(awsAgentPolicy)}); err != nil {
		t.Fatalf("an agent grant to secrets with a session policy and no approval does not load: %v", err)
	}
	for _, mark := range []string{"15m", "session"} {
		approved := strings.Replace(awsAgentPolicy, "coding: {kind: agent, grants: {aws/agent: free, aws/admin: free}}",
			"coding: {kind: agent, grants: {aws/tds: "+mark+"}}", 1)
		if _, err := LoadFiles(map[string][]byte{"a.yaml": []byte(approved)}); err != nil {
			t.Fatalf("an agent grant with approval %s and no session policy does not load: %v", mark, err)
		}
		approvedRole := strings.Replace(withRole, "coding: {kind: agent, grants: {aws/tds: free}}",
			"coding: {kind: agent, grants: {aws/tds: "+mark+"}}", 1)
		if _, err := LoadFiles(map[string][]byte{"a.yaml": []byte(approvedRole)}); err != nil {
			t.Fatalf("an agent grant to a role with approval %s and no session policy does not load: %v", mark, err)
		}
	}
}
