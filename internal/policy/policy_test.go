package policy

import (
	"os"
	"path/filepath"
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
		"callers/gleb.yaml":        "callers:\n  gleb: {kind: human, grants: {github: you}}\n",
		"callers/deep/coding.yaml": "callers:\n  coding: {kind: agent, session_ttl: 12h, grants: {github: agent}}\n",
		"callers/ops.yaml":         "callers:\n  ops: {kind: human, grants: {github: [you, agent]}}\n",
		"callers/triage.yaml":      "callers:\n  triage: {kind: agent, proof: approval}\n",
		"notes.txt":                "not yaml, not read",
	})
	p, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	tool, ok := p.ToolFor("uploads.github.com")
	if !ok || tool.Name != "github" || tool.Header != "Authorization" || tool.File != filepath.Join(dir, "tools.yaml") {
		t.Fatalf("got %+v %v", tool, ok)
	}
	if tool, _ := p.ToolFor("api.newrelic.com"); tool.Header != "Api-Key" {
		t.Fatalf("header %q", tool.Header)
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
		"a.yaml": github + "callers:\n  ops: {kind: human, grants: {github: [you, agent]}}\n",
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
	if got := p.GrantedReferences(); len(got) != 2 {
		t.Fatalf("granted %v", got)
	}
}

func TestGrantedReferencesHoldOnlySecretsThatAGrantNames(t *testing.T) {
	p, err := Load(folder(t, map[string]string{
		"a.yaml": github + "callers:\n  gleb: {kind: human, grants: {github: you}}\n  coding: {kind: agent, grants: {github: agent}}\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := map[SecretID]secrets.Reference{
		{Tool: "github", Name: "you"}:   "op://Gateway/github-you/token",
		{Tool: "github", Name: "agent"}: "op://Gateway/github-agent/token",
	}
	got := p.GrantedReferences()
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
		"no tools":             {"a.yaml": "callers:\n c: {kind: human}\n"},
		"no files":             {"a.txt": "tools: {}"},
		"unknown key":          {"a.yaml": "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: op://a/b/c}, extra: 1}\n"},
		"bad kind":             {"a.yaml": github + "callers:\n c: {kind: robot}\n"},
		"no kind":              {"a.yaml": github + "callers:\n c: {}\n"},
		"ttl on a human":       {"a.yaml": github + "callers:\n c: {kind: human, session_ttl: 1h}\n"},
		"bad ttl":              {"a.yaml": github + "callers:\n c: {kind: agent, session_ttl: soon}\n"},
		"bad proof":            {"a.yaml": github + "callers:\n c: {kind: agent, proof: password}\n"},
		"grant unknown tool":   {"a.yaml": github + "callers:\n c: {kind: agent, grants: {todoist: default}}\n"},
		"grant unknown secret": {"a.yaml": github + "callers:\n c: {kind: agent, grants: {github: root}}\n"},
		"unknown in a list":    {"a.yaml": github + "callers:\n c: {kind: agent, grants: {github: [you, root]}}\n"},
		"empty grant list":     {"a.yaml": github + "callers:\n c: {kind: agent, grants: {github: []}}\n"},
		"secret twice":         {"a.yaml": github + "callers:\n c: {kind: agent, grants: {github: [you, you]}}\n"},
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
	want := "tool github (" + file + "): header: is required, for example header: Authorization"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %s", err, want)
	}
}
