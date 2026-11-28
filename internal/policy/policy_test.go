package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValid(t *testing.T) {
	p, err := Load(write(t, `
tools:
  github:
    hosts: [api.github.com, uploads.github.com]
    secret: op://Gateway/github/token
  newrelic:
    hosts: [api.newrelic.com]
    secret: op://Gateway/newrelic/key
    header: Api-Key
`))
	if err != nil {
		t.Fatal(err)
	}
	tool, ok := p.ToolFor("uploads.github.com")
	if !ok || tool.Name != "github" || tool.Header != "Authorization" {
		t.Fatalf("got %+v %v", tool, ok)
	}
	if tool, _ := p.ToolFor("api.newrelic.com"); tool.Header != "Api-Key" {
		t.Fatalf("header %q", tool.Header)
	}
	if _, ok := p.ToolFor("example.com"); ok {
		t.Fatal("unknown host matched")
	}
	if len(p.Hosts()) != 3 {
		t.Fatalf("hosts %v", p.Hosts())
	}
}

func TestLoadRejects(t *testing.T) {
	cases := map[string]string{
		"duplicate host": "tools:\n a: {hosts: [x.com], secret: op://a/b/c}\n b: {hosts: [x.com], secret: op://a/b/c}\n",
		"uppercase host": "tools:\n a: {hosts: [X.com], secret: op://a/b/c}\n",
		"host with port": "tools:\n a: {hosts: ['x.com:443'], secret: op://a/b/c}\n",
		"plain secret":   "tools:\n a: {hosts: [x.com], secret: hunter2}\n",
		"bad header":     "tools:\n a: {hosts: [x.com], secret: op://a/b/c, header: 'Bad Header'}\n",
		"no tools":       "tools: {}\n",
		"unknown key":    "tools:\n a: {hosts: [x.com], secret: op://a/b/c, extra: 1}\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(write(t, body)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestLoadErrorNamesNoSecret(t *testing.T) {
	_, err := Load(write(t, "tools:\n a: {hosts: [x.com], secret: hunter2}\n"))
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error leaks the value: %v", err)
	}
}
