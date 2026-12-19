package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/policy"
)

func runInit(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errOut strings.Builder
	err := run(context.Background(), append([]string{"init"}, args...), &cli{out: &out, errOut: &errOut})
	return out.String(), err
}

func TestInitWritesAStarterPolicyThatLoadsAndNamesTheNextCommand(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USER", "ann")
	t.Setenv("VAKHTER_SOCKET", filepath.Join(t.TempDir(), "none"))
	out, err := runInit(t)
	if err != nil {
		t.Fatal(err)
	}
	dir := defaultPolicyDir()
	p, err := policy.Load(dir)
	if err != nil {
		t.Fatalf("the starter policy does not load: %v", err)
	}
	kinds := map[string]policy.Kind{}
	for _, c := range p.Callers {
		kinds[c.Name] = c.Kind
	}
	if kinds["ann"] != policy.Human || kinds["coding"] != policy.Agent || len(kinds) != 2 {
		t.Errorf("callers %v", kinds)
	}
	if len(p.Sources) != 1 || p.Sources[0].ReadBy != "owner" || len(p.Tools) != 1 {
		t.Errorf("sources %+v, tools %d", p.Sources, len(p.Tools))
	}
	has(t, out, "wrote a starter policy to "+dir, filepath.Join(dir, "tools", "github.yaml"), "  sudo vakhter setup\n")
}

func TestInitNeverWritesIntoAFolderThatHasFiles(t *testing.T) {
	t.Setenv("USER", "ann")
	dir := t.TempDir()
	mine := filepath.Join(dir, "mine.yaml")
	os.WriteFile(mine, []byte("tools: {}\n"), 0o600)
	if _, err := runInit(t, dir); err == nil || !strings.Contains(err.Error(), dir+" has files") {
		t.Fatalf("err %v", err)
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Fatalf("init wrote into the folder: %v", es)
	}
}

func TestInitIntoAnotherFolderWithAGatewayNamesStageAndApprove(t *testing.T) {
	t.Setenv("USER", "ann")
	g := startFakeGateway(t, (&gatewayState{}).answer)
	t.Setenv("VAKHTER_SOCKET", g.socket)
	dir := filepath.Join(t.TempDir(), "my policy")
	out, err := runInit(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	has(t, out, "vakhter policy stage '"+dir+"' && vakhter policy approve")
}

func TestInitRefusesAUserThatCannotNameACaller(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "p")
	for _, user := range []string{"", "a/b", "coding"} {
		t.Setenv("USER", user)
		if _, err := runInit(t, dir); err == nil || !strings.Contains(err.Error(), "USER=NAME vakhter init") {
			t.Errorf("USER %q: %v", user, err)
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("init wrote files for a bad name")
	}
}
