//go:build linux

package install

import (
	"os"
	"path/filepath"
	"testing"
)

// Only root can give a file away, so this runs in a container:
// docker run --rm -v "$PWD":/src -w /src golang:1.26 go test ./internal/install -run KeptState
func TestAKeptStateGetsItsNewOwnerAndNothingElseDoes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const old, id = 1234, 301 // the users before and after
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	secret := filepath.Join(dir, "secret")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(state, "policy.d"), 0o700))
	must(os.WriteFile(secret, []byte("root"), 0o600))
	must(os.WriteFile(filepath.Join(state, "policy.d", "tools.yaml"), nil, 0o600))
	for _, name := range []string{"policy.d/tools.yaml", "policy.d", "."} {
		must(os.Chown(filepath.Join(state, name), old, old))
	}
	must(os.Symlink(secret, filepath.Join(state, "soft")))
	must(os.Link(secret, filepath.Join(state, "hard")))

	must(giveTree(Linux{}, state, id))

	for name, want := range map[string]int{
		"policy.d": id, "policy.d/tools.yaml": id, "hard": 0, "../secret": 0,
	} {
		fi, err := os.Stat(filepath.Join(state, name))
		must(err)
		if got := ownerOf(fi); got != want {
			t.Errorf("%s belongs to %d, want %d", name, got, want)
		}
	}
}
