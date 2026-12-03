package prompt

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/glebglazov/vakhter/internal/codeid"
)

func TestBuildMakesASignedProgramWithTheHardenedRuntime(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the Swift program")
	}
	if _, err := exec.LookPath("swiftc"); err != nil {
		t.Skip("swiftc is not installed: the prompt program is built on a Mac")
	}
	out := filepath.Join(t.TempDir(), "prompt")
	if err := Build(context.Background(), out, BuildOptions{Socket: "/tmp/s.sock", Test: true}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode()&0o111 == 0 {
		t.Fatalf("no program: %v", err)
	}
	id, err := codeid.Static(out)
	if err != nil || !id.Runtime || id.CDHash == "" {
		t.Fatalf("the program must have a valid signature with the hardened runtime: %+v, %v", id, err)
	}
}

func TestBuildRefusesASocketPathThatCouldChangeTheSource(t *testing.T) {
	for _, socket := range []string{"", "relative.sock", "/tmp/a\"; let x = 1; //", "/tmp/a\\b", "/tmp/a\nb"} {
		if err := Build(context.Background(), filepath.Join(t.TempDir(), "p"), BuildOptions{Socket: socket}); err == nil {
			t.Errorf("accepted %q", socket)
		}
	}
}

// Setup builds the program on every run and replaces the installed one only
// when the code hash differs, so the same source must give the same hash.
func TestTwoBuildsOfTheSameSourceHaveTheSameCodeHash(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the Swift program")
	}
	if _, err := exec.LookPath("swiftc"); err != nil {
		t.Skip("swiftc is not installed: the prompt program is built on a Mac")
	}
	var hashes [2]string
	for i := range hashes {
		out := filepath.Join(t.TempDir(), "prompt")
		if err := Build(context.Background(), out, BuildOptions{Socket: "/tmp/s.sock"}); err != nil {
			t.Fatal(err)
		}
		id, err := codeid.Static(out)
		if err != nil {
			t.Fatal(err)
		}
		hashes[i] = id.CDHash
	}
	if hashes[0] != hashes[1] {
		t.Fatalf("a rebuild changes the hash, so every setup run would re-pin: %v", hashes)
	}
}
