package prompt

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/glebglazov/vakhter/internal/codeid"
)

func TestBuildMakesASignedProgramWithTheHardenedRuntime(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the Swift program")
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
