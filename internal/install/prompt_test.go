package install

import (
	"os"
	"path/filepath"
	"testing"
)

func installedWorld(t *testing.T) (*world, *fakeSystem) {
	t.Helper()
	w := newWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	return w, f
}

func TestTheTouchIDProgramOfAnOlderVakhterGoesAway(t *testing.T) {
	w, f := installedWorld(t)
	files := []string{w.layout.PromptBinary, w.layout.PromptPlist, filepath.Join(w.layout.State, "prompt-pin"), filepath.Join(w.layout.State, "touchid-key.json")}
	for _, p := range files {
		full := filepath.Join(w.root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.loaded["gui/501/"+promptLabel] = true
	if removed, err := RemovePrompt(f, w.layout); err != nil || !removed {
		t.Fatal(removed, err)
	}
	for _, p := range files {
		if _, err := os.Stat(filepath.Join(w.root, p)); err == nil {
			t.Errorf("%s stays", p)
		}
	}
	if f.loaded["gui/501/"+promptLabel] {
		t.Error("the agent still runs")
	}
	if removed, err := RemovePrompt(f, w.layout); err != nil || removed {
		t.Errorf("a second time: %v %v", removed, err)
	}
}
