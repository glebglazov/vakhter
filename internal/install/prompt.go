package install

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// promptLabel is the launchd label of the Touch ID prompt program. An older
// vakhter installed it, and the vakhter app on the Mac took its place.
const promptLabel = Label + ".prompt"

// RemovePrompt stops the Touch ID prompt program of an older vakhter and
// removes its files: the LaunchAgent, the program, its pinned code hash and
// its key. It says whether there was anything to remove.
func RemovePrompt(agents OwnerAgents, l Layout) (removed bool, err error) {
	if l.PromptBinary == "" {
		return false, nil
	}
	if owner := stateOwner(l); owner > 0 {
		if err := stopAgent(agents, owner, promptLabel); err != nil {
			return false, err
		}
	}
	for _, path := range []string{l.PromptPlist, l.PromptBinary, filepath.Join(l.State, "prompt-pin"), filepath.Join(l.State, "touchid-key.json")} {
		switch err := os.Remove(l.on(path)); {
		case err == nil:
			removed = true
		case !errors.Is(err, fs.ErrNotExist):
			return removed, err
		}
	}
	return removed, nil
}

// stopAgent unloads the LaunchAgent label from the owner's session, when it
// is loaded.
func stopAgent(agents OwnerAgents, owner int, label string) error {
	return stopJob(label,
		func() (bool, error) { return agents.AgentLoaded(owner, label) },
		func() error { return agents.BootoutAgent(owner, label) })
}

// stateOwner is the uid in the owner file of the state, or 0 when there is
// none: then no LaunchAgent of the owner can run.
func stateOwner(l Layout) int {
	data, err := os.ReadFile(l.on(filepath.Join(l.State, "owner")))
	if err != nil {
		return 0
	}
	owner, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || owner <= 0 {
		return 0
	}
	return owner
}
