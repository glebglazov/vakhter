package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// PromptOptions is what InstallPrompt needs from the CLI.
type PromptOptions struct {
	Owner int // the uid that runs sudo; the LaunchAgent loads in its session
	// Build makes the signed prompt program at the path. It runs as root, and
	// the path is in a folder that only root can write.
	Build func(out string) error
	// CodeHash is the code hash of a signed program file, in hex. It fails for
	// a file that does not match its own signature.
	CodeHash func(path string) (string, error)
}

// PromptReport says what InstallPrompt did.
type PromptReport struct {
	Steps []Step
	// CodeHash is the hash that is pinned now.
	CodeHash string
	// NotRunning is why the program does not run yet, for example because the
	// owner has no graphical session. It starts at the next login.
	NotRunning string
}

func (r *PromptReport) step(name string, already bool) {
	r.Steps = append(r.Steps, Step{name, already})
}

// InstallPrompt builds the Touch ID prompt program, puts it where only root
// can write, pins its code hash for the gateway, and loads its LaunchAgent in
// the owner's session. Each step does nothing when it is done already: the
// program is replaced, and the agent restarted, only when the new build has
// another code hash than the installed one.
func InstallPrompt(sys System, agents PromptAgents, l Layout, o PromptOptions) (PromptReport, error) {
	var rep PromptReport
	if o.Owner <= 0 {
		return rep, errors.New("install: the owner uid is not set; run it with sudo from the owner's account")
	}
	id, ok, err := sys.UserID(User)
	if err != nil {
		return rep, err
	}
	if !ok {
		return rep, fmt.Errorf("the system user %s does not exist: install the gateway first", User)
	}
	// The build goes to a folder that only root can enter, so that no
	// process of the owner can swap the file between the build and the copy.
	work, err := os.MkdirTemp("", "vakhter-build-")
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(work)
	built := filepath.Join(work, "vakhter-prompt")
	if err := o.Build(built); err != nil {
		return rep, fmt.Errorf("build the prompt program: %w", err)
	}
	newHash, err := o.CodeHash(built)
	if err != nil {
		return rep, fmt.Errorf("the built prompt program: %w", err)
	}
	rep.CodeHash = newHash
	binary := l.on(l.PromptBinary)
	haveHash, _ := o.CodeHash(binary)
	changed := haveHash != newHash
	plist, err := renderPromptPlist(l)
	if err != nil {
		return rep, err
	}
	plistChanged := differs(l.on(l.PromptPlist), plist)

	// The running program holds the old code: stop it before anything changes.
	if changed || plistChanged {
		if err := stopAgent(agents, o.Owner, PromptLabel); err != nil {
			return rep, err
		}
	}
	if changed {
		data, err := os.ReadFile(built)
		if err != nil {
			return rep, err
		}
		if err := makeDir(sys, filepath.Dir(binary), 0o755, 0, 0); err != nil {
			return rep, err
		}
		if _, err := writeFile(sys, binary, data, 0o755, 0, 0); err != nil {
			return rep, err
		}
		if got, err := o.CodeHash(binary); err != nil || got != newHash {
			return rep, fmt.Errorf("the installed prompt program does not have the code hash of the build: %v", err)
		}
	}
	rep.step("Touch ID prompt program "+binary, !changed)
	pin := []byte(newHash + "\n")
	pinPath := l.on(filepath.Join(l.State, "prompt-pin"))
	pinChanged, err := writeFile(sys, pinPath, pin, 0o600, id, id)
	if err != nil {
		return rep, err
	}
	rep.step("pinned code hash "+shortHash(newHash), !pinChanged)
	if _, err := writeFile(sys, l.on(l.PromptPlist), plist, 0o644, 0, 0); err != nil {
		return rep, err
	}
	rep.step("Touch ID LaunchAgent", !plistChanged)

	loaded, err := agents.AgentLoaded(o.Owner, PromptLabel)
	if err != nil {
		return rep, err
	}
	if !loaded {
		if err := agents.BootstrapAgent(o.Owner, l.on(l.PromptPlist)); err != nil {
			rep.NotRunning = err.Error()
			return rep, nil
		}
	}
	rep.step("Touch ID prompt program running in your session", loaded)
	return rep, nil
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// stopAgent unloads the LaunchAgent label from the owner's session, when it
// is loaded.
func stopAgent(agents PromptAgents, owner int, label string) error {
	loaded, err := agents.AgentLoaded(owner, label)
	if err != nil || !loaded {
		return err
	}
	return agents.BootoutAgent(owner, label)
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

// uninstallPrompt stops the agent and removes the program, its plist and the
// pin.
func uninstallPrompt(agents PromptAgents, l Layout) error {
	if owner := stateOwner(l); owner > 0 {
		if err := stopAgent(agents, owner, PromptLabel); err != nil {
			return err
		}
	}
	for _, path := range []string{l.PromptPlist, l.PromptBinary, filepath.Join(l.State, "prompt-pin")} {
		if err := os.Remove(l.on(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// PromptFaults says what is wrong with the files of the prompt program, one
// sentence each: a file that is missing, that root does not own, or that
// others may write. The gateway refuses a program in this state. ownerOf reads
// the owner of a path, so tests need not own files as root.
func PromptFaults(l Layout, ownerOf func(path string) (int, error)) ([]string, error) {
	var faults []string
	for _, path := range []string{l.PromptBinary, l.PromptPlist} {
		full := l.on(path)
		fi, err := os.Lstat(full)
		if err != nil {
			faults = append(faults, full+" is missing")
			continue
		}
		if uid, err := ownerOf(full); err != nil {
			return nil, err
		} else if uid != 0 {
			faults = append(faults, fmt.Sprintf("%s belongs to uid %d, not root", full, uid))
		}
		if fi.Mode().Perm()&0o022 != 0 {
			faults = append(faults, fmt.Sprintf("%s has mode %04o: others may write it", full, fi.Mode().Perm()))
		}
	}
	return faults, nil
}
