package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/install"
)

// The files of the upgrader. Only root writes them, and the gateway may read
// them, but not old and new.
const (
	settingsFile = "settings.json"
	rosterFile   = "roster.json"
	chainFile    = "releases.json"
	resultFile   = "result.json"
	journalFile  = "running.json"
	lockFile     = "lock"
	oldDir       = "old"
	newDir       = "new"
)

// MacAppFile is the Mac app of the release that is installed now, in the folder of
// the upgrader. Finish finds it there.
const MacAppFile = newDir + "/macapp.zip"

// Settings is what setup knows and no later run can ask: who ran sudo. The
// upgrader never takes it from the gateway.
type Settings struct {
	Install   install.Options `json:"install"` // with no SelfBinary
	TokenFile string          `json:"token_file,omitempty"`
	// Built is the time of the commit that setup installed. A release that is
	// older does not replace it: somebody could bring an old one, with an old
	// fault. Zero after an upgrade, because then the chain says what is newer.
	Built time.Time `json:"built,omitzero"`
}

// phase is how far an install is. It is on the disk before the step that it
// names, so a run after a power loss knows what to end.
type phase string

const (
	keeping    phase = "keeping"    // the gateway stops, and nothing of it has changed
	installing phase = "installing" // old is whole; the new gateway is on trial
	goingBack  phase = "going-back" // the state of old comes back
	stays      phase = "stays"      // the new gateway works
	wentBack   phase = "went-back"  // the old gateway works again
)

// journal is the install that runs. No file: none does.
type journal struct {
	Phase    phase             `json:"phase"`
	Number   uint64            `json:"number"`
	Commit   string            `json:"commit"`
	Releases []approval.Signed `json:"releases"` // the chain when the install ends
	Reason   string            `json:"reason,omitempty"`
}

// Outcome says how the newest release ended on this computer.
type Outcome string

const (
	Installed Outcome = "installed"
	WentBack  Outcome = "went-back" // it did not start, so the old one runs
	Refused   Outcome = "refused"   // it was not tried
)

// Result is what the upgrader tells the gateway, and the gateway the owner.
type Result struct {
	Release uint64  `json:"release,omitempty"` // 0: none yet
	Commit  string  `json:"commit,omitempty"`
	Outcome Outcome `json:"outcome,omitempty"`
	Reason  string  `json:"reason,omitempty"`
	Roster  uint64  `json:"roster"` // the version that the upgrader trusts; 0: none
}

// ReadResult gives what the upgrader in dir said last, and nil when this
// computer has none.
func ReadResult(dir string) (*Result, error) {
	var r Result
	ok, err := read(filepath.Join(dir, resultFile), &r)
	if err != nil || !ok {
		return nil, err
	}
	return &r, nil
}

// OnTrial says whether the gateway may still go back to the state it had. A
// change of the state would then be lost, so the gateway refuses each one.
func OnTrial(dir string) bool {
	var j journal
	ok, err := read(filepath.Join(dir, journalFile), &j)
	return err == nil && ok && (j.Phase == installing || j.Phase == goingBack)
}

// ReadSettings gives ok false when setup did not install the upgrader.
func ReadSettings(dir string) (s Settings, ok bool, err error) {
	ok, err = read(filepath.Join(dir, settingsFile), &s)
	return s, ok, err
}

func read(path string, v any) (ok bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err == nil {
		err = json.Unmarshal(data, v)
	}
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return true, nil
}

func (u Upgrader) path(name string) string { return filepath.Join(u.Dir, name) }

func (u Upgrader) write(name string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return install.WriteRootFile(u.Sys, u.path(name), data, 0o644)
}

func (u Upgrader) remove(name string) error {
	if err := os.Remove(u.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// ErrBusy means that another process holds the lock.
var ErrBusy = errors.New("an upgrade is running on this computer: try again in a few minutes")

// Lock keeps an upgrade and a setup apart: both replace the gateway. It waits a
// few seconds, because a run with nothing to do is short.
func Lock(ctx context.Context, dir string) (unlock func(), err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(5 * time.Second); ; {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			f.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				err = ErrBusy
			}
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
