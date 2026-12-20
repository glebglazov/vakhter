package install

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

// Options is what the CLI knows when it runs the install.
type Options struct {
	Owner       int    // the uid that runs sudo: SUDO_UID
	OwnerHome   string // where the old policy.d, ca.pem, ca-key.pem and old-ca/ are copied from
	SelfBinary  string // os.Executable()
	ApproveName string // tailnet name for the approval page, may be empty
	ApproveAddr string // tailnet ip:port, may be empty
	// ApproveRPID is the passkey address when it is not ApproveName: a suffix
	// of the name that several gateways share. Empty: the name itself.
	ApproveRPID string
}

// ownerData is the folder in the owner's home that the gateway used before.
func (o Options) ownerData() string {
	return OwnerDataDir(o.OwnerHome)
}

// Step is one part of the install and whether it was already in place.
type Step struct {
	Name    string
	Already bool
}

// Report says what Install checked, in order, and what the person must do
// by hand.
type Report struct {
	Steps []Step
	// OldServe is true when a vakhter serve of the owner holds the proxy port,
	// so the daemon cannot start until it stops.
	OldServe bool
	// BinaryChanged is true when this run put a new binary in place. A
	// LaunchAgent that runs it holds the old one until it starts again.
	BinaryChanged bool
}

func (r *Report) step(name string, already bool) { r.Steps = append(r.Steps, Step{name, already}) }

// Install makes the system user, the root-owned binary, the folders, the first
// copy of the old state and the daemon with its renewal job. Each step does nothing when it
// is already done, so after a failure the same call finishes the work.
func Install(sys System, l Layout, o Options) (Report, error) {
	var rep Report
	if o.Owner <= 0 {
		return rep, errors.New("install: the owner uid is not set; run it with sudo from the owner's account")
	}
	if o.SelfBinary == "" {
		return rep, errors.New("install: no binary to copy")
	}
	id, madeUser, err := ensureUser(sys)
	if err != nil {
		return rep, err
	}
	rep.step("system user "+User, !madeUser)
	binary, err := os.ReadFile(o.SelfBinary)
	if err != nil {
		return rep, fmt.Errorf("install: read the binary: %w", err)
	}
	daemon, err := l.daemonFiles(o)
	if err != nil {
		return rep, fmt.Errorf("install: write the daemon definition: %w", err)
	}
	renewal, err := l.renewalFiles()
	if err != nil {
		return rep, fmt.Errorf("install: write the renewal definition: %w", err)
	}

	// The daemon holds the old binary and definition in memory. Stop it before
	// any of them changes: if a later step fails, the next run sees it unloaded
	// and starts it again. The renewal job loads its binary at each run, so
	// only its own definition makes it stop.
	if differs(l.on(l.Binary), binary) || anyDiffers(l, daemon) {
		if err := stopService(sys, l.Daemon.Name); err != nil {
			return rep, err
		}
	}
	if anyDiffers(l, renewal) {
		if err := stopService(sys, l.Renewal.Name); err != nil {
			return rep, err
		}
	}
	binaryChanged, err := installBinary(sys, l, binary)
	if err != nil {
		return rep, err
	}
	rep.step("binary "+l.Binary, !binaryChanged)
	rep.BinaryChanged = binaryChanged
	dirsDone := !differs(l.on(filepath.Join(l.State, "owner")), []byte(strconv.Itoa(o.Owner)+"\n"))
	if err := makeDirs(sys, l, id, o); err != nil {
		return rep, err
	}
	rep.step("folders and owner", dirsDone)
	copied, err := copyOldState(sys, l, id, o)
	if err != nil {
		return rep, err
	}
	rep.step("your old policy and CA copied", !copied)
	daemonChanged, err := writeUnits(sys, l, daemon)
	if err != nil {
		return rep, err
	}
	rep.step("gateway "+l.Manager.unitNoun(), !daemonChanged)
	renewalChanged, err := writeUnits(sys, l, renewal)
	if err != nil {
		return rep, err
	}
	rep.step("certificate renewal "+l.Manager.unitNoun(), !renewalChanged)
	if rep.OldServe, err = portHeldByOther(sys, l); err != nil {
		return rep, err
	}
	started, err := startService(sys, l.Daemon, l)
	if err != nil {
		return rep, err
	}
	rep.step("gateway running", !started)
	if _, err := startService(sys, l.Renewal, l); err != nil {
		return rep, err
	}
	return rep, nil
}

// Uninstall stops the daemon and removes its definition, the binary and the
// user. Agents is nil when the layout has no prompt program and no owner SSH agent. It keeps state and public files unless purge is set.
func Uninstall(sys System, agents PromptAgents, l Layout, purge bool) error {
	for _, svc := range []Service{l.Daemon, l.Renewal} {
		if err := stopService(sys, svc.Name); err != nil {
			return err
		}
	}
	if l.HasPromptProgram() {
		if err := uninstallPrompt(agents, l); err != nil {
			return err
		}
	}
	if l.HasSSHAgent() {
		if err := uninstallSSHAgent(agents, l); err != nil {
			return err
		}
	}
	for _, path := range append(l.unitPaths(), l.Binary) {
		if err := os.Remove(l.on(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	// The binary's folder holds nothing else. Remove it only when empty.
	_ = os.Remove(l.on(filepath.Dir(l.Binary)))
	if err := os.RemoveAll(l.on(l.SocketDir)); err != nil {
		return err
	}
	if _, ok, err := sys.UserID(User); err != nil {
		return err
	} else if ok {
		if err := sys.DeleteUser(User); err != nil {
			return err
		}
	}
	if !purge {
		return nil
	}
	for _, path := range []string{l.State, l.Public} {
		if err := os.RemoveAll(l.on(path)); err != nil {
			return err
		}
	}
	_ = os.Remove(l.on(filepath.Dir(l.State))) // only when empty
	return nil
}

// ensureUser returns the id of _vakhter, which is both its uid and its gid,
// and whether this call made the user.
func ensureUser(sys System) (id int, made bool, err error) {
	uid, ok, err := sys.UserID(User)
	if err != nil || ok {
		return uid, false, err
	}
	id, err = sys.FreeSystemID()
	if err != nil {
		return 0, false, err
	}
	if err := sys.CreateUser(User, id, id); err != nil {
		return 0, false, err
	}
	return id, true, nil
}

func stopService(sys System, name string) error {
	loaded, err := sys.ServiceLoaded(name)
	if err != nil || !loaded {
		return err
	}
	return sys.UnloadService(name)
}

// portHeldByOther says whether a process that is not the daemon holds the
// proxy port, such as a vakhter serve that runs as the owner.
func portHeldByOther(sys System, l Layout) (bool, error) {
	loaded, err := sys.ServiceLoaded(l.Daemon.Name)
	if err != nil || loaded {
		return false, err
	}
	return sys.PortBusy(ProxyAddr)
}

// startService loads the service when it is not loaded, and says whether it did.
func startService(sys System, svc Service, l Layout) (bool, error) {
	loaded, err := sys.ServiceLoaded(svc.Name)
	if err != nil || loaded {
		return false, err
	}
	return true, sys.LoadService(svc.Name, l.on(svc.File))
}

func installBinary(sys System, l Layout, binary []byte) (changed bool, err error) {
	dir := l.on(filepath.Dir(l.Binary))
	if err := makeDir(sys, dir, 0o755, 0, 0); err != nil {
		return false, err
	}
	return writeFile(sys, l.on(l.Binary), binary, 0o755, 0, 0)
}

// makeDirs makes state and public, owned by _vakhter, and puts the owner's uid
// in state. A state that an earlier uninstall kept may belong to an old uid,
// so the whole tree is chowned.
func makeDirs(sys System, l Layout, id int, o Options) error {
	if err := ensureFolders(sys, l, id); err != nil {
		return err
	}
	// The owner file comes last: a run that has it has done the rest of this
	// step, so Install can report the step as already done.
	owner := []byte(strconv.Itoa(o.Owner) + "\n")
	_, err := writeFile(sys, l.on(filepath.Join(l.State, "owner")), owner, 0o600, id, id)
	return err
}

// RepairFolders gives the state, public and socket folders their owner and
// mode again, for doctor. It never touches the files' contents.
func RepairFolders(sys System, l Layout) error {
	id, ok, err := sys.UserID(User)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("the system user %s does not exist: run sudo vakhter setup", User)
	}
	return ensureFolders(sys, l, id)
}

func ensureFolders(sys System, l Layout, id int) error {
	// The folder above state and public is root's, and others may walk it.
	for _, path := range []string{filepath.Dir(l.State), filepath.Dir(l.Public)} {
		if err := makeDir(sys, l.on(path), 0o755, 0, 0); err != nil {
			return err
		}
	}
	for _, d := range folders(l) {
		if err := makeDir(sys, l.on(d.path), d.mode, id, id); err != nil {
			return err
		}
	}
	for _, path := range []string{l.State, l.Public} {
		if err := chownTree(sys, l.on(path), id, id); err != nil {
			return err
		}
	}
	return nil
}

// RestartDaemon unloads the gateway and loads it again from its definition,
// so it runs the program file on disk now.
func RestartDaemon(sys System, l Layout) error {
	return restart(sys, l, l.Daemon)
}

// RestartRenewal loads the certificate renewal job again, for doctor.
func RestartRenewal(sys System, l Layout) error {
	return restart(sys, l, l.Renewal)
}

func restart(sys System, l Layout, svc Service) error {
	file := l.on(svc.File)
	if _, err := os.Stat(file); err != nil {
		return fmt.Errorf("no %s: run sudo vakhter setup", file)
	}
	if err := stopService(sys, svc.Name); err != nil {
		return err
	}
	_, err := startService(sys, svc, l)
	return err
}

// copyOldState moves the owner's CA and policy into state. It runs only while
// state has no policy.d, and policy.d is made last, so a run that stopped half
// way copies again. tokens.json is never copied.
func copyOldState(sys System, l Layout, id int, o Options) (copied bool, err error) {
	policy := l.on(filepath.Join(l.State, "policy.d"))
	if _, err := os.Stat(policy); err == nil {
		return false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	src := o.ownerData()
	copies := []struct {
		from, to string
		mode     os.FileMode
	}{
		{"ca-key.pem", filepath.Join(l.State, "ca-key.pem"), 0o600},
		{"ca.pem", filepath.Join(l.Public, "ca.pem"), 0o644},
	}
	for _, c := range copies {
		data, err := os.ReadFile(filepath.Join(src, c.from))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if _, err := writeFile(sys, l.on(c.to), data, c.mode, id, id); err != nil {
			return false, err
		}
	}
	for _, name := range []string{"old-ca", "policy.d"} {
		if err := copyTree(sys, filepath.Join(src, name), l.on(filepath.Join(l.State, name)), id); err != nil {
			return false, err
		}
	}
	return true, nil
}

// copyTree copies the regular files of a folder to a new folder that
// then goes to _vakhter. The new folder gets its name by a rename at the end, so it is
// either whole or missing. A missing source gives an empty folder.
func copyTree(sys System, from, to string, id int) error {
	partial := to + ".partial"
	if err := os.RemoveAll(partial); err != nil {
		return err
	}
	if err := os.MkdirAll(partial, 0o700); err != nil {
		return err
	}
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		target := filepath.Join(partial, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, 0o700)
		case d.Type().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(target, data, 0o600)
		}
		return nil // links and devices are not copied
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.RemoveAll(to); err != nil {
		return err
	}
	if err := os.Rename(partial, to); err != nil {
		return err
	}
	return chownTree(sys, to, id, id)
}

func chownTree(sys System, root string, uid, gid int) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return sys.Chown(path, uid, gid)
	})
}

func makeDir(sys System, path string, mode os.FileMode, uid, gid int) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	return sys.Chown(path, uid, gid)
}

// differs is true when the file is missing or holds other bytes.
func differs(path string, want []byte) bool {
	have, err := os.ReadFile(path)
	return err != nil || !bytes.Equal(have, want)
}

// writeFile makes the file hold data with the mode and owner. It writes a
// temp file and renames it, so a reader sees the old file or the new one.
// It reports whether the bytes changed.
func writeFile(sys System, path string, data []byte, mode os.FileMode, uid, gid int) (bool, error) {
	changed := differs(path, data)
	if changed {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return false, err
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, data, mode); err != nil {
			return false, err
		}
		if err := os.Rename(tmp, path); err != nil {
			return false, err
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		return false, err
	}
	return changed, sys.Chown(path, uid, gid)
}
