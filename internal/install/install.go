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

// SocketName is the control socket's file name inside Layout.SocketDir.
const SocketName = "vakhter.sock"

// ProxyAddr is where the gateway's proxy listens and where vakhter run sends
// the calls.
const ProxyAddr = "127.0.0.1:7841"

// Layout says where each part lives. The fields are the paths on the running
// system. Root is put in front of them when the steps touch files, so a test
// can use a temp folder. In production Root is empty.
type Layout struct {
	Root      string
	Binary    string // root:wheel 0755
	State     string // _vakhter 0700
	Public    string // _vakhter 0755
	SocketDir string // _vakhter 0755; not /var/run, which macOS clears at boot
	Plist     string // root:wheel 0644
	CertPlist string // root:wheel 0644; the daily renewal of the approval page's certificate
	// PromptBinary and PromptPlist are the Touch ID prompt program and the
	// LaunchAgent that starts it in the owner's session. Root owns both, and
	// nobody else may write them: the gateway checks this before it trusts
	// the program.
	PromptBinary string // root:wheel 0755
	PromptPlist  string // root:wheel 0644
}

// DefaultLayout is the production layout.
func DefaultLayout() Layout {
	return Layout{
		Binary:    "/usr/local/libexec/vakhter/vakhter",
		State:     "/Library/Application Support/vakhter/state",
		Public:    "/Library/Application Support/vakhter/public",
		SocketDir: "/Library/Application Support/vakhter/run",
		Plist:     "/Library/LaunchDaemons/" + Label + ".plist",
		CertPlist: "/Library/LaunchDaemons/" + CertLabel + ".plist",

		PromptBinary: "/usr/local/libexec/vakhter/vakhter-prompt",
		PromptPlist:  "/Library/LaunchAgents/" + PromptLabel + ".plist",
	}
}

func (l Layout) on(path string) string { return filepath.Join(l.Root, path) }

// At is the path on the running system: the layout's own path under Root.
func (l Layout) At(path string) string { return l.on(path) }

// Options is what the CLI knows when it runs the install.
type Options struct {
	Owner       int    // the uid that runs sudo: SUDO_UID
	OwnerHome   string // where the old policy.d, ca.pem, ca-key.pem and old-ca/ are copied from
	SelfBinary  string // os.Executable()
	ApproveName string // tailnet name for the approval page, may be empty
	ApproveAddr string // tailnet ip:port, may be empty
}

// ownerData is the folder in the owner's home that the gateway used before.
func (o Options) ownerData() string {
	return filepath.Join(o.OwnerHome, "Library", "Application Support", "vakhter")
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
}

func (r *Report) step(name string, already bool) { r.Steps = append(r.Steps, Step{name, already}) }

// Install makes the system user, the root-owned binary, the folders, the first
// copy of the old state and the two daemons. Each step does nothing when it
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
	plist, err := renderPlist(l, o)
	if err != nil {
		return rep, fmt.Errorf("install: write the plist: %w", err)
	}
	certPlist, err := renderCertPlist(l)
	if err != nil {
		return rep, fmt.Errorf("install: write the renewal plist: %w", err)
	}

	// The daemon holds the old binary and plist in memory. Stop it before any
	// of them changes: if a later step fails, the next run sees it unloaded
	// and starts it again. The renewal job loads its binary at each run, so
	// only its own plist makes it stop.
	if differs(l.on(l.Binary), binary) || differs(l.on(l.Plist), plist) {
		if err := stopService(sys, Label); err != nil {
			return rep, err
		}
	}
	if differs(l.on(l.CertPlist), certPlist) {
		if err := stopService(sys, CertLabel); err != nil {
			return rep, err
		}
	}
	binaryChanged, err := installBinary(sys, l, binary)
	if err != nil {
		return rep, err
	}
	rep.step("binary "+l.Binary, !binaryChanged)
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
	plistChanged, err := writeFile(sys, l.on(l.Plist), plist, 0o644, 0, 0)
	if err != nil {
		return rep, err
	}
	rep.step("gateway LaunchDaemon", !plistChanged)
	certChanged, err := writeFile(sys, l.on(l.CertPlist), certPlist, 0o644, 0, 0)
	if err != nil {
		return rep, err
	}
	rep.step("certificate renewal LaunchDaemon", !certChanged)
	if rep.OldServe, err = portHeldByOther(sys); err != nil {
		return rep, err
	}
	started, err := startService(sys, Label, l.on(l.Plist))
	if err != nil {
		return rep, err
	}
	rep.step("gateway running", !started)
	if _, err := startService(sys, CertLabel, l.on(l.CertPlist)); err != nil {
		return rep, err
	}
	return rep, nil
}

// Uninstall stops the daemon and removes the plist, the binary and the user.
// It keeps state and public files unless purge is set.
func Uninstall(sys System, l Layout, purge bool) error {
	for _, label := range []string{Label, CertLabel} {
		if err := stopService(sys, label); err != nil {
			return err
		}
	}
	if err := uninstallPrompt(sys, l); err != nil {
		return err
	}
	for _, path := range []string{l.Plist, l.CertPlist, l.Binary} {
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

func stopService(sys System, label string) error {
	loaded, err := sys.ServiceLoaded(label)
	if err != nil || !loaded {
		return err
	}
	return sys.Bootout(label)
}

// portHeldByOther says whether a process that is not the daemon holds the
// proxy port, such as a vakhter serve that runs as the owner.
func portHeldByOther(sys System) (bool, error) {
	loaded, err := sys.ServiceLoaded(Label)
	if err != nil || loaded {
		return false, err
	}
	return sys.PortBusy(ProxyAddr)
}

// startService loads the service when it is not loaded, and says whether it did.
func startService(sys System, label, plist string) (bool, error) {
	loaded, err := sys.ServiceLoaded(label)
	if err != nil || loaded {
		return false, err
	}
	return true, sys.Bootstrap(plist)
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

// RestartDaemon unloads the gateway and loads it again from its plist, so it
// runs the program file on disk now.
func RestartDaemon(sys System, l Layout) error {
	plist := l.on(l.Plist)
	if _, err := os.Stat(plist); err != nil {
		return fmt.Errorf("no plist at %s: run sudo vakhter setup", plist)
	}
	if err := stopService(sys, Label); err != nil {
		return err
	}
	_, err := startService(sys, Label, plist)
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
