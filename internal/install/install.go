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
	}
}

func (l Layout) on(path string) string { return filepath.Join(l.Root, path) }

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

// Install makes the system user, the root-owned binary, the folders, the first
// copy of the old state and the daemon. Each step does nothing when it is
// already done, so after a failure the same call finishes the work. It
// returns the lines to show as next steps.
func Install(sys System, l Layout, o Options) ([]string, error) {
	if o.Owner <= 0 {
		return nil, errors.New("install: the owner uid is not set; run it with sudo from the owner's account")
	}
	if o.SelfBinary == "" {
		return nil, errors.New("install: no binary to copy")
	}
	id, err := ensureUser(sys)
	if err != nil {
		return nil, err
	}
	binary, err := os.ReadFile(o.SelfBinary)
	if err != nil {
		return nil, fmt.Errorf("install: read the binary: %w", err)
	}
	plist, err := renderPlist(l, o)
	if err != nil {
		return nil, fmt.Errorf("install: write the plist: %w", err)
	}

	certPlist, err := renderCertPlist(l)
	if err != nil {
		return nil, fmt.Errorf("install: write the renewal plist: %w", err)
	}

	// The daemon holds the old binary and plist in memory. Stop it before any
	// of them changes: if a later step fails, the next run sees it unloaded
	// and starts it again. The renewal job loads its binary at each run, so
	// only its own plist makes it stop.
	if differs(l.on(l.Binary), binary) || differs(l.on(l.Plist), plist) {
		if err := stopService(sys, Label); err != nil {
			return nil, err
		}
	}
	if differs(l.on(l.CertPlist), certPlist) {
		if err := stopService(sys, CertLabel); err != nil {
			return nil, err
		}
	}
	if err := installBinary(sys, l, binary); err != nil {
		return nil, err
	}
	if err := makeDirs(sys, l, id, o); err != nil {
		return nil, err
	}
	if err := copyOldState(sys, l, id, o); err != nil {
		return nil, err
	}
	if _, err := writeFile(sys, l.on(l.Plist), plist, 0o644, 0, 0); err != nil {
		return nil, err
	}
	if _, err := writeFile(sys, l.on(l.CertPlist), certPlist, 0o644, 0, 0); err != nil {
		return nil, err
	}
	oldServe, err := portHeldByOther(sys)
	if err != nil {
		return nil, err
	}
	if err := startService(sys, Label, l.on(l.Plist)); err != nil {
		return nil, err
	}
	if err := startService(sys, CertLabel, l.on(l.CertPlist)); err != nil {
		return nil, err
	}
	var steps []string
	if oldServe {
		steps = append(steps, "Stop the old vakhter serve that runs as you: it holds "+ProxyAddr+", so the gateway cannot start.")
	}
	if o.ApproveName != "" {
		state := l.on(l.State)
		steps = append(steps, fmt.Sprintf("Give the approval page its certificate: sudo tailscale cert --cert-file %q --key-file %q %s && sudo chown %s %q %q",
			filepath.Join(state, "approve.crt"), filepath.Join(state, "approve.key"), o.ApproveName, User,
			filepath.Join(state, "approve.crt"), filepath.Join(state, "approve.key")))
	}
	return append(steps,
		"Enroll the phone that approves changes: sudo vakhter proof enroll --name iphone",
		"Give each source its token: sudo vakhter source set <source>",
		"Issue your own token: vakhter token issue --as <your caller>",
	), nil
}

// Uninstall stops the daemon and removes the plist, the binary and the user.
// It keeps state and public files unless purge is set.
func Uninstall(sys System, l Layout, purge bool) error {
	for _, label := range []string{Label, CertLabel} {
		if err := stopService(sys, label); err != nil {
			return err
		}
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

// ensureUser returns the id of _vakhter, which is both its uid and its gid.
func ensureUser(sys System) (int, error) {
	uid, ok, err := sys.UserID(User)
	if err != nil || ok {
		return uid, err
	}
	id, err := sys.FreeSystemID()
	if err != nil {
		return 0, err
	}
	if err := sys.CreateUser(User, id, id); err != nil {
		return 0, err
	}
	return id, nil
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

func startService(sys System, label, plist string) error {
	loaded, err := sys.ServiceLoaded(label)
	if err != nil || loaded {
		return err
	}
	return sys.Bootstrap(plist)
}

func installBinary(sys System, l Layout, binary []byte) error {
	dir := l.on(filepath.Dir(l.Binary))
	if err := makeDir(sys, dir, 0o755, 0, 0); err != nil {
		return err
	}
	_, err := writeFile(sys, l.on(l.Binary), binary, 0o755, 0, 0)
	return err
}

// makeDirs makes state and public, owned by _vakhter, and puts the owner's uid
// in state. A state that an earlier uninstall kept may belong to an old uid,
// so the whole tree is chowned.
func makeDirs(sys System, l Layout, id int, o Options) error {
	// The folder above state and public is root's, and others may walk it.
	for _, path := range []string{filepath.Dir(l.State), filepath.Dir(l.Public)} {
		if err := makeDir(sys, l.on(path), 0o755, 0, 0); err != nil {
			return err
		}
	}
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{l.State, 0o700}, {l.Public, 0o755}, {l.SocketDir, 0o755}} {
		if err := makeDir(sys, l.on(d.path), d.mode, id, id); err != nil {
			return err
		}
	}
	owner := []byte(strconv.Itoa(o.Owner) + "\n")
	if _, err := writeFile(sys, l.on(filepath.Join(l.State, "owner")), owner, 0o600, id, id); err != nil {
		return err
	}
	for _, path := range []string{l.State, l.Public} {
		if err := chownTree(sys, l.on(path), id, id); err != nil {
			return err
		}
	}
	return nil
}

// copyOldState moves the owner's CA and policy into state. It runs only while
// state has no policy.d, and policy.d is made last, so a run that stopped half
// way copies again. tokens.json is never copied.
func copyOldState(sys System, l Layout, id int, o Options) error {
	policy := l.on(filepath.Join(l.State, "policy.d"))
	if _, err := os.Stat(policy); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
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
			return err
		}
		if _, err := writeFile(sys, l.on(c.to), data, c.mode, id, id); err != nil {
			return err
		}
	}
	for _, name := range []string{"old-ca", "policy.d"} {
		if err := copyTree(sys, filepath.Join(src, name), l.on(filepath.Join(l.State, name)), id); err != nil {
			return err
		}
	}
	return nil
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
