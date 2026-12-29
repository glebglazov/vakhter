package install

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/glebglazov/vakhter/internal/approval"
)

// An upgrade that goes wrong puts back the program and the state as they were.
// The copy is in a folder that only root may enter, for the state has keys.

// notKept are the parts of the state that an upgrade leaves as they are: the
// logs have lines that nobody may lose, and a release names its files by hash.
var notKept = []string{"audit.log", "serve.log", "release"}

const (
	keptState   = "state"
	keptPublic  = "public"
	keptProgram = "vakhter"
)

// KeptProgram is the program in a folder that Keep filled.
func KeptProgram(dir string) string { return filepath.Join(dir, keptProgram) }

// Keep copies the installed program and the state to dir, which it makes again.
// The gateway must not run. When Keep returns, the copy is on the disk.
func Keep(sys System, l Layout, dir string) error {
	id, ok, err := sys.UserID(User)
	if err == nil && !ok {
		err = fmt.Errorf("the system user %s does not exist", User)
	}
	if err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	for _, d := range []string{dir, filepath.Join(dir, keptState), filepath.Join(dir, keptPublic)} {
		if err := makeDir(sys, d, 0o700, 0, 0); err != nil {
			return err
		}
	}
	program, err := os.ReadFile(l.on(l.Binary))
	if err != nil {
		return err
	}
	if err := WriteRootFile(sys, KeptProgram(dir), program, 0o755); err != nil {
		return err
	}
	for name, from := range map[string]string{keptState: l.State, keptPublic: l.Public} {
		if err := copyKept(sys, l.on(from), filepath.Join(dir, name), func(fi fs.FileInfo) bool { return ownerOf(fi) == id },
			func(f *os.File) error { return sys.Chown(f, 0, 0) }); err != nil {
			return fmt.Errorf("keep %s: %w", from, err)
		}
	}
	return nil
}

// PutBack makes the state what it was at Keep. It can run again after it
// stopped half way. The caller installs the kept program after it.
func PutBack(sys System, l Layout, dir string) error {
	id, ok, err := sys.UserID(User)
	if err == nil && !ok {
		err = fmt.Errorf("the system user %s does not exist", User)
	}
	if err != nil {
		return err
	}
	for name, to := range map[string]string{keptState: l.State, keptPublic: l.Public} {
		from := filepath.Join(dir, name)
		if _, err := os.Stat(from); err != nil { // before anything goes
			return err
		}
		if err := empty(l.on(to)); err != nil {
			return fmt.Errorf("put back %s: %w", to, err)
		}
		if err := copyKept(sys, from, l.on(to), func(fs.FileInfo) bool { return true },
			func(f *os.File) error { return sys.Chown(f, id, id) }); err != nil {
			return fmt.Errorf("put back %s: %w", to, err)
		}
	}
	return nil
}

func empty(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if slices.Contains(notKept, e.Name()) {
			continue
		}
		if err := root.RemoveAll(e.Name()); err != nil {
			return err
		}
	}
	return nil
}

// copyKept copies the folders and the regular files of one folder into another
// that is there, with their modes. It takes only what is right: a hard link that
// the gateway made to a file of root must not come back as its own file.
func copyKept(sys System, from, to string, right func(fs.FileInfo) bool, give func(*os.File) error) error {
	src, err := os.OpenRoot(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenRoot(to)
	if err != nil {
		return err
	}
	defer dst.Close()
	return fs.WalkDir(src.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case name == ".":
			return nil
		case slices.Contains(notKept, name):
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		case !d.IsDir() && !d.Type().IsRegular():
			return nil
		}
		in, err := src.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer in.Close()
		fi, err := in.Stat()
		if err != nil {
			return err
		}
		if !right(fi) || !fi.IsDir() && !fi.Mode().IsRegular() {
			if fi.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if fi.IsDir() {
			if err := dst.Mkdir(name, 0o700); err != nil {
				return err
			}
			made, err := dst.Open(name)
			if err != nil {
				return err
			}
			return errors.Join(give(made), made.Chmod(fi.Mode().Perm()), made.Close())
		}
		out, err := dst.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		if err == nil {
			err = give(out)
		}
		if err == nil {
			err = out.Chmod(fi.Mode().Perm())
		}
		if err == nil {
			err = sys.Sync(out)
		}
		return errors.Join(err, out.Close())
	})
}

// StopDaemon stops the gateway.
func StopDaemon(sys System, l Layout) error { return stopService(sys, l.Daemon.Name) }

// StartDaemon starts the gateway when it does not run.
func StartDaemon(sys System, l Layout) error {
	_, err := startService(sys, l.Daemon, l)
	return err
}

// WriteRootFile replaces a file in a folder that only root may change, and
// returns when it is on the disk.
func WriteRootFile(sys System, path string, data []byte, mode os.FileMode) error {
	_, err := writeFile(sys, path, data, mode, 0, 0)
	return err
}

// openState opens a regular file in the state for root to read.
func openState(l Layout, name string) (*os.File, error) {
	root, err := os.OpenRoot(l.on(l.State))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.Join(err, fmt.Errorf("%s in the state is not a file", name))
	}
	return f, nil
}

// ReadState reads a file of the gateway, which has to be smaller than limit.
func ReadState(l Layout, name string, limit int64) ([]byte, error) {
	f, err := openState(l, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err == nil && int64(len(data)) == limit {
		err = fmt.Errorf("%s in the state is too large", name)
	}
	return data, err
}

// CopyProgram copies a file of the gateway to a new file of root, and gives the
// hash of what root has now: the gateway can still change its own file.
func CopyProgram(sys System, l Layout, name, to string, size int64) (approval.Hash, error) {
	in, err := openState(l, name)
	if err != nil {
		return approval.Hash{}, err
	}
	defer in.Close()
	if err := makeDir(sys, filepath.Dir(to), 0o700, 0, 0); err != nil {
		return approval.Hash{}, err
	}
	if err := os.Remove(to); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return approval.Hash{}, err
	}
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return approval.Hash{}, err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), io.LimitReader(in, size))
	if err == nil {
		err = sys.Chown(out, 0, 0)
	}
	if err == nil {
		err = sys.Sync(out)
	}
	return approval.Hash(h.Sum(nil)), errors.Join(err, out.Close())
}
