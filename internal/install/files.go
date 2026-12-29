package install

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// Root writes into folders that belong to _vakhter. A gateway that somebody
// took over can put a link there to a file of root, and it can change a name
// between a check and a use. So the steps here reach such a folder through
// os.Root, which never leaves it. They set the owner of an open file, not of a
// path, and they replace a file and never write into one that is there.

// writeFile makes the file hold data with the mode and owner. It writes a new
// file and renames it, so a reader sees the old file or the new one. It
// reports whether the bytes changed. Only root may be able to change the
// folder's own path; the folder itself may belong to _vakhter.
func writeFile(sys System, path string, data []byte, mode os.FileMode, uid, gid int) (changed bool, err error) {
	dir, name := filepath.Split(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false, err
	}
	defer root.Close()
	have, right := readOwn(root, name, mode, uid)
	changed = have == nil || !bytes.Equal(have, data)
	if !changed && right {
		return false, nil
	}
	tmp := name + ".tmp"
	if err := root.RemoveAll(tmp); err != nil { // of a run that stopped
		return false, err
	}
	if err := createFile(sys, root, tmp, data, mode, uid, gid); err != nil {
		return false, err
	}
	if err := root.Rename(tmp, name); err != nil {
		return false, err
	}
	d, err := root.Open(".")
	if err != nil {
		return false, err
	}
	return changed, errors.Join(sys.Sync(d), d.Close())
}

// readOwn gives the bytes of a regular file, nil when there is none, and
// whether its mode and owner are right. A link counts as no file.
func readOwn(root *os.Root, name string, mode os.FileMode, uid int) (data []byte, right bool) {
	if fi, err := root.Lstat(name); err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}
	if data, err = io.ReadAll(f); err != nil {
		return nil, false
	}
	if data == nil {
		data = []byte{}
	}
	return data, fi.Mode().Perm() == mode && ownerOf(fi) == uid
}

// createFile makes a new file. O_EXCL refuses a link that is there already.
func createFile(sys System, root *os.Root, name string, data []byte, mode os.FileMode, uid, gid int) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = sys.Chown(f, uid, gid)
	}
	if err == nil {
		err = f.Chmod(mode) // after the write and past the umask
	}
	if err == nil {
		err = sys.Sync(f) // else a power loss can leave an empty file with this name
	}
	return errors.Join(err, f.Close())
}

// makeDir makes a folder whose parent only root may change.
func makeDir(sys System, path string, mode os.FileMode, uid, gid int) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chmod(mode); err != nil {
		return err
	}
	return sys.Chown(f, uid, gid)
}

// giveTree gives the files in the folder to _vakhter when the folder belongs
// to another uid: the state that an uninstall kept has the uid of the user
// that is gone. It takes only what belonged to that uid, so a hard link to a
// file of somebody else stays as it is. The caller then gives the folder
// itself, last, so a run that stopped goes on at the next one.
func giveTree(sys System, dir string, id int) error {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	top, err := root.Stat(".")
	if err != nil {
		return err
	}
	old := ownerOf(top)
	if old == id {
		return nil
	}
	return fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == "." || !d.IsDir() && !d.Type().IsRegular() {
			return nil
		}
		f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		// Root owns the folder only after a repair by hand. Then its own files
		// are given too, but not one that has a second name somewhere.
		if ownerOf(fi) != old || old == 0 && !fi.IsDir() && linksOf(fi) > 1 {
			return nil
		}
		return sys.Chown(f, id, id)
	})
}

func ownerOf(fi fs.FileInfo) int { return int(fi.Sys().(*syscall.Stat_t).Uid) }

func linksOf(fi fs.FileInfo) uint64 { return uint64(fi.Sys().(*syscall.Stat_t).Nlink) }

// copyTree copies the regular files of a folder to a new folder of _vakhter.
// The new folder gets its name by a rename at the end, so it is either whole
// or missing. A missing source gives an empty folder.
func copyTree(sys System, from, to string, id int) error {
	root, err := os.OpenRoot(filepath.Dir(to))
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.Base(to)
	partial := name + ".partial"
	if err := root.RemoveAll(partial); err != nil {
		return err
	}
	if err := copyDir(sys, root, partial, id); err != nil {
		return err
	}
	err = filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		target := filepath.Join(partial, rel)
		switch {
		case rel == ".":
			return nil
		case d.IsDir():
			return copyDir(sys, root, target, id)
		case d.Type().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return createFile(sys, root, target, data, 0o600, id, id)
		}
		return nil // links and devices are not copied
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("copy %s: %w", from, err)
	}
	if err := root.RemoveAll(name); err != nil {
		return err
	}
	return root.Rename(partial, name)
}

// copyDir makes one new folder of a copy.
func copyDir(sys System, root *os.Root, name string, id int) error {
	if err := root.Mkdir(name, 0o700); err != nil {
		return err
	}
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	// A folder that somebody put here in place of the new one is not root's.
	if fi, err := f.Stat(); err != nil || ownerOf(fi) != os.Geteuid() {
		return errors.Join(err, fmt.Errorf("the folder %s changed during the copy", name))
	}
	return sys.Chown(f, id, id)
}
