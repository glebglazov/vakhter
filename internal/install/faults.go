package install

import (
	"fmt"
	"os"
)

// FolderFaults says what is wrong with the owner and the mode of the state,
// public and socket folders, one sentence each. A missing folder is a fault.
// ownerOf reads the owner of a path, so tests need not own files as _vakhter.
func FolderFaults(sys System, l Layout, ownerOf func(path string) (int, error)) ([]string, error) {
	id, ok, err := sys.UserID(User)
	if err != nil {
		return nil, err
	}
	if !ok {
		return []string{"the system user " + User + " does not exist"}, nil
	}
	var faults []string
	for _, d := range folders(l) {
		path := l.on(d.path)
		fi, err := os.Stat(path)
		if err != nil {
			faults = append(faults, fmt.Sprintf("%s is missing", path))
			continue
		}
		if fi.Mode().Perm() != d.mode {
			faults = append(faults, fmt.Sprintf("%s has mode %04o, not %04o", path, fi.Mode().Perm(), d.mode))
		}
		if uid, err := ownerOf(path); err != nil {
			return nil, err
		} else if uid != id {
			faults = append(faults, fmt.Sprintf("%s belongs to uid %d, not %s (%d)", path, uid, User, id))
		}
	}
	return faults, nil
}

type folder struct {
	path string
	mode os.FileMode
}

// folders are the folders that install makes for _vakhter, with their modes.
func folders(l Layout) []folder {
	out := []folder{{l.State, 0o700}, {l.Public, 0o755}}
	if !l.Manager.makesSocketDir() {
		out = append(out, folder{l.SocketDir, 0o755})
	}
	return out
}
