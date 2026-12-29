package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/glebglazov/vakhter/internal/install"
)

// tokenDir is the folder of the owner's token files, and who owns them. A
// uid of -1 leaves the owner as the process that writes.
type tokenDir struct {
	path     string
	uid, gid int
	// home is set when root writes for the owner. Programs of the owner can put
	// links in it, so root follows none that leads out of it.
	home string
}

// ownerTokenDir is the owner's own folder. Under sudo it is the folder of the
// account that ran sudo, and the files go to that account: root's own
// SUDO_UID is as trusted as the sudo that set it.
func ownerTokenDir() tokenDir {
	if os.Geteuid() == 0 {
		if o, err := sudoOwner(); err == nil {
			return tokenDir{path: o.dataDir(), uid: o.uid, gid: o.gid, home: o.home}
		}
	}
	return tokenDir{path: defaultHome(), uid: -1, gid: -1}
}

// account is the person who ran sudo.
type account struct {
	uid, gid int
	home     string
}

// dataDir is the owner's folder for vakhter files.
func (a account) dataDir() string {
	return install.OwnerDataDir(a.home)
}

// sudoOwner is a variable so that a test names a temp home.
var sudoOwner = func() (account, error) {
	uid, err := strconv.Atoi(os.Getenv("SUDO_UID"))
	if err != nil || uid <= 0 {
		return account{}, errors.New("run it with sudo from the owner's account: SUDO_UID is not set")
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return account{}, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return account{}, err
	}
	return account{uid: uid, gid: gid, home: u.HomeDir}, nil
}

func (d tokenDir) file(name string) string { return filepath.Join(d.path, name+".token") }

// open makes the folder and gives a handle on it. Each later step uses the
// handle, so a folder that changes to a link meanwhile does not matter.
func (d tokenDir) open() (*os.Root, error) {
	if d.home == "" {
		if err := os.MkdirAll(d.path, 0o700); err != nil {
			return nil, err
		}
		return os.OpenRoot(d.path)
	}
	home, err := os.OpenRoot(d.home)
	if err != nil {
		return nil, err
	}
	defer home.Close()
	path, err := filepath.Rel(d.home, d.path)
	if err != nil {
		return nil, err
	}
	if err := home.MkdirAll(path, 0o700); err != nil {
		return nil, fmt.Errorf("make the folder in %s, with no link that leads out of it: %w", d.home, err)
	}
	dir, err := home.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("open the folder in %s, with no link that leads out of it: %w", d.home, err)
	}
	return dir, nil
}

// write keeps the token in <name>.token with mode 0600, in one rename, so a
// reader sees the old token or the new one. It returns the path.
func (d tokenDir) write(name, token string) (string, error) {
	if name == "" || name != filepath.Base(name) || name[0] == '.' {
		return "", fmt.Errorf("%q is not a name for a token file", name)
	}
	dir, err := d.open()
	if err != nil {
		return "", err
	}
	defer dir.Close()
	if d.uid >= 0 {
		if err := dir.Chown(".", d.uid, d.gid); err != nil {
			return "", err
		}
	}
	tmp := ".token-" + rand.Text()
	f, err := dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer dir.Remove(tmp)
	_, err = f.WriteString(token + "\n")
	if err == nil && d.uid >= 0 {
		err = f.Chown(d.uid, d.gid)
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return "", err
	}
	return d.file(name), dir.Rename(tmp, name+".token")
}
