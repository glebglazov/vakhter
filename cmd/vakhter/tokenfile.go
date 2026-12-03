package main

import (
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
}

// ownerTokenDir is the owner's own folder. Under sudo it is the folder of the
// account that ran sudo, and the files go to that account: root's own
// SUDO_UID is as trusted as the sudo that set it.
func ownerTokenDir() tokenDir {
	if os.Geteuid() == 0 {
		if o, err := sudoOwner(); err == nil {
			return tokenDir{path: o.dataDir(), uid: o.uid, gid: o.gid}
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

// write keeps the token in <name>.token with mode 0600, in one rename, so a
// reader sees the old token or the new one. It returns the path.
func (d tokenDir) write(name, token string) (string, error) {
	if name == "" || name != filepath.Base(name) || name[0] == '.' {
		return "", fmt.Errorf("%q is not a name for a token file", name)
	}
	if err := os.MkdirAll(d.path, 0o700); err != nil {
		return "", err
	}
	if d.uid >= 0 {
		if err := os.Chown(d.path, d.uid, d.gid); err != nil {
			return "", err
		}
	}
	tmp, err := os.CreateTemp(d.path, ".token-*") // mode 0600
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(token + "\n"); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if d.uid >= 0 {
		if err := os.Chown(tmp.Name(), d.uid, d.gid); err != nil {
			return "", err
		}
	}
	path := d.file(name)
	return path, os.Rename(tmp.Name(), path)
}
