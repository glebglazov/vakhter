package control

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/glebglazov/vakhter/internal/policy"
)

// readFolder reads every policy file (policy.IsPolicyFile) under dir: slash-separated path relative
// to dir -> bytes. A missing folder is an empty one. A folder that a crashed
// replaceFolder left half way is put back first.
func readFolder(dir string) (map[string][]byte, error) {
	if err := recoverFolder(dir); err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() || !policy.IsPolicyFile(p) {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		files[filepath.ToSlash(rel)] = data
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return map[string][]byte{}, nil
	}
	return files, err
}

// replaceFolder makes dir hold exactly files. The new files are written beside
// it and swapped in with two renames, so a reader sees the old folder or the
// new one; a stop between the renames is repaired by readFolder.
func replaceFolder(dir string, files map[string][]byte) error {
	next := dir + ".new"
	if err := os.RemoveAll(next); err != nil {
		return err
	}
	for name, data := range files {
		target := filepath.Join(next, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(next, 0o700); err != nil {
		return err
	}
	aside := dir + ".old"
	if err := os.RemoveAll(aside); err != nil {
		return err
	}
	if err := os.Rename(dir, aside); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(next, dir); err != nil {
		return err
	}
	return os.RemoveAll(aside)
}

// recoverFolder undoes a replaceFolder that stopped after it moved dir aside.
func recoverFolder(dir string) error {
	if _, err := os.Stat(dir); err == nil || !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := os.Stat(dir + ".old"); err != nil {
		return nil
	}
	return os.Rename(dir+".old", dir)
}

// cleanFiles checks the paths of a staged policy: relative, inside the
// folder. Files that are not policy files are left out, as Load leaves them out.
func cleanFiles(in map[string][]byte) (map[string][]byte, error) {
	out := map[string][]byte{}
	for name, data := range in {
		clean := path.Clean(strings.ReplaceAll(name, `\`, "/"))
		if clean == "." || path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, fmt.Errorf("policy file %q is not inside the policy folder", name)
		}
		if !policy.IsPolicyFile(clean) {
			continue
		}
		if _, dup := out[clean]; dup {
			return nil, fmt.Errorf("policy file %q is sent twice", clean)
		}
		out[clean] = data
	}
	return out, nil
}

func sameFiles(a, b map[string][]byte) bool {
	return maps.EqualFunc(a, b, bytes.Equal)
}
