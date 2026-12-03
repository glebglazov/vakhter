package proof

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Keys is the keys file (state/proof-keys.json). Each change replaces the file
// in one rename with mode 0600, so a gateway that reads it never sees half of
// it. The caller serializes calls: only the gateway writes this file.
type Keys struct{ path string }

func OpenKeys(path string) *Keys { return &Keys{path: path} }

// Load returns the enrolled keys. A missing file means no keys.
func (k *Keys) Load() ([]Key, error) {
	data, err := os.ReadFile(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var keys []Key
	if err := json.Unmarshal(data, &keys); err != nil {
		return nil, fmt.Errorf("parse keys file %s: %w", k.path, err)
	}
	return keys, nil
}

// Add keeps a new key. A credential ID that is already enrolled is an error,
// unless the old key has no From: it is an older version's key that cannot
// approve, and the new key takes its place.
func (k *Keys) Add(key Key) error {
	keys, err := k.Load()
	if err != nil {
		return err
	}
	for i, have := range keys {
		if bytes.Equal(have.ID, key.ID) {
			if have.From.IsValid() {
				return errors.New("passkey is already enrolled")
			}
			keys[i] = key
			return k.write(keys)
		}
	}
	return k.write(append(keys, key))
}

// Approvers returns the keys that can approve: those with a From.
func Approvers(keys []Key) []Key {
	var out []Key
	for _, key := range keys {
		if key.From.IsValid() {
			out = append(out, key)
		}
	}
	return out
}

// Update replaces the enrolled key that has the same credential ID. The
// gateway calls it with the key that CheckAssertion returns, to keep the new
// sign count.
func (k *Keys) Update(key Key) error {
	keys, err := k.Load()
	if err != nil {
		return err
	}
	for i := range keys {
		if bytes.Equal(keys[i].ID, key.ID) {
			keys[i] = key
			return k.write(keys)
		}
	}
	return errors.New("passkey is not enrolled")
}

// Remove deletes each key whose name is ref or whose credential ID, in
// base64url, is ref. It returns how many it deleted.
func (k *Keys) Remove(ref string) (int, error) {
	keys, err := k.Load()
	if err != nil {
		return 0, err
	}
	keep := []Key{}
	for _, key := range keys {
		if key.Name == ref || base64.RawURLEncoding.EncodeToString(key.ID) == ref {
			continue
		}
		keep = append(keep, key)
	}
	removed := len(keys) - len(keep)
	if removed == 0 {
		return 0, nil
	}
	return removed, k.write(keep)
}

// RemoveAll deletes every key, for a lost phone, and returns them so that the
// caller can say what went. No file left means the same as an empty list.
func (k *Keys) RemoveAll() ([]Key, error) {
	keys, err := k.Load()
	if err != nil || len(keys) == 0 {
		return nil, err
	}
	return keys, k.write([]Key{})
}

func (k *Keys) write(keys []Key) error {
	data, err := json.MarshalIndent(keys, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(k.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".proof-keys-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), k.path)
}
