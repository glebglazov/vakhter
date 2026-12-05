package policy

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// FilesHash is the hash of the files of a policy folder: what a signed policy
// covers. Each gateway computes it from the files that it staged, before it
// keeps only its own part of them, so one passkey signature can approve the
// same files on every gateway.
type FilesHash [32]byte

// HashFiles hashes policy files by their slash-separated paths. The paths are
// taken in sorted order, and each path and each content goes in with its
// length first, so the same files give the same hash on each gateway whatever
// the order on disk, and no two sets of files give the same input.
func HashFiles(files map[string][]byte) FilesHash {
	h := sha256.New()
	h.Write([]byte("vakhter policy files 1\n"))
	for _, path := range sortedNames(files) {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(path))))
		h.Write([]byte(path))
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(files[path]))))
		h.Write(files[path])
	}
	var out FilesHash
	h.Sum(out[:0])
	return out
}

func (h FilesHash) String() string { return hex.EncodeToString(h[:]) }

// Short is the first 12 hex digits, enough for a person to compare two
// gateways.
func (h FilesHash) Short() string { return h.String()[:12] }

func (h FilesHash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

func (h *FilesHash) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != len(h) {
		return errors.New("a policy files hash is 64 hex digits")
	}
	copy(h[:], b)
	return nil
}
