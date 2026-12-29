package release

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/glebglazov/vakhter/internal/approval"
)

// MaxPart is the most bytes of a file in one message.
const MaxPart = 2 << 20

// Store is a folder with the files of releases. A whole file has its hash as its
// name, and gets that name only after the bytes were checked. A file that still
// comes has the ending .part.
type Store struct {
	dir string
	mu  sync.Mutex
}

func OpenStore(dir string) *Store { return &Store{dir: dir} }

const partEnd = ".part"

// Path is where the whole file f is, or will be.
func (s *Store) Path(f File) string { return filepath.Join(s.dir, f.Hash.String()) }

// Has says how many bytes of f are here: f.Size when it is whole.
func (s *Store) Has(f File) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.has(f)
}

func (s *Store) has(f File) (int64, error) {
	fi, err := os.Stat(s.Path(f))
	if err == nil {
		if fi.Size() != f.Size {
			return 0, fmt.Errorf("the file %s has %d bytes, and the release says %d", f.Hash, fi.Size(), f.Size)
		}
		return f.Size, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	fi, err = os.Stat(s.Path(f) + partEnd)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	// Put gives a whole file its name, so this is what a power loss left, or the
	// bytes that came with another size.
	if fi.Size() >= f.Size {
		return 0, os.Remove(s.Path(f) + partEnd)
	}
	return fi.Size(), nil
}

// Put adds data at offset, and says how many bytes of f are here now. A part that
// does not go at the end changes nothing, so two senders can bring the same
// file, and each goes on from the answer.
func (s *Store) Put(f File, offset int64, data []byte) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	have, err := s.has(f)
	if err != nil || have == f.Size || have != offset || len(data) == 0 {
		return have, err
	}
	if int64(len(data)) > f.Size-offset {
		return have, fmt.Errorf("the file %s would get more than its %d bytes", f.Hash, f.Size)
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return have, err
	}
	part := s.Path(f) + partEnd
	out, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return have, err
	}
	defer out.Close()
	if _, err := out.Write(data); err != nil {
		return have, errors.Join(err, os.Remove(part)) // it can hold a piece of data
	}
	have += int64(len(data))
	if have < f.Size {
		return have, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(out, 0, have)); err != nil {
		return 0, err
	}
	if approval.Hash(h.Sum(nil)) != f.Hash {
		return 0, errors.Join(fmt.Errorf("the bytes that came are not the file %s", f.Hash), os.Remove(part))
	}
	// Without Sync, a power loss after the rename can leave an empty file.
	if err := out.Sync(); err != nil {
		return 0, err
	}
	return have, os.Rename(part, s.Path(f))
}

// Part reads the bytes of the whole file f from offset on, MaxPart at most.
func (s *Store) Part(f File, offset int64) ([]byte, error) {
	in, err := os.Open(s.Path(f))
	if err != nil {
		return nil, err
	}
	defer in.Close()
	return io.ReadAll(io.NewSectionReader(in, offset, min(MaxPart, f.Size-offset)))
}

// Keep removes each file that is in none of the contents.
func (s *Store) Keep(contents ...Content) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	wanted := map[string]bool{}
	for _, c := range contents {
		for _, f := range c.Files {
			wanted[f.Hash.String()] = true
		}
	}
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	for _, e := range entries {
		if !wanted[strings.TrimSuffix(e.Name(), partEnd)] {
			err = errors.Join(err, os.Remove(filepath.Join(s.dir, e.Name())))
		}
	}
	return err
}
