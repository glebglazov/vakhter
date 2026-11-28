// Package callers owns the token store: which gateway token names which caller.
package callers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Kind string

const (
	Human Kind = "human"
	Agent Kind = "agent"
)

// ParseKind checks a kind at the boundary (a CLI flag).
func ParseKind(s string) (Kind, error) {
	switch k := Kind(s); k {
	case Human, Agent:
		return k, nil
	}
	return "", fmt.Errorf("kind must be human or agent, got %q", s)
}

type Caller struct {
	Name string
	Kind Kind
}

var (
	ErrUnknownToken = errors.New("unknown gateway token")
	ErrExpiredToken = errors.New("expired gateway token")
)

const tokenPrefix = "vkt_"

// entry is one stored token. Only the SHA-256 of the token is kept.
type entry struct {
	Hash    string     `json:"sha256"`
	Name    string     `json:"name"`
	Kind    Kind       `json:"kind"`
	Expires *time.Time `json:"expires,omitempty"`
}

// Store keeps the entries of tokens.json and reads the file again when its
// modification time or size changes, so a new token works with no restart.
type Store struct {
	path string

	mu      sync.Mutex
	entries map[string]entry // by hash
	mtime   time.Time
	size    int64
	loaded  bool
}

func Open(path string) *Store { return &Store{path: path} }

func hashOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func readEntries(path string) ([]entry, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var es []entry
	if err := json.Unmarshal(data, &es); err != nil {
		return nil, fmt.Errorf("parse tokens file %s: %w", path, err)
	}
	return es, nil
}

// Issue makes a new gateway token and stores its hash. ttl 0 means no expiry.
func (s *Store) Issue(c Caller, ttl time.Duration, now time.Time) (string, error) {
	if c.Name == "" {
		return "", errors.New("caller name is empty")
	}
	if _, err := ParseKind(string(c.Kind)); err != nil {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := tokenPrefix + base64.RawURLEncoding.EncodeToString(raw)

	s.mu.Lock()
	defer s.mu.Unlock()
	es, err := readEntries(s.path)
	if err != nil {
		return "", err
	}
	e := entry{Hash: hashOf(token), Name: c.Name, Kind: c.Kind}
	if ttl > 0 {
		exp := now.Add(ttl)
		e.Expires = &exp
	}
	es = append(es, e)
	data, err := json.MarshalIndent(es, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".tokens-*") // mode 0600
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return "", err
	}
	return token, nil
}

// Identify names the caller of a gateway token.
func (s *Store) Identify(token string, now time.Time) (Caller, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return Caller{}, err
	}
	e, ok := s.entries[hashOf(token)]
	if !ok {
		return Caller{}, ErrUnknownToken
	}
	if e.Expires != nil && !now.Before(*e.Expires) {
		return Caller{}, ErrExpiredToken
	}
	return Caller{Name: e.Name, Kind: e.Kind}, nil
}

func (s *Store) refresh() error {
	fi, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.entries, s.loaded = nil, false
		return nil
	}
	if err != nil {
		return err
	}
	if s.loaded && fi.ModTime().Equal(s.mtime) && fi.Size() == s.size {
		return nil
	}
	es, err := readEntries(s.path)
	if err != nil {
		return err
	}
	s.entries = make(map[string]entry, len(es))
	for _, e := range es {
		s.entries[e.Hash] = e
	}
	s.mtime, s.size, s.loaded = fi.ModTime(), fi.Size(), true
	return nil
}
