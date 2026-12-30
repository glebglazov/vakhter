// Package callers owns the token store: which gateway token names which caller.
// The policy owns what a caller is and may do; the store keeps only the name.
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
	"regexp"
	"sync"
	"time"
)

var (
	ErrUnknownToken = errors.New("unknown gateway token")
	ErrExpiredToken = errors.New("expired gateway token")
)

const tokenPrefix = "vkt_"

var tokenText = regexp.MustCompile(tokenPrefix + `[A-Za-z0-9_-]+`)

// Redact makes the words of a caller safe to log: a shell puts the token of a
// variable in the command line, as in curl -H "Authorization: Bearer $TOKEN".
// Each gateway token in text, also one that was cut, becomes vkt_[vakhter].
func Redact(text string) string {
	return tokenText.ReplaceAllLiteralString(text, tokenPrefix+"[vakhter]")
}

// slideStep is how far a sliding token's end must move before the store
// writes it to the file: a token in use costs at most one write a minute.
const slideStep = time.Minute

// entry is one stored token. Only the SHA-256 of the token is kept.
type entry struct {
	Hash    string `json:"sha256"`
	Name    string `json:"name"`
	Session string `json:"session,omitempty"`
	// Label is the name that the agent session gave itself at issue, such as
	// its tmux window. It is a claim, shown in an approval on use.
	Label   string     `json:"label,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
	// IdleSeconds is set on the token of an agent session: each use moves
	// Expires to that many seconds after the use.
	IdleSeconds int64 `json:"idle_seconds,omitempty"`
}

// Store keeps the entries of tokens.json and reads the file again when its
// modification time or size changes, so a new token works with no restart.
type Store struct {
	path string

	mu      sync.Mutex
	entries map[string]entry     // by hash
	written map[string]time.Time // by hash: the end of a sliding token as the file has it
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
// session names the agent session that holds the token, or is empty. The
// token of a session slides: it ends ttl after its last use, so a harness
// that holds it for its whole run keeps working while it works. label is the
// name that the session gave itself, or empty.
func (s *Store) Issue(name, session, label string, ttl time.Duration, now time.Time) (string, error) {
	if name == "" {
		return "", errors.New("caller name is empty")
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
	e := entry{Hash: hashOf(token), Name: name, Session: session, Label: label}
	if ttl > 0 {
		exp := now.Add(ttl)
		e.Expires = &exp
		if session != "" {
			e.IdleSeconds = int64(ttl / time.Second)
		}
	}
	if err := s.write(append(es, e)); err != nil {
		return "", err
	}
	return token, nil
}

// Token is what the store tells about one gateway token: never the token.
type Token struct {
	ID      string // as TokenID gives it
	Name    string
	Session string
	Expires *time.Time
}

func (e entry) token() Token {
	return Token{ID: e.Hash[:8], Name: e.Name, Session: e.Session, Expires: e.Expires}
}

// List gives the stored tokens in the order they were issued.
func (s *Store) List() ([]Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	es, err := readEntries(s.path)
	if err != nil {
		return nil, err
	}
	ts := make([]Token, len(es))
	for i, e := range es {
		ts[i] = e.token()
	}
	return ts, nil
}

// Revoke removes each token that match selects and returns them. A gateway
// that runs reads the file again on its next call, so the token stops at once.
func (s *Store) Revoke(match func(Token) bool) ([]Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	es, err := readEntries(s.path)
	if err != nil {
		return nil, err
	}
	var keep []entry
	var removed []Token
	for _, e := range es {
		if match(e.token()) {
			removed = append(removed, e.token())
		} else {
			keep = append(keep, e)
		}
	}
	if len(removed) == 0 {
		return nil, nil
	}
	if keep == nil {
		keep = []entry{}
	}
	return removed, s.write(keep)
}

// write replaces the file in one rename, so a gateway that reads it never sees
// half of it.
func (s *Store) write(es []entry) error {
	data, err := json.MarshalIndent(es, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".tokens-*") // mode 0600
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
	return os.Rename(tmp.Name(), s.path)
}

// TokenID is the first 8 hex characters of the token's SHA-256. It tells the
// entries of one agent session apart and cannot be used as the token.
func TokenID(token string) string { return hashOf(token)[:8] }

// Identity is who a valid gateway token names.
type Identity struct {
	Name    string
	Session string    // the agent session that holds the token, or empty
	Label   string    // the name that the agent session gave itself, or empty
	Key     string    // tells this token from every other; not the token, and not usable as it
	Expires time.Time // zero: the token never ends
}

// Identify returns who holds a gateway token. A sliding token's end moves to
// its idle time after now.
func (s *Store) Identify(token string, now time.Time) (Identity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return Identity{}, err
	}
	e, ok := s.entries[hashOf(token)]
	if !ok {
		return Identity{}, ErrUnknownToken
	}
	id := Identity{Name: e.Name, Session: e.Session, Label: e.Label, Key: e.Hash}
	if e.Expires != nil {
		if !now.Before(*e.Expires) {
			return Identity{}, ErrExpiredToken
		}
		if e.IdleSeconds > 0 {
			s.slide(e, now)
			e = s.entries[e.Hash]
		}
		id.Expires = *e.Expires
	}
	return id, nil
}

// slide moves the end of a sliding token to its idle time after now. It keeps
// the new end in memory at once, and writes it to the file when it moved by
// slideStep or more, so the end outlives a restart. A failed write does not
// fail the call: the token is valid, and the next use tries the write again.
func (s *Store) slide(e entry, now time.Time) {
	end := now.Add(time.Duration(e.IdleSeconds) * time.Second)
	if !end.After(*e.Expires) {
		return
	}
	e.Expires = &end
	s.entries[e.Hash] = e
	if end.Sub(s.written[e.Hash]) < slideStep {
		return
	}
	es, err := readEntries(s.path)
	if err != nil {
		return
	}
	for i := range es {
		if es[i].Hash == e.Hash {
			es[i].Expires = &end
		}
	}
	if s.write(es) == nil {
		s.loaded = false // the next call reads the file that it wrote
	}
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
	s.written = make(map[string]time.Time, len(es))
	for _, e := range es {
		s.entries[e.Hash] = e
		if e.Expires != nil {
			s.written[e.Hash] = *e.Expires
		}
	}
	s.mtime, s.size, s.loaded = fi.ModTime(), fi.Size(), true
	return nil
}
