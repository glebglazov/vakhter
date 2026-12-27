package webpush

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Subscriptions is the file of the phones that get notices
// (state/push-subscriptions.json). Each change replaces the file in one
// rename with mode 0600. The page adds and a failed send removes, in
// different goroutines, so calls are serialized here.
type Subscriptions struct {
	path string
	mu   sync.Mutex
}

func OpenSubscriptions(path string) *Subscriptions { return &Subscriptions{path: path} }

func (s *Subscriptions) load() ([]Subscription, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var subs []Subscription
	if err := json.Unmarshal(data, &subs); err != nil {
		return nil, fmt.Errorf("parse subscriptions file %s: %w", s.path, err)
	}
	return subs, nil
}

// List returns every subscription.
func (s *Subscriptions) List() ([]Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// Add keeps sub. A subscription with the same endpoint is replaced, so the
// phone may post the same one again and again.
func (s *Subscriptions) Add(sub Subscription) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	subs, err := s.load()
	if err != nil {
		return err
	}
	for i := range subs {
		if subs[i].Endpoint == sub.Endpoint {
			subs[i] = sub
			return s.write(subs)
		}
	}
	return s.write(append(subs, sub))
}

// Remove forgets the subscription with this endpoint, if there is one.
func (s *Subscriptions) Remove(endpoint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	subs, err := s.load()
	if err != nil {
		return err
	}
	keep := subs[:0:0]
	for _, sub := range subs {
		if sub.Endpoint != endpoint {
			keep = append(keep, sub)
		}
	}
	if len(keep) == len(subs) {
		return nil
	}
	return s.write(keep)
}

// RemoveAll forgets every subscription.
func (s *Subscriptions) RemoveAll() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if subs, err := s.load(); err != nil || len(subs) == 0 {
		return err
	}
	return s.write([]Subscription{})
}

func (s *Subscriptions) write(subs []Subscription) error {
	data, err := json.MarshalIndent(subs, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".push-subscriptions-*") // mode 0600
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
