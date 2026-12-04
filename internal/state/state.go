// Package state keeps, in a small JSON file, what has already been issued.
// It never contains a private key.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Entry struct {
	SpecHash      string    `json:"specHash"`
	CertificateID string    `json:"certificateId"`
	Serial        string    `json:"serial"`
	NotAfter      time.Time `json:"notAfter"`
	IssuedAt      time.Time `json:"issuedAt"`
	// Replaced lists the certificates this one replaced and that still have to be deleted from Cert
	// Manager (DELETE_REPLACED); an entry leaves the list once its deletion succeeded.
	Replaced []string `json:"replaced,omitempty"`
}

type Store struct {
	path    string
	mu      sync.Mutex
	entries map[string]Entry
}

// Open loads the file if it exists (an empty state otherwise).
func Open(path string) (*Store, error) {
	s := &Store{path: path, entries: map[string]Entry{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &s.entries); err != nil {
			return nil, fmt.Errorf("corrupted state file %s: %w", path, err)
		}
	}
	return s, nil
}

func (s *Store) Get(key string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key]
	return e, ok
}

// Put records the entry, then writes the file atomically.
func (s *Store) Put(key string, e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[key] = e
	b, err := json.MarshalIndent(s.entries, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
