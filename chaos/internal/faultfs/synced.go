package faultfs

import (
	"errors"
	"io/fs"
	"os"
	"sync"
)

// Synced is a filesystem like a driver with no random-access file (no
// OpenFile, so the server takes its whole-file read-modify-write fallback) and
// with a volume-wide Sync (so the server answers UNSTABLE and COMMIT syncs).
// That is the configuration of hfsplus, and the only one that reaches the
// server's UNSTABLE, COMMIT and fallback code: over a plain osfs every WRITE is
// FILE_SYNC.
//
// A Sync that fails models a medium that lost what it had accepted: every file
// written since the last good Sync goes back to the content it had then. A
// server that answers "committed" after a failed Sync has therefore lost data,
// which an oracle can see.
type Synced struct {
	*FS
	// OpenFile shadows the promoted [FS.OpenFile]: a field of this name at the
	// shallower depth leaves *Synced without the method, so the server sees a
	// driver with no Opener.
	OpenFile struct{}

	mu   sync.Mutex
	undo map[string][]byte
	// created holds the paths that did not exist at the last good Sync.
	created map[string]bool
}

// NewSynced wraps fs. Faults are decided by fs's own Decide, so a test keeps
// using fs.Set.
func NewSynced(fs *FS) *Synced {
	return &Synced{FS: fs, undo: map[string][]byte{}, created: map[string]bool{}}
}

// WriteFile remembers the content the file had at the last Sync, then writes.
func (s *Synced) WriteFile(p string, data []byte, perm os.FileMode) error {
	s.mu.Lock()
	if _, ok := s.undo[p]; !ok {
		old, err := s.FS.ReadFile(p)
		switch {
		case err == nil:
			s.undo[p] = old
		case errors.Is(err, fs.ErrNotExist):
			// Created since the last good Sync: a power cut removes it.
			s.undo[p] = nil
			s.created[p] = true
		default:
			// The old content is unknown, so the write could not be taken back.
			s.mu.Unlock()
			return err
		}
	}
	s.mu.Unlock()
	return s.FS.WriteFile(p, data, perm)
}

// Sync makes what was written durable, or, when the decision function fails
// it, takes it back.
func (s *Synced) Sync() error {
	a := s.FS.act(OpSync, "", 0)
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.Err != nil {
		s.loseLocked()
		return a.Err
	}
	clear(s.undo)
	clear(s.created)
	return nil
}

// Lose is a power cut: everything written since the last good Sync is gone.
func (s *Synced) Lose() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loseLocked()
}

func (s *Synced) loseLocked() {
	for p, old := range s.undo {
		if s.created[p] {
			_ = s.FS.FS.DeleteFile(p)
			continue
		}
		_ = s.FS.FS.WriteFile(p, old, 0o644)
	}
	clear(s.undo)
	clear(s.created)
}
