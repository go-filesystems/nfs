package faultfs

import (
	"os"
	"path/filepath"
	"testing"

	filesystem "github.com/go-filesystems/interface"
)

func TestSyncedHasNoOpenerAndKeepsASyncedWrite(t *testing.T) {
	f, dir := newFS(t, nil)
	s := NewSynced(f)
	var fs filesystem.Filesystem = s
	if _, ok := fs.(filesystem.Opener); ok {
		t.Fatal("Synced offers OpenFile: the server would not take the whole-file fallback")
	}
	if err := s.WriteFile("a", []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteFile("a", []byte("twotwo"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	if got := content(t, dir, "a"); got != "twotwo" {
		t.Fatalf("a synced write is %q", got)
	}
}

func TestSyncedLoseIsAPowerCut(t *testing.T) {
	f, dir := newFS(t, nil)
	s := NewSynced(f)
	if err := s.WriteFile("a", []byte("kept"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteFile("a", []byte("volatile"), 0o644); err != nil {
		t.Fatal(err)
	}
	s.Lose()
	if got := content(t, dir, "a"); got != "kept" {
		t.Fatalf("after a power cut the file is %q", got)
	}
}

func TestSyncedLoseRemovesAFileCreatedSinceTheLastSync(t *testing.T) {
	f, dir := newFS(t, nil)
	s := NewSynced(f)
	if err := s.WriteFile("kept", []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteFile("fresh", []byte("f"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteFile("fresh", []byte("ff"), 0o644); err != nil {
		t.Fatal(err)
	}
	s.Lose()
	if _, err := os.Stat(filepath.Join(dir, "fresh")); !os.IsNotExist(err) {
		t.Fatalf("a file created since the last Sync survived a power cut (stat err %v)", err)
	}
	if got := content(t, dir, "kept"); got != "k" {
		t.Fatalf("kept is %q", got)
	}
	// A Sync after the cut leaves a later creation durable.
	if err := s.WriteFile("later", []byte("l"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	s.Lose()
	if got := content(t, dir, "later"); got != "l" {
		t.Fatalf("a synced creation is %q after a cut", got)
	}
}

// A read that fails for another reason than "no such file" says nothing about
// the file being new: a power cut must not delete a file that existed.
func TestSyncedReadFaultOnAnExistingFileIsNotACreation(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 file")
	}
	f, dir := newFS(t, nil)
	s := NewSynced(f)
	if err := s.WriteFile("old", []byte("durable"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "old")
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteFile("old", []byte("new"), 0o644); err == nil {
		t.Fatal("WriteFile succeeded although the old content could not be read")
	}
	s.Lose()
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("a power cut deleted a file that existed: %v", err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := content(t, dir, "old"); got != "durable" {
		t.Fatalf("after a power cut the file is %q, want the durable content", got)
	}
}

func TestSyncedFailedSyncTakesBackWhatWasNotSynced(t *testing.T) {
	f, dir := newFS(t, nil)
	s := NewSynced(f)
	if err := s.WriteFile("a", []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	f.Set(Nth(OpSync, 1, ErrIO))
	for _, d := range []string{"x", "xyz-longer"} {
		if err := s.WriteFile("a", []byte(d), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Sync(); err != ErrIO {
		t.Fatalf("Sync = %v, want the injected error", err)
	}
	if got := content(t, dir, "a"); got != "old" {
		t.Fatalf("after a failed Sync the file is %q, want the last synced content", got)
	}
	// The next Sync has nothing left to take back or keep.
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	if got := content(t, dir, "a"); got != "old" {
		t.Fatalf("file is %q", got)
	}
}
