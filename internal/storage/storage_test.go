package storage

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kms.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

func put(t *testing.T, s *Store, bucket, key string, value []byte) {
	t.Helper()
	if err := s.Update(func(tx *Tx) error { return tx.Put(bucket, key, value) }); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, s *Store, bucket, key string) (v []byte) {
	t.Helper()
	if err := s.View(func(tx *Tx) error { v = tx.Get(bucket, key); return nil }); err != nil {
		t.Fatal(err)
	}
	return v
}

var errDisk = errors.New("input/output error")

// A change the disk did not take has not happened, and the next one can.
func TestAChangeThatWasNotWritten(t *testing.T) {
	s, _ := open(t)
	put(t, s, BucketSys, "a", []byte("1"))
	commit := s.commit
	s.SetCommit(func(func() error) error { return errDisk })
	err := s.Update(func(tx *Tx) error { return tx.Put(BucketSys, "a", []byte("2")) })
	if err == nil || errors.Is(err, ErrInDoubt) || s.InDoubt() || Undone("x", err) != "x.reverted" {
		t.Fatalf("%v", err)
	}
	if got := get(t, s, BucketSys, "a"); string(got) != "1" {
		t.Fatalf("it is %q", got)
	}
	s.commit = commit
	put(t, s, BucketSys, "a", []byte("3"))
	if got := get(t, s, BucketSys, "a"); string(got) != "3" {
		t.Fatalf("it is %q", got)
	}
}

// A change that is there, but that the disk did not confirm: nobody can
// say whether it will be there after a power failure. Nothing is built on
// it.
func TestAChangeInDoubt(t *testing.T) {
	s, path := open(t)
	put(t, s, BucketSys, "a", []byte("1"))
	select {
	case <-s.Doubt():
		t.Fatal("in doubt from the start")
	default:
	}
	s.SetCommit(func(commit func() error) error { return errors.Join(commit(), errDisk) })
	err := s.Update(func(tx *Tx) error { return tx.Put(BucketSys, "a", []byte("2")) })
	if !errors.Is(err, ErrInDoubt) || Undone("x", err) != "x.in-doubt" {
		t.Fatalf("%v", err)
	}
	select {
	case <-s.Doubt():
	default:
		t.Fatal("nobody is told to stop")
	}
	called := false
	if err := s.Update(func(*Tx) error { called = true; return nil }); !errors.Is(err, ErrInDoubt) || called {
		t.Fatalf("another change after that: %v", err)
	}
	if err := s.Scrub(); err != nil && !errors.Is(err, ErrInDoubt) {
		t.Fatal(err)
	}
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.InDoubt() || string(get(t, s, BucketSys, "a")) != "2" {
		t.Fatal("the next start does not go by what is there")
	}
}

func secret(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func onDisk(t *testing.T, path string, what []byte) bool {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Contains(b, what[:min(len(what), 64)])
}

func TestScrub(t *testing.T) {
	s, path := open(t)
	for i := 0; i < 200; i++ {
		put(t, s, BucketAccounts, fmt.Sprintf("a%03d@corp.example", i), []byte(hex.EncodeToString(secret(t, 100))))
	}
	old, gone := secret(t, 3000), secret(t, 500)
	put(t, s, BucketSys, "keyring", old)
	put(t, s, BucketVault, "pwr/root", gone)
	if s.ScrubDue() || s.Scrub() != nil {
		t.Fatal("something to scrub, though nothing was taken out")
	}
	put(t, s, BucketSys, "keyring", secret(t, 3000))
	for i := 0; i < 20; i++ {
		put(t, s, BucketAcctAux, "n", []byte{byte(i)})
	}
	if !onDisk(t, path, old) {
		t.Skip("the library writes over what is not needed by itself now; this is not needed any more")
	}
	// A change that does not happen leaves no note.
	s.Update(func(tx *Tx) error { return errors.Join(tx.Scrub(), errDisk) })
	if s.ScrubDue() {
		t.Fatal("a note of a change that did not happen")
	}
	if err := s.Update(func(tx *Tx) error { return errors.Join(tx.Scrub(), tx.Delete(BucketVault, "pwr/root")) }); err != nil {
		t.Fatal(err)
	}
	was := filepath.Join(filepath.Dir(path), "was")
	if err := os.Link(path, was); err != nil {
		t.Fatal(err)
	}
	// While somebody reads a snapshot it waits, and the note stays.
	snap, err := s.Snapshot(func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer func(d time.Duration) { scrubWait = d }(scrubWait)
	scrubWait = 20 * time.Millisecond
	if err := s.Scrub(); err == nil || !s.ScrubDue() || !onDisk(t, path, old) {
		t.Fatalf("scrubbed under a reader: %v", err)
	}
	snap.Close()
	snap.Close() // twice is once
	if err := s.Scrub(); err != nil {
		t.Fatal(err)
	}
	if s.ScrubDue() || onDisk(t, path, old) || onDisk(t, path, gone) {
		t.Fatal("what was taken out is still in the file")
	}
	b, err := os.ReadFile(was)
	if err != nil || len(b) == 0 || len(bytes.Trim(b, "\x00")) != 0 {
		t.Fatalf("the old file still holds something: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the new file: %v %v", fi, err)
	}
	if _, err := os.Stat(path + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file was left behind")
	}
	// Everything else is there, and what is written now goes into the file
	// that is there now.
	put(t, s, BucketSys, "after", []byte("yes"))
	s.Close()
	if err := Check(path); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	n := 0
	s.View(func(tx *Tx) error { return tx.ForEach(BucketAccounts, func(string, []byte) error { n++; return nil }) })
	if n != 200 || string(get(t, s, BucketSys, "after")) != "yes" || get(t, s, BucketVault, "pwr/root") != nil || s.ScrubDue() {
		t.Fatalf("%d accounts are left", n)
	}
	// Whatever is deleted of a person or a secret is noted by itself.
	for _, b := range []string{BucketAccounts, BucketRequests, BucketVault, BucketMail} {
		s.Update(func(tx *Tx) error { return tx.Delete(b, "x") })
		if !s.ScrubDue() || s.Scrub() != nil || s.ScrubDue() {
			t.Errorf("deleting from %s", b)
		}
	}
	s.Update(func(tx *Tx) error { return tx.Delete(BucketAcctAux, "n") })
	if s.ScrubDue() {
		t.Error("a session that ended is not worth it")
	}
}

// If the new file cannot be made the old one stays in use.
func TestScrubFails(t *testing.T) {
	s, path := open(t)
	put(t, s, BucketVault, "a", []byte("1"))
	s.Update(func(tx *Tx) error { return tx.Scrub() })
	if err := os.MkdirAll(filepath.Join(path+".new", "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	if s.Scrub() == nil || s.InDoubt() || !s.ScrubDue() {
		t.Fatal("scrubbed without a place for the new file")
	}
	put(t, s, BucketVault, "b", []byte("2"))
	if string(get(t, s, BucketVault, "b")) != "2" {
		t.Fatal("the store is not in use any more")
	}
}

// Changes, reads, snapshots and scrubs at the same time: nothing is lost.
func TestScrubUnderLoad(t *testing.T) {
	s, path := open(t)
	const workers, each = 4, 60
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Go(func() {
			for i := 0; i < each; i++ {
				if err := s.Update(func(tx *Tx) error {
					return errors.Join(tx.Put(BucketVault, fmt.Sprintf("%d/%d", w, i), []byte("x")), tx.Scrub())
				}); err != nil {
					t.Error(err)
				}
				s.View(func(tx *Tx) error { tx.Get(BucketSys, "a"); return nil })
				if i%20 == 0 {
					if snap, err := s.Snapshot(func() error { return nil }); err != nil {
						t.Error(err)
					} else {
						snap.Close()
					}
				}
			}
		})
	}
	stop, done := make(chan bool), make(chan int)
	go func() {
		n := 0
		for {
			select {
			case <-stop:
				done <- n
				return
			default:
				if s.Scrub() == nil {
					n++
				}
			}
		}
	}()
	wg.Wait()
	close(stop)
	if n := <-done; n == 0 {
		t.Error("it was never scrubbed")
	}
	s.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	n := 0
	s.View(func(tx *Tx) error { return tx.ForEach(BucketVault, func(string, []byte) error { n++; return nil }) })
	if n != workers*each {
		t.Fatalf("%d of %d changes are left", n, workers*each)
	}
}

// The file grows past what it was mapped with while a backup is read from
// it. Nobody waits for the backup to end.
func TestGrowsWhileItIsRead(t *testing.T) {
	s, _ := open(t)
	snap, err := s.Snapshot(func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	done := make(chan error, 1)
	go func() {
		var err error
		for i := 0; i < 64 && err == nil; i++ {
			err = s.Update(func(tx *Tx) error { return tx.Put(BucketVault, fmt.Sprint(i), make([]byte, 64<<10)) })
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("a change waits for a backup that is being read")
	}
}
