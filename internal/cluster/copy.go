package cluster

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"

	"github.com/hashicorp/raft"

	"github.com/noainred/thedvc_kms/internal/storage"
)

// A member that is new, or was away for too long, is given the whole store
// and the whole audit log. They are read as they are at that moment. A copy
// made beforehand would be one more place in which what was deleted
// remains.
//
// The library knows this as snapshots. Of one of its own it only keeps up
// to where it goes; see snapMeta. The store and the log may be ahead of
// that. What comes again after it is passed over (storage.Store.Follow,
// audit.Log.Follow).

const (
	copyMagic = "dvc-cluster-copy/1\n"
	copyHead  = len(copyMagic) + 16
	fileCopy  = "cluster.received" // what is received
	fileStore = "kms.db.received"  // the store of it, before it takes its place
)

var errCopy = errors.New("cluster: what another member sent is damaged")

// copies is raft.SnapshotStore.
type copies struct{ *follower }

func (c copies) List() ([]*raft.SnapshotMeta, error) {
	m, err := c.log.snap()
	if m == nil || err != nil {
		return nil, err
	}
	return []*raft.SnapshotMeta{m.meta()}, nil
}

func (m *snapMeta) meta() *raft.SnapshotMeta {
	return &raft.SnapshotMeta{Version: m.Version, ID: fmt.Sprintf("%d-%d", m.Term, m.Index), Index: m.Index, Term: m.Term,
		Configuration: m.Members, ConfigurationIndex: m.MembersI}
}

// Open returns the store and the log as they are now.
func (c copies) Open(string) (*raft.SnapshotMeta, io.ReadCloser, error) {
	m, err := c.log.snap()
	if err != nil {
		return nil, nil, err
	}
	if m == nil {
		return nil, nil, errors.New("cluster: there is no snapshot")
	}
	meta := m.meta()
	if m.Received != "" {
		f, err := os.Open(filepath.Join(c.dir, fileCopy))
		if err != nil {
			return nil, nil, fmt.Errorf("cluster: %w", err)
		}
		return meta, f, nil
	}
	// The store first. The log then has the record of everything in it.
	st, err := c.store.Live()
	if err != nil {
		return nil, nil, err
	}
	log, err := c.audit.Snapshot()
	if err != nil {
		st.Close()
		return nil, nil, err
	}
	head := make([]byte, 0, copyHead)
	head = append(head, copyMagic...)
	head = binary.BigEndian.AppendUint64(head, uint64(st.Size()))
	head = binary.BigEndian.AppendUint64(head, uint64(log.Size))
	meta.Size = int64(copyHead) + st.Size() + log.Size + sha256.Size
	r, w := io.Pipe()
	go func() {
		defer st.Close()
		defer log.Close()
		sum := sha256.New()
		out := io.MultiWriter(w, sum)
		_, err := out.Write(head)
		if err == nil {
			_, err = st.WriteTo(out)
		}
		if err == nil {
			_, err = io.Copy(out, log.Reader())
		}
		if err == nil {
			_, err = w.Write(sum.Sum(nil))
		}
		w.CloseWithError(err)
	}()
	return meta, r, nil
}

// Create returns where the library says up to where the store and the log
// are, or writes those of another member.
func (c copies) Create(version raft.SnapshotVersion, index, term uint64, members raft.Configuration, membersIndex uint64, _ raft.Transport) (raft.SnapshotSink, error) {
	return &sink{c: c, m: snapMeta{Version: version, Index: index, Term: term, Members: members, MembersI: membersIndex}}, nil
}

type sink struct {
	c copies
	m snapMeta
	f *os.File
}

func (s *sink) ID() string { return s.m.meta().ID }

func (s *sink) Write(b []byte) (int, error) {
	if s.f == nil {
		f, err := os.OpenFile(filepath.Join(s.c.dir, fileCopy), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return 0, fmt.Errorf("cluster: %w", err)
		}
		s.f = f
	}
	return s.f.Write(b)
}

func (s *sink) Close() error {
	if s.f != nil {
		err := errors.Join(s.f.Sync(), s.f.Close(), syncDir(s.c.dir))
		if err == nil {
			_, err = readCopy(filepath.Join(s.c.dir, fileCopy))
		}
		if err != nil {
			return errors.Join(err, discard(filepath.Join(s.c.dir, fileCopy)))
		}
		s.m.Received = fileCopy
	}
	err := s.c.log.setSnap(s.m)
	if errors.Is(err, errOlder) {
		return errors.Join(err, discard(filepath.Join(s.c.dir, fileCopy)))
	}
	return err
}

func (s *sink) Cancel() error {
	if s.f == nil {
		return nil
	}
	return errors.Join(s.f.Close(), discard(s.f.Name()))
}

type parts struct{ store, audit int64 }

// readCopy reads all of what was received and says how much of it is what.
func readCopy(path string) (p parts, err error) {
	f, err := os.Open(path)
	if err != nil {
		return p, fmt.Errorf("cluster: %w", err)
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	head := make([]byte, copyHead)
	if _, err := io.ReadFull(r, head); err != nil || !bytes.HasPrefix(head, []byte(copyMagic)) {
		return p, errCopy
	}
	p.store = int64(binary.BigEndian.Uint64(head[len(copyMagic):]))
	p.audit = int64(binary.BigEndian.Uint64(head[len(copyMagic)+8:]))
	if p.store < 0 || p.audit < 0 || p.store > 1<<50 || p.audit > 1<<50 {
		return p, errCopy
	}
	sum := hash.Hash(sha256.New())
	sum.Write(head)
	if _, err := io.CopyN(sum, r, p.store+p.audit); err != nil {
		return p, errCopy
	}
	want, err := io.ReadAll(io.LimitReader(r, sha256.Size+1))
	if err != nil || !bytes.Equal(want, sum.Sum(nil)) {
		return p, errCopy
	}
	return p, nil
}

// install puts what was received in the place of the store and the log, if
// there is something. It can be done again from the start after a crash at
// any moment.
func (f *follower) install() error {
	m, err := f.log.snap()
	if err != nil || m == nil || m.Received == "" {
		return err
	}
	path, storePath := filepath.Join(f.dir, fileCopy), filepath.Join(f.dir, fileStore)
	p, err := readCopy(path)
	if err != nil {
		return err
	}
	from, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	defer from.Close()
	to, err := os.OpenFile(storePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	_, err = io.Copy(to, io.NewSectionReader(from, int64(copyHead), p.store))
	if err = errors.Join(err, to.Sync(), to.Close()); err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	// Both are looked at before either takes its place.
	if err := storage.Check(storePath); err != nil {
		return err
	}
	kept, err := f.audit.Replace(io.NewSectionReader(from, int64(copyHead)+p.store, p.audit))
	if err != nil {
		return err
	}
	if kept != "" {
		f.other(kept)
	}
	if err := f.store.Replace(storePath); err != nil {
		return err
	}
	if err := f.log.installed(*m); err != nil {
		return err
	}
	return discard(path)
}

// leftovers clears away what a crash left in the middle of receiving or of
// writing anew. What was received in full has taken its place by now.
func leftovers(dir string) error {
	return errors.Join(discard(filepath.Join(dir, fileCopy)), discard(filepath.Join(dir, fileStore)), discard(filepath.Join(dir, fileLog+".new")))
}
