package backup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
)

type told struct {
	n   int
	err error
}

func (r *rig) runner(told *told) (*Runner, string) {
	r.t.Helper()
	dir := filepath.Join(r.t.TempDir(), "backups")
	if err := os.Mkdir(dir, 0o700); err != nil {
		r.t.Fatal(err)
	}
	run, err := NewRunner(Config{Store: r.store, Audit: r.log, Core: r.core, Conf: []byte("{}"), Version: "1",
		Dir: dir, At: DefaultAt, Keep: 3, Work: r.dir, Now: r.now, Logf: r.t.Logf,
		Failed: func(kms.Actor, string) error { told.n++; return told.err }})
	if err != nil {
		r.t.Fatal(err)
	}
	return run, dir
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	all, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range all {
		out = append(out, e.Name())
	}
	return out
}

func TestBackupsAreMadeWhenTheyAreDue(t *testing.T) {
	r := newRig(t)
	told := &told{}
	run, dir := r.runner(told)
	due := func(want bool, why string) {
		t.Helper()
		if run.Due() != want {
			t.Fatalf("%s: due is %v", why, !want)
		}
	}
	due(true, "there is none yet")
	last, err := run.Make(tester)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(t, dir); len(got) != 1 || got[0] != last.File {
		t.Fatalf("in the directory: %v, made: %s", got, last.File)
	}
	if fi, err := os.Stat(filepath.Join(dir, last.File)); err != nil || fi.Mode().Perm() != 0o600 || fi.Size() != last.Size {
		t.Fatalf("the file: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "backup.tmp")); !os.IsNotExist(err) {
		t.Error("the copy it was made from was left behind")
	}
	if known, err := run.Last(); err != nil || known.File != last.File || !known.At.Equal(last.At) {
		t.Errorf("what is known: %+v %v", known, err)
	}
	if !strings.Contains(r.audit(), `"action":"sys.backup","target":"`+last.File+`","outcome":"ok"`) {
		t.Error("the backup is not on record")
	}
	due(false, "one was just made")
	r.clock = r.clock.Add(59 * time.Minute)
	due(false, "it is 01:59")
	r.clock = r.clock.Add(time.Minute)
	due(true, "it is 02:00")
	if _, err := run.Make(tester); err != nil {
		t.Fatal(err)
	}
	due(false, "today's was made")

	// A key that is in no backup is lost with the disk.
	r.clock = r.clock.Add(time.Minute)
	if _, err := r.core.RotateKey(tester, kms.VaultKey("kr")); err != nil {
		t.Fatal(err)
	}
	due(true, "a key was rotated")
	if _, err := run.Make(tester); err != nil {
		t.Fatal(err)
	}
	due(false, "the new key is in one")

	r.clock = r.clock.Add(24 * time.Hour)
	if err := r.core.Seal(tester); err != nil {
		t.Fatal(err)
	}
	due(false, "the key node is sealed")
	if _, err := run.Make(tester); !errors.Is(err, kms.ErrSealed) {
		t.Errorf("a sealed key node: %v", err)
	}
	if err := run.Start(tester); !errors.Is(err, kms.ErrSealed) {
		t.Errorf("a sealed key node: %v", err)
	}
	r.unseal()
	due(true, "the one of today was missed")
	if told.n != 0 {
		t.Errorf("%d mails about failures that were none", told.n)
	}
}

func TestOldBackupsGo(t *testing.T) {
	r := newRig(t)
	run, dir := r.runner(&told{})
	// What is not this key node's own backup is none of its business.
	others := []string{"dvc-kms-us-20200101T000000Z.backup", "notes.txt", "dvc-kms-kr-20200101T000000Z.backup.old"}
	for _, n := range others {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var made []string
	for range 5 {
		r.clock = r.clock.Add(24 * time.Hour)
		last, err := run.Make(tester)
		if err != nil {
			t.Fatal(err)
		}
		made = append(made, last.File)
	}
	got := strings.Join(names(t, dir), " ")
	for i, n := range made {
		if strings.Contains(got, n) != (i >= 2) {
			t.Errorf("%s of 5 with 3 kept: %s", n, got)
		}
	}
	for _, n := range others {
		if !strings.Contains(got, n) {
			t.Errorf("%s was removed", n)
		}
	}
	run.cfg.Keep = 0
	r.clock = r.clock.Add(24 * time.Hour)
	if _, err := run.Make(tester); err != nil {
		t.Fatal(err)
	}
	if n := len(names(t, dir)); n != len(others)+4 {
		t.Errorf("%d files with none to be removed", n)
	}
}

func TestAFailureIsToldOnceADay(t *testing.T) {
	r := newRig(t)
	told := &told{}
	run, dir := r.runner(told)
	good, err := run.Make(tester)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	r.clock = r.clock.Add(24 * time.Hour)
	if _, err := run.Make(tester); err == nil {
		t.Fatal("a backup into a directory that is not there")
	}
	last, err := run.Last()
	if err != nil || told.n != 1 || !last.FailedAt.Equal(r.clock) || last.Reason == "" || last.File != good.File || !last.At.Equal(good.At) {
		t.Fatalf("after a failure: %+v, %d mails, %v", last, told.n, err)
	}
	if !strings.Contains(r.audit(), `"action":"sys.backup","outcome":"error"`) {
		t.Error("the failure is not on record")
	}
	if run.Due() {
		t.Error("it is tried again at once")
	}
	for range 23 {
		r.clock = r.clock.Add(time.Hour)
		if !run.Due() {
			t.Fatal("it is not tried again")
		}
		run.Make(tester)
	}
	if told.n != 1 {
		t.Errorf("%d mails in a day", told.n)
	}
	r.clock = r.clock.Add(time.Hour)
	run.Make(tester)
	if told.n != 2 {
		t.Errorf("%d mails after a day", told.n)
	}
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	r.clock = r.clock.Add(time.Hour)
	if _, err := run.Make(tester); err != nil {
		t.Fatal(err)
	}
	if last, _ := run.Last(); !last.FailedAt.IsZero() || last.Reason != "" {
		t.Errorf("after it worked again: %+v", last)
	}
	// The next failure is news again.
	run.failed(tester, "again")
	if told.n != 3 {
		t.Errorf("a new failure was not told: %d", told.n)
	}
}

// No record, no backup.
func TestABackupThatIsNotOnRecordIsNotKept(t *testing.T) {
	r := newRig(t)
	run, dir := r.runner(&told{})
	r.log.Close()
	if _, err := run.Make(tester); err == nil {
		t.Fatal("a backup without an audit log")
	}
	if got := names(t, dir); len(got) != 0 {
		t.Errorf("left behind: %v", got)
	}
	if last, err := run.Last(); err != nil || !last.At.IsZero() {
		t.Errorf("what is known: %+v %v", last, err)
	}
}

func TestOneBackupAtATime(t *testing.T) {
	r := newRig(t)
	run, _ := r.runner(&told{})
	run.busy.Lock()
	if _, err := run.Make(tester); !errors.Is(err, ErrBusy) {
		t.Errorf("a second one: %v", err)
	}
	if err := run.Start(tester); !errors.Is(err, ErrBusy) || !run.Running() {
		t.Errorf("a second one: %v", err)
	}
	run.busy.Unlock()
	if err := run.Start(tester); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); run.Running(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it does not end")
		}
	}
	if last, err := run.Last(); err != nil || last.File == "" {
		t.Fatalf("%+v %v", last, err)
	}
}

func TestRunnerConfig(t *testing.T) {
	r := newRig(t)
	good := Config{Store: r.store, Audit: r.log, Core: r.core, Dir: "/backups", At: "23:59", Work: r.dir}
	if _, err := NewRunner(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"no store":       func(c *Config) { c.Store = nil },
		"relative":       func(c *Config) { c.Dir = "backups" },
		"no directory":   func(c *Config) { c.Dir = "" },
		"24:00":          func(c *Config) { c.At = "24:00" },
		"2:00":           func(c *Config) { c.At = "2:00" },
		"no time of day": func(c *Config) { c.At = "" },
		"keep below 0":   func(c *Config) { c.Keep = -1 },
	} {
		c := good
		change(&c)
		if _, err := NewRunner(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
