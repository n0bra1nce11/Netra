package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

const secret = "SYNTHETICs3cr3tVALUE"

var t0 = time.Unix(1800000000, 0).UTC()

func open(t *testing.T, dir string, l Limits) *Store {
	t.Helper()
	s, err := Open(t.Context(), dir, l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func state(t *testing.T) string { return filepath.Join(t.TempDir(), "state") }

func ev() model.Evidence {
	return model.Evidence{Method: model.MethodHTTP, Source: model.SourceNative, ObservedAt: t0, ScopeDigest: "d", Vantage: "v", Confidence: model.ConfidenceObserved}
}

func run(i int) (model.Run, []model.Observation, model.Coverage) {
	r := model.Run{ID: fmt.Sprintf("run%04d", i), Source: model.SourceNative, State: model.JobCompleted, NetworkID: "n", StartedAt: t0.Add(time.Duration(i) * time.Hour), FinishedAt: t0.Add(time.Duration(i)*time.Hour + time.Minute)}
	c := model.Coverage{NetworkID: "n", Interface: "test0", Targets: []model.TargetCoverage{{Address: "10.0.0.5", Host: model.HostReachable, Open: []uint16{80}}}}
	o := model.Observation{ID: "o1", Kind: model.KindWeb, Address: "10.0.0.5", Port: 80, Protocol: "tcp", State: model.PortOpen, Web: &model.WebEvidence{Scheme: "http", Status: 200, Title: "T"}, Evidence: ev()}
	return r, []model.Observation{o}, c
}

func save(t *testing.T, s *Store, i int) {
	t.Helper()
	r, o, c := run(i)
	if err := s.SaveRun(t.Context(), r, o, c); err != nil {
		t.Fatal(err)
	}
}

func TestRoundTrip(t *testing.T) {
	dir := state(t)
	s := open(t, dir, DefaultLimits())
	save(t, s, 1)
	s.Close()
	s = open(t, dir, DefaultLimits())
	r, err := s.Run(t.Context(), "run0001")
	if err != nil || r.Coverage.State("10.0.0.5", 80) != model.PortOpen || r.Observations != 1 || !r.StartedAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("%+v %v", r, err)
	}
	o, err := s.Observations(t.Context(), "run0001")
	if err != nil || len(o) != 1 || o[0].Web.Title != "T" {
		t.Errorf("%+v %v", o, err)
	}
	if _, err := s.Run(t.Context(), "absent"); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
}

func TestPrivatePathsAndSymlink(t *testing.T) {
	dir := state(t)
	s := open(t, dir, DefaultLimits())
	save(t, s, 1)
	if err := s.Backup(t.Context(), filepath.Join(dir, "backups", "b.db")); err != nil {
		t.Fatal(err)
	}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, _ error) error {
		i, _ := d.Info()
		want := fs.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if i.Mode().Perm() != want {
			t.Errorf("%s has mode %o", p, i.Mode().Perm())
		}
		return nil
	})
	s.Close()
	for name, prepare := range map[string]func(root string) string{
		"directory is a symlink": func(root string) string {
			os.Mkdir(filepath.Join(root, "real"), 0o700)
			os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "s"))
			return filepath.Join(root, "s")
		},
		"directory is open to others": func(root string) string {
			p := filepath.Join(root, "s")
			os.Mkdir(p, 0o700)
			os.Chmod(p, 0o755)
			return p
		},
		"directory is a file": func(root string) string {
			p := filepath.Join(root, "s")
			os.WriteFile(p, nil, 0o600)
			return p
		},
		"database is a symlink": func(root string) string {
			p := filepath.Join(root, "s")
			os.Mkdir(p, 0o700)
			os.WriteFile(filepath.Join(root, "victim"), nil, 0o600)
			os.Symlink(filepath.Join(root, "victim"), filepath.Join(p, fileName))
			return p
		},
		"wal is a symlink": func(root string) string {
			p := filepath.Join(root, "s")
			os.Mkdir(p, 0o700)
			os.Symlink(filepath.Join(root, "victim"), filepath.Join(p, fileName+"-wal"))
			return p
		},
		"database is readable by others": func(root string) string {
			p := filepath.Join(root, "s")
			os.Mkdir(p, 0o700)
			os.WriteFile(filepath.Join(p, fileName), nil, 0o600)
			os.Chmod(filepath.Join(p, fileName), 0o644)
			return p
		},
		"database is a hard link": func(root string) string {
			p := filepath.Join(root, "s")
			os.Mkdir(p, 0o700)
			os.WriteFile(filepath.Join(root, "victim"), nil, 0o600)
			os.Link(filepath.Join(root, "victim"), filepath.Join(p, fileName))
			return p
		},
	} {
		if s, err := Open(t.Context(), prepare(t.TempDir()), DefaultLimits()); err == nil {
			s.Close()
			t.Errorf("%s: opened", name)
		}
	}
}

func TestTransactionRollback(t *testing.T) {
	s := open(t, state(t), DefaultLimits())
	r, o, c := run(1)
	bad := o[0]
	bad.ID, bad.Address = "o2", "not an address"
	if err := s.SaveRun(t.Context(), r, append(o, bad), c); err == nil {
		t.Fatal("stored an invalid observation")
	}
	if _, err := s.Run(t.Context(), r.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("half a run was kept: %v", err)
	}
	if err := s.SaveRun(t.Context(), r, append(o, o[0]), c); err == nil { // same ID twice fails inside the transaction
		t.Fatal("stored a duplicate")
	}
	if _, err := s.Run(t.Context(), r.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("half a run was kept: %v", err)
	}
}

func TestMigrationBackupRestores(t *testing.T) {
	dir := state(t)
	s := open(t, dir, DefaultLimits())
	save(t, s, 1)
	s.Close()
	good := append(migrations(), "CREATE TABLE extra(x)")
	broken := append(migrations(), "CREATE TABLE extra(x); CREATE TABLE extra(x)")
	if _, err := openWith(t.Context(), dir, DefaultLimits(), broken); err == nil {
		t.Fatal("a broken migration succeeded")
	}
	backups, _ := filepath.Glob(filepath.Join(dir, "backups", "before-migration-*.db"))
	if len(backups) != 1 {
		t.Fatalf("backups: %v", backups)
	}
	s = open(t, dir, DefaultLimits()) // the failed migration left the old version usable
	if _, err := s.Run(t.Context(), "run0001"); err != nil {
		t.Errorf("%v", err)
	}
	save(t, s, 2)
	s.Close()
	if err := Restore(t.Context(), dir, backups[0]); err != nil {
		t.Fatal(err)
	}
	s = open(t, dir, DefaultLimits())
	if _, err := s.Run(t.Context(), "run0001"); err != nil {
		t.Errorf("%v", err)
	}
	if _, err := s.Run(t.Context(), "run0002"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the backup was not restored: %v", err)
	}
	s.Close()
	if kept, _ := filepath.Glob(filepath.Join(dir, "backups", "before-restore-*.db")); len(kept) != 1 {
		t.Errorf("the replaced database was not kept: %v", kept)
	}
	s, err := openWith(t.Context(), dir, DefaultLimits(), good)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(t.Context(), dir, DefaultLimits()); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Errorf("opened a database of a newer version: %v", err)
	}
}

func TestRestoreRefusesBadFilesAndRevokes(t *testing.T) {
	dir := state(t)
	s := open(t, dir, DefaultLimits())
	if err := s.SaveApproval(t.Context(), model.Approval{ID: "a1", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSchedule(t.Context(), model.Schedule{ID: "s1", ApprovalID: "a1", State: model.ScheduleEnabled}); err != nil {
		t.Fatal(err)
	}
	b := filepath.Join(dir, "backups", "x.db")
	if err := s.Backup(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(t.Context(), b); err == nil {
		t.Error("a backup was overwritten")
	}
	s.Close()
	junk := filepath.Join(t.TempDir(), "junk.db")
	os.WriteFile(junk, []byte("not a database at all, but long enough to be read as one"), 0o600)
	other := filepath.Join(t.TempDir(), "other.db")
	db, _ := sql.Open("sqlite", other)
	db.Exec("CREATE TABLE t(x)")
	db.Close()
	for _, bad := range []string{junk, other, filepath.Join(dir, "absent.db")} {
		if err := Restore(t.Context(), dir, bad); err == nil {
			t.Errorf("restored %s", bad)
		}
	}
	if err := Restore(t.Context(), dir, b); err != nil {
		t.Fatal(err)
	}
	s = open(t, dir, DefaultLimits())
	if a, err := s.Approval(t.Context(), "a1"); err != nil || !a.Revoked {
		t.Errorf("an approval survived a restore: %+v %v", a, err)
	}
	if l, err := s.Schedules(t.Context()); err != nil || len(l) != 1 || l[0].State != model.SchedulePaused {
		t.Errorf("a schedule survived a restore: %+v %v", l, err)
	}
}

func TestDBLimitAndCleanupAtLimit(t *testing.T) {
	dir := state(t)
	s := open(t, dir, Limits{MaxBytes: 1 << 20})
	var err error
	n := 0
	for ; n < 5000; n++ {
		r, o, c := run(n)
		o[0].Web.Title = strings.Repeat("ab ", 80)
		if err = s.SaveRun(t.Context(), r, o, c); err != nil {
			break
		}
	}
	if !errors.Is(err, ErrFull) {
		t.Fatalf("after %d runs: %v", n, err)
	}
	if i, _ := os.Stat(filepath.Join(dir, fileName)); i.Size() > 1<<20+reserve {
		t.Errorf("the file has %d bytes", i.Size())
	}
	k, err := s.DeleteRunsBefore(t.Context(), t0.Add(time.Duration(n/2)*time.Hour))
	if err != nil || k == 0 {
		t.Fatalf("cannot clean up a full database: %d %v", k, err)
	}
	save(t, s, 6000)
}

func TestNoAutoDeletion(t *testing.T) {
	dir := state(t)
	s := open(t, dir, DefaultLimits())
	r, o, c := run(1)
	r.StartedAt, r.FinishedAt = time.Unix(1, 0), time.Unix(2, 0) // decades old
	if err := s.SaveRun(t.Context(), r, o, c); err != nil {
		t.Fatal(err)
	}
	save(t, s, 2)
	s.Close()
	s = open(t, dir, DefaultLimits())
	if p, err := s.Runs(t.Context(), model.Query{}); err != nil || p.Total != 2 {
		t.Errorf("%d runs left, %v", p.Total, err)
	}
}

func TestWALBounds(t *testing.T) {
	dir := state(t)
	s := open(t, dir, DefaultLimits())
	for i := range 40 {
		r, o, c := run(i)
		for j := range 300 {
			x := o[0]
			x.ID = fmt.Sprintf("p%d", j)
			o = append(o, x)
		}
		if err := s.SaveRun(t.Context(), r, o, c); err != nil {
			t.Fatal(err)
		}
	}
	if i, err := os.Stat(filepath.Join(dir, fileName+"-wal")); err == nil && i.Size() > walLimit {
		t.Errorf("the write-ahead log has %d bytes", i.Size())
	}
}

func TestConcurrentAccess(t *testing.T) {
	dir := state(t)
	a, b := open(t, dir, DefaultLimits()), open(t, dir, DefaultLimits()) // two processes, in effect
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			s := a
			if i%2 == 1 {
				s = b
			}
			r, o, c := run(i)
			if err := s.SaveRun(context.Background(), r, o, c); err != nil {
				t.Error(err)
			}
			if _, err := s.Runs(context.Background(), model.Query{}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if p, _ := a.Runs(t.Context(), model.Query{}); p.Total != 40 {
		t.Errorf("%d runs", p.Total)
	}
}

// Even if every earlier layer forgot to, storage redacts.
func TestNoSyntheticSecretAtRest(t *testing.T) {
	dir := state(t)
	s := open(t, dir, DefaultLimits())
	r, o, c := run(1)
	r.Error = "failed: password=" + secret
	c.Reason = "token=" + secret
	o[0].Hostname = "x?token=" + secret
	o[0].Evidence.Note = "Bearer " + secret
	o[0].Web = &model.WebEvidence{Scheme: "http", Title: "password=" + secret, RedirectTo: "http://u:" + secret + "@h.test/?a=" + secret,
		Headers: map[string]string{"server": "x token=" + secret, "set-cookie": secret, "authorization": secret}, Technologies: []string{"key api_key=" + secret},
		Certificate: &model.Certificate{Subject: "token=" + secret, Names: []string{"password=" + secret}}}
	if err := s.SaveRun(t.Context(), r, o, c); err != nil {
		t.Fatal(err)
	}
	s.Close()
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, _ error) error {
		if !d.IsDir() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(secret)) {
				t.Errorf("%s holds the secret", p)
			}
		}
		return nil
	})
}

func TestPageLimit(t *testing.T) {
	s := open(t, state(t), DefaultLimits())
	for i := range 12 {
		save(t, s, i)
	}
	p, err := s.Runs(t.Context(), model.Query{Limit: 5, Offset: 10})
	if err != nil || len(p.Items) != 2 || p.Total != 12 || p.Items[1].ID != "run0000" { // newest first
		t.Errorf("%+v %v", p, err)
	}
	if p, _ := s.Runs(t.Context(), model.Query{Limit: 1 << 30, Offset: -5}); p.Limit != model.MaxPage || p.Offset != 0 {
		t.Errorf("limit %d offset %d", p.Limit, p.Offset)
	}
	if p, err := s.Runs(t.Context(), model.Query{Offset: 1000}); err != nil || p.Items == nil || len(p.Items) != 0 {
		t.Errorf("an empty page must be an empty list: %+v %v", p, err)
	}
}

func TestApplicationsAndLinks(t *testing.T) {
	s := open(t, state(t), DefaultLimits())
	r, o, c := run(1)
	e := model.Endpoint{ID: "e1", NetworkID: "n", Scheme: "http", Address: "10.0.0.5", Port: 80, URL: "http://10.0.0.5/", Web: *o[0].Web}
	if err := s.SaveScan(t.Context(), Scan{Run: r, Observations: o, Coverage: c, Endpoints: []model.Endpoint{e}}); err != nil {
		t.Fatal(err)
	}
	app := model.Application{ID: "app1", Name: "Wiki", Owner: "me"}
	if err := s.UpsertApplication(t.Context(), app); err != nil {
		t.Fatal(err)
	}
	if err := s.Link(t.Context(), "app1", "e1", "production", t0); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][2]string{{"app1", "absent"}, {"absent", "e1"}} {
		if err := s.Link(t.Context(), bad[0], bad[1], "", t0); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v: %v", bad, err)
		}
	}
	p, err := s.Applications(t.Context(), model.Query{Search: "wiki"})
	if err != nil || p.Total != 1 || len(p.Items[0].Links) != 1 || p.Items[0].Links[0].Environment != "production" {
		t.Fatalf("%+v %v", p, err)
	}
	app.Name = "Team wiki" // an edit keeps the links
	if err := s.UpsertApplication(t.Context(), app); err != nil {
		t.Fatal(err)
	}
	if p, _ = s.Applications(t.Context(), model.Query{}); len(p.Items[0].Links) != 1 || p.Items[0].Name != "Team wiki" {
		t.Errorf("%+v", p.Items)
	}
	if err := s.Unlink(t.Context(), "app1", "e1", t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlink(t.Context(), "app1", "e1", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
	ends, err := s.Endpoints(t.Context(), model.Query{})
	if err != nil || ends.Total != 1 {
		t.Errorf("unlinking removed the endpoint: %+v %v", ends, err)
	}
	if ob, _ := s.Observations(t.Context(), "run0001"); len(ob) != 1 {
		t.Error("unlinking removed evidence")
	}
	h, err := s.Annotations(t.Context(), "application:app1")
	if err != nil || len(h) < 4 {
		t.Errorf("history: %+v %v", h, err)
	}
}

// A database from before networks had names gets the table.
func TestOlderDatabaseIsMigrated(t *testing.T) {
	dir := state(t)
	s, err := openWith(t.Context(), dir, DefaultLimits(), migrations()[:1])
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, DefaultLimits())
	if n, err := s.NetworkNames(t.Context()); err != nil || len(n) != 0 {
		t.Errorf("%v %v", err, n)
	}
}

func TestNetworkNamesAreUnique(t *testing.T) {
	s := open(t, state(t), DefaultLimits())
	for _, id := range []string{"a", "b"} {
		if _, err := s.db.Exec("INSERT INTO runs(id, started_at, source, state, network_id, search, doc) VALUES(?1, 1, 'native', 'done', ?1, '', '{}')", id); err != nil {
			t.Fatal(err)
		}
	}
	for range 20 {
		var wg sync.WaitGroup
		for _, id := range []string{"a", "b"} {
			if err := s.NameNetwork(t.Context(), id, "", time.Now()); err != nil {
				t.Fatal(err)
			}
			wg.Go(func() { _ = s.NameNetwork(t.Context(), id, "Büro", time.Now()) })
		}
		wg.Wait()
		if n, err := s.NetworkNames(t.Context()); err != nil || len(n) != 1 {
			t.Fatalf("%v %v", err, n)
		}
	}
}

// Development builds before the release had the table already in version 1.
func TestDatabaseOfADevelopmentBuildOpens(t *testing.T) {
	dir := state(t)
	s, err := openWith(t.Context(), dir, DefaultLimits(), []string{migrations()[0] + migrations()[1]})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, DefaultLimits())
	b := filepath.Join(t.TempDir(), "b.db")
	if err := s.Backup(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err := Restore(t.Context(), dir, b); err != nil {
		t.Errorf("its backup is refused: %v", err)
	}
}
