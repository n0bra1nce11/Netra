// Package storage keeps runs, evidence and the inventory in one private
// SQLite database. It redacts and validates again whatever it is given.
package storage

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	_ "modernc.org/sqlite" // the database driver, in pure Go

	"github.com/n0bra1nce11/Netra/internal/model"
)

// Errors callers distinguish.
var (
	ErrNotFound = errors.New("not found")
	ErrBaseline = errors.New("the run is a baseline; choose another baseline or remove it first")
	ErrInUse    = errors.New("the database is in use by another Netra process")
	ErrFull     = errors.New("the storage limit is reached; delete old runs or raise max_database_bytes")
)

const (
	fileName = "netra.db"
	// reserve is what the file may grow beyond the limit, so that deleting
	// still works when the limit is reached.
	reserve = 8 << 20
	// walLimit is the size the write-ahead log is cut back to.
	walLimit  = 32 << 20
	freeSpace = 64 << 20 // left free on the disk by backups
)

// Limits bounds the database.
type Limits struct{ MaxBytes int64 }

// DefaultLimits returns the approved default.
func DefaultLimits() Limits { return Limits{MaxBytes: 2 << 30} }

// Store is an open database.
type Store struct {
	db     *sql.DB
	lock   *os.File // held shared while the database is open
	dir    string
	limits Limits
}

//go:embed migrations/*.sql
var migrationFiles embed.FS

func migrations() []string {
	names, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		panic(err)
	}
	slices.Sort(names)
	var out []string
	for _, n := range names {
		b, err := migrationFiles.ReadFile(n)
		if err != nil {
			panic(err)
		}
		out = append(out, string(b))
	}
	return out
}

// Open opens or creates the database in dir. The directory and files must be
// private to the user; anything else is refused rather than repaired.
func Open(ctx context.Context, dir string, l Limits) (*Store, error) {
	return openWith(ctx, dir, l, migrations())
}

func openWith(ctx context.Context, dir string, l Limits, steps []string) (*Store, error) {
	if err := PrivateDir(dir); err != nil {
		return nil, err
	}
	if err := PrivateDir(filepath.Join(dir, "backups")); err != nil {
		return nil, err
	}
	use, err := flock(ctx, filepath.Join(dir, useLock), syscall.LOCK_SH, 0)
	if err != nil {
		return nil, err
	}
	s, err := openLocked(ctx, dir, l, steps)
	if err != nil {
		use.Close()
		return nil, err
	}
	s.lock = use
	return s, nil
}

// checkFiles refuses database files that are not private to the user.
func checkFiles(path string) error {
	for _, side := range []string{"", "-wal", "-shm", "-journal"} {
		if err := privateFile(path+side, false); err != nil {
			return err
		}
	}
	return nil
}

func openLocked(ctx context.Context, dir string, l Limits, steps []string) (*Store, error) {
	path := filepath.Join(dir, fileName)
	if err := checkFiles(path); err != nil {
		return nil, err
	}
	first, err := flock(ctx, filepath.Join(dir, openLock), syscall.LOCK_EX, lockWait)
	if err != nil {
		return nil, err
	}
	defer first.Close()
	if err := privateFile(path, true); err != nil {
		return nil, err
	}
	db, err := connect(path, l)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, dir: dir, limits: l}
	if err := s.migrate(ctx, steps); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func connect(path string, l Limits) (*sql.DB, error) {
	q := url.Values{"_txlock": {"immediate"}, "_pragma": {
		"busy_timeout(10000)", "journal_mode(WAL)", "synchronous(NORMAL)", "foreign_keys(1)", "trusted_schema(0)", "secure_delete(1)",
		"temp_store(MEMORY)", "wal_autocheckpoint(1000)", fmt.Sprintf("journal_size_limit(%d)", walLimit/2),
		fmt.Sprintf("max_page_count(%d)", (l.MaxBytes+reserve)/4096),
	}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	return db, nil
}

func ownedByUser(i fs.FileInfo) bool {
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// PrivateDir creates a directory only the user can enter, or checks that an
// existing one is.
func PrivateDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	i, err := os.Lstat(dir)
	switch {
	case err != nil:
		return err
	case !i.IsDir():
		return fmt.Errorf("%s is not a directory", dir)
	case !ownedByUser(i):
		return fmt.Errorf("%s belongs to another user", dir)
	case i.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s is open to other users; run: chmod 700 %s", dir, dir)
	}
	return nil
}

// privateFile checks a file, and creates it if asked to.
func privateFile(path string, create bool) error {
	i, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		if !create {
			return nil
		}
		f, cerr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if cerr == nil {
			return f.Close()
		}
		if !errors.Is(cerr, fs.ErrExist) {
			return cerr
		}
		i, err = os.Lstat(path) // another process was faster
	}
	if err != nil {
		return err
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	switch {
	case !i.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", path)
	case !ownedByUser(i):
		return fmt.Errorf("%s belongs to another user", path)
	case i.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s is open to other users; run: chmod 600 %s", path, path)
	case !ok || st.Nlink != 1:
		return fmt.Errorf("%s has more than one name", path)
	}
	return nil
}

func (s *Store) migrate(ctx context.Context, steps []string) error {
	var v int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	if v > len(steps) {
		return errors.New("the database was written by a newer version of Netra")
	}
	if v == len(steps) {
		return nil
	}
	backup := ""
	if v > 0 {
		backup = filepath.Join(s.dir, "backups", fmt.Sprintf("before-migration-%d-%s.db", v, stamp()))
		if err := s.Backup(ctx, backup); err != nil {
			return fmt.Errorf("back up before migration: %w", err)
		}
	}
	err := s.tx(ctx, func(tx *sql.Tx) error {
		// Another process may have been first.
		if err := tx.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
			return err
		}
		for ; v < len(steps); v++ {
			if _, err := tx.Exec(steps[v]); err != nil {
				return err
			}
		}
		_, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", len(steps)))
		return err
	})
	if err != nil {
		if backup != "" {
			return fmt.Errorf("migration failed, nothing was changed; a backup is at %s: %w", backup, err)
		}
		return fmt.Errorf("create database: %w", err)
	}
	return nil
}

func stamp() string { return time.Now().UTC().Format("20060102T150405.000000000") }

// Close closes the database.
func (s *Store) Close() error {
	err := s.db.Close()
	if s.lock != nil {
		s.lock.Close()
	}
	return err
}

func (s *Store) tx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(tx); err != nil {
		if strings.Contains(err.Error(), "database or disk is full") {
			return ErrFull
		}
		return err
	}
	return tx.Commit()
}

// Usage is what the database occupies.
type Usage struct {
	UsedBytes  int64 `json:"used_bytes"`
	FileBytes  int64 `json:"file_bytes"`
	WALBytes   int64 `json:"wal_bytes"`
	LimitBytes int64 `json:"limit_bytes"`
	Backups    int64 `json:"backup_bytes"`
}

// Usage reports sizes.
func (s *Store) Usage(ctx context.Context) (Usage, error) { return s.usage(ctx, s.db) }

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *Store) usage(ctx context.Context, q querier) (Usage, error) {
	u := Usage{LimitBytes: s.limits.MaxBytes}
	var pages, free, size int64
	err := q.QueryRowContext(ctx, "SELECT p.page_count, f.freelist_count, s.page_size FROM pragma_page_count p, pragma_freelist_count f, pragma_page_size s").Scan(&pages, &free, &size)
	if err != nil {
		return u, err
	}
	u.UsedBytes, u.FileBytes = (pages-free)*size, pages*size
	if i, err := os.Stat(filepath.Join(s.dir, fileName+"-wal")); err == nil {
		u.WALBytes = i.Size()
	}
	files, _ := os.ReadDir(filepath.Join(s.dir, "backups"))
	for _, f := range files {
		if i, err := f.Info(); err == nil {
			u.Backups += i.Size()
		}
	}
	return u, nil
}

// room refuses a write of about n bytes that would pass the limit.
func (s *Store) room(ctx context.Context, n int) error { return s.roomIn(ctx, s.db, n) }

// roomIn is room for a transaction, which must not wait for a second
// connection while it holds one.
func (s *Store) roomIn(ctx context.Context, q querier, n int) error {
	u, err := s.usage(ctx, q)
	if err != nil {
		return err
	}
	if u.UsedBytes+int64(n) > s.limits.MaxBytes {
		return ErrFull
	}
	return nil
}

func space(dir string, need int64) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return err
	}
	if int64(st.Bavail)*st.Bsize < need+freeSpace {
		return errors.New("not enough free disk space")
	}
	return nil
}

// Backup writes a consistent copy to a new file. It never overwrites.
func (s *Store) Backup(ctx context.Context, path string) error {
	u, err := s.Usage(ctx)
	if err != nil {
		return err
	}
	if err := space(filepath.Dir(path), u.UsedBytes); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		os.Remove(path) // created above, by this call
		return err
	}
	return nil
}

// Restore replaces the database in dir with a backup, unless a process has it
// open. The replaced database is kept in the backups directory. Approvals in a backup are revoked and its schedules
// paused: a file must not be able to authorise scans.
func Restore(ctx context.Context, dir, from string) error {
	if err := PrivateDir(dir); err != nil {
		return err
	}
	if err := PrivateDir(filepath.Join(dir, "backups")); err != nil {
		return err
	}
	use, err := flock(ctx, filepath.Join(dir, useLock), syscall.LOCK_EX, 0)
	if err != nil {
		return err
	}
	defer use.Close()
	i, err := os.Stat(from)
	if err != nil {
		return err
	}
	if !i.Mode().IsRegular() {
		return errors.New("the backup is not a regular file")
	}
	if err := space(dir, i.Size()); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "restore-"+stamp()+".tmp")
	defer func() {
		for _, x := range []string{"", "-wal", "-shm", "-journal"} {
			os.Remove(tmp + x) // this call's own temporary files
		}
	}()
	if err := copyFile(tmp, from); err != nil {
		return err
	}
	if err := vet(ctx, tmp); err != nil {
		return err
	}
	path := filepath.Join(dir, fileName)
	if _, err := os.Lstat(path); err == nil {
		if err := checkFiles(path); err != nil {
			return err
		}
		// Going through SQLite folds the write-ahead log into the kept copy.
		old, err := openLocked(ctx, dir, Limits{MaxBytes: 1 << 40}, migrations())
		if err == nil {
			err = old.Backup(ctx, filepath.Join(dir, "backups", "before-restore-"+stamp()+".db"))
			old.Close()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil { // a damaged database is what restoring is for
			if err := setAside(dir); err != nil {
				return fmt.Errorf("cannot keep a copy of the current database: %w", err)
			}
		}
		for _, x := range []string{"-wal", "-shm"} {
			if err := os.Remove(path + x); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return os.Rename(tmp, path)
}

func copyFile(to, from string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// vet checks a copy of a backup and takes the authority out of it.
func vet(ctx context.Context, path string) error {
	db, err := connect(path, Limits{MaxBytes: 1 << 40})
	if err != nil {
		return err
	}
	defer db.Close()
	bad := errors.New("the file is not a usable Netra backup")
	var v int
	if db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v) != nil || v < 1 || v > len(migrations()) {
		return bad
	}
	var ok string
	if db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&ok) != nil || ok != "ok" {
		return bad
	}
	// The schema must be Netra's own: a trigger or view in a prepared file
	// would run inside later statements.
	want, err := schema(ctx, v)
	if err != nil {
		return err
	}
	if got, err := readSchema(ctx, db); err != nil || !slices.Equal(got, want) {
		return bad
	}
	// Go and SQLite do not read a document with odd keys the same way, so what
	// counts as authority is read and written again in Go.
	err = rewrite(ctx, db, "approvals", func(id string, a *model.Approval) { a.ID, a.Revoked = id, true })
	if err == nil {
		err = rewrite(ctx, db, "schedules", func(id string, x *model.Schedule) {
			x.ID = id
			if x.State != model.ScheduleDisabled {
				x.State, x.Reason, x.NextRunAt = model.SchedulePaused, "restored from a backup; approve the scope again", time.Time{}
			}
		})
	}
	if err == nil {
		_, err = db.ExecContext(ctx, "UPDATE approvals SET revoked = 1")
	}
	if err != nil {
		return bad
	}
	if _, err := db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return err
	}
	return nil
}

// rewrite decodes every document of a table, changes it and stores it again.
func rewrite[T any](ctx context.Context, db *sql.DB, table string, change func(id string, v *T)) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT id, doc FROM "+table)
	if err != nil {
		return err
	}
	defer rows.Close()
	docs := map[string]string{}
	for rows.Next() {
		var id, d string
		if err := rows.Scan(&id, &d); err != nil {
			return err
		}
		docs[id] = d
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, d := range docs {
		var v T
		if err := json.Unmarshal([]byte(d), &v); err != nil {
			return err
		}
		change(id, &v)
		if d, err = encode(v); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE "+table+" SET doc = ? WHERE id = ?", d, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func schema(ctx context.Context, version int) ([]string, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, m := range migrations()[:version] {
		if _, err := db.ExecContext(ctx, m); err != nil {
			return nil, err
		}
	}
	return readSchema(ctx, db)
}

func readSchema(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT type || ' ' || name || ' ' || coalesce(sql, '') FROM sqlite_schema ORDER BY 1")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
