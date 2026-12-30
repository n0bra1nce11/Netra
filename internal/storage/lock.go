package storage

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Two lock files order the processes that share a state directory. Everyone
// with the database open holds useLock shared, and replacing the database
// needs it alone. openLock is held while a database is created or migrated.
const (
	useLock  = "database.lock"
	openLock = "open.lock"
	lockWait = 15 * time.Second
)

// flock takes a lock, waiting up to wait for it. Closing the file releases it.
func flock(ctx context.Context, path string, how int, wait time.Duration) (*os.File, error) {
	if err := privateFile(path, true); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	for end := time.Now().Add(wait); ; {
		err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if errors.Is(err, syscall.EWOULDBLOCK) && time.Now().Before(end) {
			select {
			case <-ctx.Done():
				err = ctx.Err()
			case <-time.After(5 * time.Millisecond):
				continue
			}
		}
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = ErrInUse
		}
		return nil, err
	}
}

// setAside moves the database files as they are to the backups directory.
func setAside(dir string) error {
	to := filepath.Join(dir, "backups", "damaged-"+stamp()+".db")
	for _, x := range []string{"", "-wal", "-shm", "-journal"} {
		if err := os.Rename(filepath.Join(dir, fileName)+x, to+x); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
