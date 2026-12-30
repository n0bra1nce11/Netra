// Package wire builds the real application: the only place where the system
// dialer and the running system's network state are put to use.
package wire

import (
	"context"
	"path/filepath"
	"time"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/platform"
	"github.com/n0bra1nce11/Netra/internal/storage"
	"github.com/n0bra1nce11/Netra/internal/transport"
)

// Open opens the state directory and returns the application over it.
func Open(ctx context.Context, dir string) (*app.App, error) {
	if err := storage.PrivateDir(dir); err != nil {
		return nil, err
	}
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, err
	}
	st, err := storage.Open(ctx, dir, storage.Limits{MaxBytes: cfg.MaxDatabaseBytes})
	if err != nil {
		return nil, err
	}
	return app.New(app.Deps{Store: st, Net: platform.New(), Config: cfg, Dial: transport.SystemDial, Dir: dir, Now: time.Now}), nil
}
