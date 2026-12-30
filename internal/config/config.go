// Package config loads the optional configuration file. Limits can be lowered
// freely and raised only to the documented ceilings.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// Hard ceilings. No setting goes beyond them.
const (
	CeilingAddresses   = 1024
	CeilingConcurrent  = 64
	CeilingRate        = 50
	CeilingConnect     = 5 * time.Second
	CeilingProbe       = 10 * time.Second
	CeilingRun         = time.Hour
	MinimumInterval    = 15 * time.Minute
	CeilingDatabase    = 64 << 30
	minimumDatabase    = 16 << 20
	maximumConfigBytes = 64 << 10
)

// Config is the effective configuration.
type Config struct {
	Port             int           `json:"port"`
	Budget           model.Budget  `json:"budget"`
	MinInterval      time.Duration `json:"min_interval_ns"`
	MaxDatabaseBytes int64         `json:"max_database_bytes"`
}

// Default returns the approved defaults.
func Default() Config {
	return Config{
		Port: 9878,
		Budget: model.Budget{MaxAddresses: 256, MaxConcurrent: 32, AttemptsPerSecond: 20,
			ConnectTimeout: time.Second, ProbeTimeout: 3 * time.Second, RunTimeout: 10 * time.Minute},
		MinInterval:      MinimumInterval,
		MaxDatabaseBytes: 2 << 30,
	}
}

type file struct {
	Port              *int    `json:"port"`
	MaxAddresses      *int    `json:"max_addresses"`
	MaxConcurrent     *int    `json:"max_concurrent"`
	AttemptsPerSecond *int    `json:"attempts_per_second"`
	ConnectTimeout    *string `json:"connect_timeout"`
	ProbeTimeout      *string `json:"probe_timeout"`
	RunTimeout        *string `json:"run_timeout"`
	MinInterval       *string `json:"min_interval"`
	MaxDatabaseBytes  *int64  `json:"max_database_bytes"`
}

// Load reads the file at path over the defaults. A file that does not exist
// means the defaults; a file with any mistake is an error.
func Load(path string) (Config, error) {
	c := Default()
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maximumConfigBytes+1))
	if err != nil {
		return c, err
	}
	if len(b) > maximumConfigBytes {
		return c, errors.New("configuration file is too large")
	}
	var in file
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return c, fmt.Errorf("configuration file: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return c, errors.New("configuration file: text after the end of the object")
	}
	var errs []error
	num := func(dst *int, v *int) {
		if v != nil {
			*dst = *v
		}
	}
	dur := func(name string, dst *time.Duration, v *string) {
		if v == nil {
			return
		}
		d, err := time.ParseDuration(*v)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: not a duration", name))
			return
		}
		*dst = d
	}
	num(&c.Port, in.Port)
	num(&c.Budget.MaxAddresses, in.MaxAddresses)
	num(&c.Budget.MaxConcurrent, in.MaxConcurrent)
	num(&c.Budget.AttemptsPerSecond, in.AttemptsPerSecond)
	dur("connect_timeout", &c.Budget.ConnectTimeout, in.ConnectTimeout)
	dur("probe_timeout", &c.Budget.ProbeTimeout, in.ProbeTimeout)
	dur("run_timeout", &c.Budget.RunTimeout, in.RunTimeout)
	dur("min_interval", &c.MinInterval, in.MinInterval)
	if in.MaxDatabaseBytes != nil {
		c.MaxDatabaseBytes = *in.MaxDatabaseBytes
	}
	if err := errors.Join(errs...); err != nil {
		return c, err
	}
	return c, c.Validate()
}

// Validate checks every value against its range.
func (c Config) Validate() error {
	var errs []error
	in := func(ok bool, format string, a ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf(format, a...))
		}
	}
	in(c.Port >= 1024 && c.Port <= 65535, "port must be from 1024 to 65535")
	in(c.MinInterval >= MinimumInterval, "min_interval must be at least %s", MinimumInterval)
	in(c.MaxDatabaseBytes >= minimumDatabase && c.MaxDatabaseBytes <= CeilingDatabase, "max_database_bytes must be from 16 MiB to 64 GiB")
	errs = append(errs, ValidateBudget(c.Budget))
	return errors.Join(errs...)
}

// ValidateBudget checks a budget against the ceilings.
func ValidateBudget(b model.Budget) error {
	var errs []error
	in := func(ok bool, format string, a ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf(format, a...))
		}
	}
	in(b.MaxAddresses >= 1 && b.MaxAddresses <= CeilingAddresses, "max_addresses must be from 1 to %d", CeilingAddresses)
	in(b.MaxConcurrent >= 1 && b.MaxConcurrent <= CeilingConcurrent, "max_concurrent must be from 1 to %d", CeilingConcurrent)
	in(b.AttemptsPerSecond >= 1 && b.AttemptsPerSecond <= CeilingRate, "attempts_per_second must be from 1 to %d", CeilingRate)
	in(b.ConnectTimeout >= 50*time.Millisecond && b.ConnectTimeout <= CeilingConnect, "connect_timeout must be from 50ms to %s", CeilingConnect)
	in(b.ProbeTimeout >= 50*time.Millisecond && b.ProbeTimeout <= CeilingProbe, "probe_timeout must be from 50ms to %s", CeilingProbe)
	in(b.RunTimeout >= time.Second && b.RunTimeout <= CeilingRun, "run_timeout must be from 1s to %s", CeilingRun)
	return errors.Join(errs...)
}
