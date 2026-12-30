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
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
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
	if c, err = parse(b); err != nil {
		return c, fmt.Errorf("%s has an error; correct or remove it: %w", path, err)
	}
	return c, nil
}

func parse(b []byte) (Config, error) {
	c := Default()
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

// Setting is one value as the file holds it.
type Setting struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Default string `json:"default"`
	number  bool
}

// Settings lists every value of a configuration under the name it has in the
// file.
func (c Config) Settings() []Setting {
	list := func(c Config) []Setting {
		n := func(name string, v int64) Setting {
			return Setting{Name: name, Value: strconv.FormatInt(v, 10), number: true}
		}
		d := func(name string, v time.Duration) Setting { return Setting{Name: name, Value: short(v)} }
		b := c.Budget
		return []Setting{n("port", int64(c.Port)), n("max_addresses", int64(b.MaxAddresses)), n("max_concurrent", int64(b.MaxConcurrent)), n("attempts_per_second", int64(b.AttemptsPerSecond)),
			d("connect_timeout", b.ConnectTimeout), d("probe_timeout", b.ProbeTimeout), d("run_timeout", b.RunTimeout), d("min_interval", c.MinInterval), n("max_database_bytes", c.MaxDatabaseBytes)}
	}
	out := list(c)
	for i, x := range list(Default()) {
		out[i].Default = x.Value
	}
	return out
}

// short writes 10m instead of 10m0s.
func short(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// ErrSetting marks a value that is not accepted.
var ErrSetting = errors.New("not saved")

// Save changes values in the file; an empty value goes back to the default.
// Nothing is written unless the whole result is valid.
func Save(path string, changes map[string]string) (Config, error) {
	if to, err := filepath.EvalSymlinks(path); err == nil {
		path = to // the user may keep the file elsewhere
	}
	// Changes made at the same time follow one another.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return Config{}, err
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		return Config{}, err
	}
	if _, err := Load(path); err != nil {
		return Config{}, fmt.Errorf("%w: %w", ErrSetting, err)
	}
	all := map[string]json.RawMessage{}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Config{}, err
	}
	if len(b) > 0 {
		var in map[string]json.RawMessage
		if err := json.Unmarshal(b, &in); err != nil {
			return Config{}, err
		}
		for name, v := range in {
			all[strings.ToLower(name)] = v // reading ignores case, too
		}
	}
	for name, v := range changes {
		known := Default().Settings()
		i := slices.IndexFunc(known, func(s Setting) bool { return s.Name == name })
		if i < 0 {
			return Config{}, fmt.Errorf("%w: there is no setting %q", ErrSetting, name)
		}
		v = strings.TrimSpace(v)
		switch {
		case v == "":
			delete(all, name)
		case known[i].number:
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return Config{}, fmt.Errorf("%w: %s must be a whole number", ErrSetting, name)
			}
			all[name] = json.RawMessage(strconv.FormatInt(n, 10))
		default:
			q, err := json.Marshal(v)
			if err != nil {
				return Config{}, err
			}
			all[name] = q
		}
	}
	if b, err = json.MarshalIndent(all, "", "  "); err != nil {
		return Config{}, err
	}
	c, err := parse(b)
	if err != nil {
		return Config{}, fmt.Errorf("%w: %w", ErrSetting, err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".config-*") // created with mode 0600
	if err != nil {
		return Config{}, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b, '\n'))
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return Config{}, err
	}
	return c, os.Rename(f.Name(), path)
}
