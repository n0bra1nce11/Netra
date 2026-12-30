package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDefaultLimits(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := c.Budget
	if b.MaxAddresses != 256 || b.MaxConcurrent != 32 || b.AttemptsPerSecond != 20 ||
		b.ConnectTimeout != time.Second || b.ProbeTimeout != 3*time.Second || b.RunTimeout != 10*time.Minute {
		t.Errorf("budget defaults: %+v", b)
	}
	if c.MinInterval != 15*time.Minute || c.Port != 9878 || c.MaxDatabaseBytes != 2<<30 {
		t.Errorf("defaults: %+v", c)
	}
}

func TestLoadOverrides(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(p, []byte(`{"port":9000,"attempts_per_second":5,"connect_timeout":"2s"}`), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != 9000 || c.Budget.AttemptsPerSecond != 5 || c.Budget.ConnectTimeout != 2*time.Second || c.Budget.MaxConcurrent != 32 {
		t.Errorf("%+v", c)
	}
}

func TestRejectInvalidConfig(t *testing.T) {
	for _, s := range []string{
		`{`, `{"prot":1}`, `{"port":80}`, `{"port":70000}`, `{"attempts_per_second":0}`, `{"attempts_per_second":1000}`,
		`{"max_concurrent":-1}`, `{"max_concurrent":5000}`, `{"max_addresses":100000}`, `{"connect_timeout":"1h"}`,
		`{"connect_timeout":"soon"}`, `{"run_timeout":"25h"}`, `{"min_interval":"1m"}`, `{"max_database_bytes":1}`, `{} {}`,
	} {
		p := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(p, []byte(s), 0o600)
		if _, err := Load(p); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestSave(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	c, err := Save(p, map[string]string{"attempts_per_second": "5", "run_timeout": "2m"})
	if err != nil || c.Budget.AttemptsPerSecond != 5 || c.Budget.RunTimeout != 2*time.Minute {
		t.Fatalf("%v %+v", err, c)
	}
	if i, _ := os.Stat(p); i.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", i.Mode().Perm())
	}
	before, _ := os.ReadFile(p)
	for name, v := range map[string]string{"attempts_per_second": "5000", "max_addresses": "x", "run_timeout": "9h", "min_interval": "1m", "absent": "1", "port": "80"} {
		if _, err := Save(p, map[string]string{name: v}); !errors.Is(err, ErrSetting) {
			t.Errorf("%s = %s: %v", name, v, err)
		}
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Errorf("a refused change was written: %s", after)
	}
	if c, err = Save(p, map[string]string{"attempts_per_second": ""}); err != nil || c.Budget.AttemptsPerSecond != 20 || c.Budget.RunTimeout != 2*time.Minute {
		t.Errorf("reset: %v %+v", err, c)
	}
	if got, err := Load(p); err != nil || got != c {
		t.Errorf("%v %+v", err, got)
	}
	// Every setting can be saved as it is shown.
	for _, s := range c.Settings() {
		if _, err := Save(p, map[string]string{s.Name: s.Value}); err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
	}
	if got, err := Load(p); err != nil || got != c {
		t.Errorf("%v %+v", err, got)
	}
}

func TestSaveTogether(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	for range 20 {
		if err := os.WriteFile(p, []byte("null"), 0o600); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for name, v := range map[string]string{"attempts_per_second": "5", "max_concurrent": "6", "max_addresses": "7"} {
			wg.Go(func() {
				if _, err := Save(p, map[string]string{name: v}); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if c, err := Load(p); err != nil || c.Budget.AttemptsPerSecond != 5 || c.Budget.MaxConcurrent != 6 || c.Budget.MaxAddresses != 7 {
			t.Fatalf("a change was lost: %v %+v", err, c.Budget)
		}
	}
}

func TestSaveKeepsLinkAndFindsAnyCase(t *testing.T) {
	d := t.TempDir()
	p, real := filepath.Join(d, "config.json"), filepath.Join(d, "mine.json")
	if err := errors.Join(os.WriteFile(real, []byte(`{"Max_Addresses": 512}`), 0o600), os.Symlink(real, p)); err != nil {
		t.Fatal(err)
	}
	if c, err := Save(p, map[string]string{"max_addresses": ""}); err != nil || c.Budget.MaxAddresses != 256 {
		t.Errorf("%v %+v", err, c.Budget)
	}
	if i, err := os.Lstat(p); err != nil || i.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced")
	}
}

func TestErrorNamesTheFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"port": 80}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), p) {
		t.Errorf("%v", err)
	}
}
