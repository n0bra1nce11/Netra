package config

import (
	"os"
	"path/filepath"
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
