package storage

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

func TestConcurrentFirstOpen(t *testing.T) {
	for range 15 {
		dir := filepath.Join(t.TempDir(), "s")
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				s, err := Open(t.Context(), dir, DefaultLimits())
				if err != nil {
					t.Error(err)
					return
				}
				s.Close()
			})
		}
		wg.Wait()
	}
}

func TestRestoreNeedsTheDatabaseForItself(t *testing.T) {
	dir := state(t)
	s := open(t, dir, DefaultLimits())
	b := filepath.Join(t.TempDir(), "b.db")
	if err := s.Backup(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	save(t, s, 1)
	if err := Restore(t.Context(), dir, b); !errors.Is(err, ErrInUse) {
		t.Fatalf("replaced a database that is open: %v", err)
	}
	s.Close()
	if err := Restore(t.Context(), dir, b); err != nil {
		t.Fatal(err)
	}
}

// Go ignores the case of keys and lets the last one win; SQLite does not.
func TestRestoreForgedAuthority(t *testing.T) {
	dir := state(t)
	s := open(t, dir, DefaultLimits())
	if err := s.SaveApproval(t.Context(), model.Approval{ID: "a1", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, x := range []model.Schedule{{ID: "s1", State: model.ScheduleEnabled}, {ID: "s2", State: model.ScheduleDisabled}} {
		if err := s.SaveSchedule(t.Context(), x); err != nil {
			t.Fatal(err)
		}
	}
	b := filepath.Join(t.TempDir(), "b.db")
	if err := s.Backup(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	s.Close()
	db, err := sql.Open("sqlite", b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE approvals SET doc = substr(doc, 1, length(doc)-1) || ',"Revoked":false}'; UPDATE schedules SET doc = substr(doc, 1, length(doc)-1) || ',"State":"enabled"}'`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := Restore(t.Context(), dir, b); err != nil {
		t.Fatal(err)
	}
	s = open(t, dir, DefaultLimits())
	if a, err := s.Approval(t.Context(), "a1"); err == nil && !a.Revoked {
		t.Error("the backup brought a valid approval")
	}
	for _, id := range []string{"s1", "s2"} {
		if x, err := s.Schedule(t.Context(), id); err != nil || x.State == model.ScheduleEnabled {
			t.Errorf("%s: %+v %v", id, x, err)
		}
	}
}

func TestRestoreOverDamagedDatabase(t *testing.T) {
	dir := state(t)
	s := open(t, dir, DefaultLimits())
	save(t, s, 1)
	b := filepath.Join(t.TempDir(), "b.db")
	if err := s.Backup(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	s.Close()
	garbage := strings.Repeat("garbage ", 2000)
	if err := os.WriteFile(filepath.Join(dir, fileName), []byte(garbage), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Restore(t.Context(), dir, b); err != nil {
		t.Fatal(err)
	}
	s = open(t, dir, DefaultLimits())
	if p, err := s.Runs(t.Context(), model.Query{}); err != nil || p.Total != 1 {
		t.Errorf("%d %v", p.Total, err)
	}
	kept, _ := filepath.Glob(filepath.Join(dir, "backups", "damaged-*"))
	if len(kept) != 1 {
		t.Fatalf("the damaged file was not kept: %v", kept)
	}
	if got, _ := os.ReadFile(kept[0]); string(got) != garbage {
		t.Error("the kept file differs")
	}
}

// The inventory is read before the scan's result is worked out; another
// process may change a label in between.
func TestStatementsSurviveOlderInventory(t *testing.T) {
	s := open(t, state(t), DefaultLimits())
	r, _, c := run(1)
	in := Scan{Run: r, Coverage: c, Devices: []model.Device{{ID: "d", NetworkID: "n", Address: "10.0.0.5"}},
		Services: []model.Service{{ID: "s", NetworkID: "n", DeviceID: "d", Address: "10.0.0.5", Port: 80}},
		Findings: []model.Finding{{ID: "f", Evidence: "x", Occurrences: 1}}}
	if err := s.SaveScan(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := errors.Join(s.AnnotateDevice(t.Context(), "d", "mine", true, now), s.ReviewService(t.Context(), "s", true, now), s.Acknowledge(t.Context(), "finding", "f")); err != nil {
		t.Fatal(err)
	}
	in.Run.ID = "next"
	if err := s.SaveScan(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	d, _ := s.Devices(t.Context(), model.Query{Search: "mine"})
	x, _ := s.Service(t.Context(), "s")
	f, _ := s.Finding(t.Context(), "f")
	if d.Total != 1 || d.Items[0].Label != "mine" || !d.Items[0].Reviewed || !x.Reviewed || !f.Acknowledged || f.Occurrences != 2 {
		t.Errorf("%+v %+v %+v", d.Items, x, f)
	}
}

func TestScheduleHistoryIsBoundedAndUpdatesDoNotRecreate(t *testing.T) {
	s := open(t, state(t), DefaultLimits())
	for i := range maxEvents + 5 {
		if err := s.AddScheduleEvent(t.Context(), model.ScheduleEvent{ScheduleID: "a", At: time.Unix(int64(i), 0), Event: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM schedule_events").Scan(&n); err != nil || n != maxEvents {
		t.Errorf("%d events kept %v", n, err)
	}
	if err := s.UpdateSchedule(t.Context(), model.Schedule{ID: "gone"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
}

func TestRunListLeavesCoverageOut(t *testing.T) {
	s := open(t, state(t), DefaultLimits())
	save(t, s, 1)
	p, err := s.Runs(t.Context(), model.Query{})
	if err != nil || len(p.Items) != 1 || len(p.Items[0].Coverage.Targets) != 0 {
		t.Errorf("%+v %v", p.Items, err)
	}
	if r, err := s.Run(t.Context(), p.Items[0].ID); err != nil || len(r.Coverage.Targets) == 0 {
		t.Errorf("%v", err)
	}
}

// What needs a person's attention must not be on the second page.
func TestFindingsThatMatterComeFirst(t *testing.T) {
	s := open(t, state(t), DefaultLimits())
	r, _, c := run(1)
	now := time.Now()
	f := func(id string, l model.FindingLevel, age time.Duration, seen bool) model.Finding {
		return model.Finding{ID: id, Level: l, ObservedAt: now.Add(-age), Acknowledged: seen}
	}
	in := Scan{Run: r, Coverage: c, OutOfDate: []string{"gone"}, Findings: []model.Finding{
		f("gone", "attention", 0, false), f("seen", "attention", 0, true), f("info", "info", 0, false),
		f("review", "review", time.Hour, false), f("older", "attention", 2*time.Hour, false), f("newer", "attention", time.Hour, false)}}
	if err := s.SaveScan(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	p, err := s.Findings(t.Context(), model.Query{})
	got := ""
	for _, x := range p.Items {
		got += x.ID + " "
	}
	if err != nil || got != "newer older review info seen gone " {
		t.Errorf("%q %v", got, err)
	}
}
