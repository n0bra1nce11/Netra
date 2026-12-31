package storage

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// old makes a database of before there were places, with one run in each of
// the given networks.
func old(t *testing.T, dir string, networks ...[3]string) {
	t.Helper()
	s, err := openWith(t.Context(), dir, DefaultLimits(), migrations()[:2])
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i, n := range networks {
		for _, q := range []put{
			{"INSERT INTO runs(id, started_at, source, state, network_id, search, doc) VALUES(?, ?, 'native', 'completed', ?, '', json_object('id', ?, 'network', json_object('prefix', ?)))", []any{"r" + n[0], i, n[0], "r" + n[0], n[1]}},
			{"INSERT INTO devices(id, network_id, sort, search, doc) VALUES(?1, ?1, '', '', json_object('id', ?1))", []any{n[0]}},
		} {
			if _, err := s.db.Exec(q.query, q.args...); err != nil {
				t.Fatal(err)
			}
		}
		if n[2] != "" {
			if _, err := s.db.Exec("INSERT INTO networks(id, name) VALUES(?, ?)", n[0], n[2]); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func names(t *testing.T, s *Store) map[string][]string {
	t.Helper()
	all, err := s.Places(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, p := range all {
		for _, n := range p.Networks {
			out[p.Name] = append(out[p.Name], n.ID)
		}
	}
	return out
}

func TestEveryOlderNetworkBecomesAPlace(t *testing.T) {
	dir := state(t)
	old(t, dir, [3]string{"n1", "10.0.0.0/24", ""}, [3]string{"n2", "10.0.0.0/24", ""}, [3]string{"n3", "192.168.1.0/24", "Home"}, [3]string{"n4", "", ""})
	s := open(t, dir, DefaultLimits())
	got := names(t, s)
	for name, id := range map[string]string{"10.0.0.0/24": "n1", "10.0.0.0/24 (2)": "n2", "Home": "n3", "Network n4": "n4"} {
		if !slices.Equal(got[name], []string{id}) {
			t.Errorf("%s: %v", name, got[name])
		}
	}
	if len(got) != 4 {
		t.Errorf("%v", got)
	}
	d, err := s.Devices(t.Context(), model.Query{PlaceID: "n3"})
	if err != nil || d.Total != 1 || d.Items[0].ID != "n3" {
		t.Errorf("%+v %v", d, err)
	}
}

func TestPlacesAreNamedMovedAndRemoved(t *testing.T) {
	dir := state(t)
	old(t, dir, [3]string{"n1", "10.0.0.0/24", "Office"}, [3]string{"n2", "10.0.8.0/24", ""})
	s := open(t, dir, DefaultLimits())
	ctx, now := t.Context(), time.Now()
	if err := s.NamePlace(ctx, "n2", "OFFICE", now); !errors.Is(err, ErrPlaceTaken) {
		t.Errorf("two places have one name: %v", err)
	}
	if err := s.NamePlace(ctx, "absent", "X", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
	if err := s.RemovePlace(ctx, "n2", now); !errors.Is(err, ErrPlaceFull) {
		t.Errorf("a place with data was removed: %v", err)
	}
	if err := s.MoveNetwork(ctx, "n2", model.PlaceChoice{ID: "absent"}, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
	if err := s.MoveNetwork(ctx, "n2", model.PlaceChoice{ID: "n1"}, now); err != nil {
		t.Fatal(err)
	}
	if got := names(t, s); len(got) != 1 || len(got["Office"]) != 2 {
		t.Errorf("the place left empty stays, or the network did not move: %v", got)
	}
	if err := s.MoveNetwork(ctx, "n2", model.PlaceChoice{Name: "Büro"}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.MoveNetwork(ctx, "n1", model.PlaceChoice{Name: "BÜRO"}, now); !errors.Is(err, ErrPlaceTaken) {
		t.Errorf("%v", err)
	}
	if got := names(t, s); len(got["Büro"]) != 1 || len(got["Office"]) != 1 {
		t.Errorf("%v", got)
	}
}

func TestAScanAlwaysHasAPlace(t *testing.T) {
	s := open(t, state(t), DefaultLimits())
	r, o, c := run(1)
	r.Network.Prefix = "10.0.0.0/24"
	if err := s.SaveRun(t.Context(), r, o, c); err != nil {
		t.Fatal(err)
	}
	if got := names(t, s); !slices.Equal(got["10.0.0.0/24"], []string{"n"}) {
		t.Errorf("%v", got)
	}
}

func TestApprovalSettlesThePlace(t *testing.T) {
	s := open(t, state(t), DefaultLimits())
	ctx := t.Context()
	ap := func(id, network string) model.Approval {
		return model.Approval{ID: id, ExpiresAt: t0, Plan: model.Plan{NetworkID: network, Network: model.NetworkIdentity{Prefix: "10.0.0.0/24"}}}
	}
	if err := s.SaveApprovalIn(ctx, ap("a1", "n1"), model.PlaceChoice{Name: "Office"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveApprovalIn(ctx, ap("a2", "n1"), model.PlaceChoice{Name: "Home"}); !errors.Is(err, ErrPlaced) {
		t.Errorf("a known network went to another place: %v", err)
	}
	if err := s.SaveApprovalIn(ctx, ap("a3", "n1"), model.PlaceChoice{}); err != nil {
		t.Errorf("%v", err)
	}
	if err := s.SaveApprovalIn(ctx, ap("a4", "n2"), model.PlaceChoice{}); err != nil {
		t.Errorf("%v", err)
	}
	all, err := s.Places(ctx)
	if err != nil || len(all) != 2 || all[0].Name != "Office" || all[1].Name != "10.0.0.0/24" {
		t.Fatalf("%+v %v", all, err)
	}
	if got, err := s.Approvals(ctx, all[0].ID); err != nil || len(got) != 2 {
		t.Errorf("%d %v", len(got), err)
	}
	if got, err := s.Approvals(ctx, ""); err != nil || len(got) != 3 {
		t.Errorf("a refused approval was stored, or one is missing: %d %v", len(got), err)
	}
	if err := s.RemovePlace(ctx, all[1].ID, t0); err != nil {
		t.Errorf("a place without data cannot be removed: %v", err)
	}
}

func TestImportsBelongToAPlace(t *testing.T) {
	dir := state(t)
	old(t, dir, [3]string{"n1", "10.0.0.0/24", "Office"}, [3]string{"n2", "10.0.0.0/24", "Home"})
	s := open(t, dir, DefaultLimits())
	ctx := t.Context()
	r, o, c := run(9)
	r.Source, r.NetworkID, c.NetworkID = model.SourceImport, "", ""
	o[0].Evidence.Source = model.SourceImport
	if err := s.SaveScan(ctx, Scan{Run: r, Observations: o, Coverage: c, PlaceID: "n1"}); err != nil {
		t.Fatal(err)
	}
	count := func(place string) int {
		p, err := s.Runs(ctx, model.Query{PlaceID: place})
		if err != nil {
			t.Fatal(err)
		}
		return p.Total
	}
	if count("n1") != 2 || count("n2") != 1 || count("") != 3 {
		t.Errorf("%d %d %d", count("n1"), count("n2"), count(""))
	}
	if err := s.MoveImport(ctx, r.ID, "n2", t0); err != nil || count("n1") != 1 || count("n2") != 2 {
		t.Errorf("%v %d %d", err, count("n1"), count("n2"))
	}
	if err := s.MoveImport(ctx, "rn1", "n2", t0); err == nil {
		t.Error("a live scan was taken out of its network's place")
	}
}

// Whatever lists or counts records does it for one place.
func TestNothingLeaksBetweenPlaces(t *testing.T) {
	dir := state(t)
	old(t, dir, [3]string{"n1", "10.0.0.0/24", "Office"}, [3]string{"n2", "10.0.0.0/24", "Home"})
	s := open(t, dir, DefaultLimits())
	ctx := t.Context()
	exec := func(q string, a ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, a...); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"n1", "n2"} {
		exec("INSERT INTO services(id, network_id, sort, search, doc) VALUES(?1, ?1, '', '', json_object('id', ?1, 'state', 'open', 'hint', json_object('name', 'only-'||?1)))", n)
		exec("INSERT INTO endpoints(id, network_id, sort, search, doc) VALUES(?1, ?1, '', '', json_object('id', ?1))", n)
		exec("INSERT INTO changes(id, run_id, network_id, at, acknowledged, search, doc) VALUES(?1, 'r'||?1, ?1, 1, 0, '', json_object('id', ?1))", n)
		exec("INSERT INTO findings(id, network_id, at, stale, acknowledged, search, doc) VALUES(?1, ?1, 1, 0, 0, '', json_object('id', ?1, 'level', 'attention'))", n)
		exec("INSERT INTO schedules(id, doc) VALUES('s'||?1, json_object('id', 's'||?1, 'name', ?1, 'approval_id', 'a'||?1, 'state', 'paused'))", n)
		exec("INSERT INTO approvals(id, expires_at, revoked, doc) VALUES('a'||?1, 1, 0, json_object('id', 'a'||?1, 'plan', json_object('network_id', ?1)))", n)
		exec("INSERT INTO schedule_events(schedule_id, at, event, detail) VALUES('s'||?1, 1, 'x', '')", n)
		exec("INSERT INTO applications(id, sort, search, doc) VALUES('only'||?1, '', '', json_object('id', 'only'||?1))", n)
		exec("INSERT INTO application_links(application_id, endpoint_id, device_id, environment, confirmed_at) VALUES('only'||?1, ?1, '', '', 1)", n)
	}
	exec("INSERT INTO applications(id, sort, search, doc) VALUES('both', '', '', json_object('id', 'both')), ('free', '', '', json_object('id', 'free'))")
	exec("INSERT INTO application_links(application_id, endpoint_id, device_id, environment, confirmed_at) VALUES('both', 'n1', '', '', 1), ('both', 'n2', '', '', 1)")

	q := model.Query{PlaceID: "n1"}
	lists := map[string]func() (int, string, error){
		"runs":      func() (int, string, error) { p, err := s.Runs(ctx, q); return p.Total, p.Items[0].ID, err },
		"devices":   func() (int, string, error) { p, err := s.Devices(ctx, q); return p.Total, p.Items[0].ID, err },
		"services":  func() (int, string, error) { p, err := s.Services(ctx, q); return p.Total, p.Items[0].ID, err },
		"endpoints": func() (int, string, error) { p, err := s.Endpoints(ctx, q); return p.Total, p.Items[0].ID, err },
		"changes":   func() (int, string, error) { p, err := s.Changes(ctx, q); return p.Total, p.Items[0].ID, err },
		"findings":  func() (int, string, error) { p, err := s.Findings(ctx, q); return p.Total, p.Items[0].ID, err },
		"approvals": func() (int, string, error) { p, err := s.Approvals(ctx, "n1"); return len(p), p[0].ID, err },
		"schedules": func() (int, string, error) { p, err := s.SchedulesIn(ctx, "n1"); return len(p), p[0].ID, err },
		"events": func() (int, string, error) {
			p, err := s.ScheduleEvents(ctx, "", "n1")
			return len(p), p[0].ScheduleID, err
		},
	}
	for name, f := range lists {
		if n, id, err := f(); err != nil || n != 1 || !strings.HasSuffix(id, "n1") {
			t.Errorf("%s: %d entries, first %s, %v", name, n, id, err)
		}
	}
	sum, err := s.Summary(ctx, "n1")
	if err != nil || len(sum.Services) != 1 || sum.Services[0].Name != "only-n1" || sum.Levels[model.LevelAttention] != 1 || sum.Attention != 1 || sum.Unnamed != 1 {
		t.Errorf("%+v %v", sum, err)
	}
	apps, err := s.Applications(ctx, q)
	if err != nil || apps.Total != 3 {
		t.Fatalf("%d applications, %v", apps.Total, err)
	}
	for _, a := range apps.Items {
		if a.ID == "onlyn2" || slices.ContainsFunc(a.Links, func(l model.ApplicationLink) bool { return l.EndpointID != "n1" }) {
			t.Errorf("%+v", a)
		}
	}
	all, err := s.Places(ctx)
	if err != nil || len(all) != 2 {
		t.Fatal(err)
	}
	for _, p := range all {
		if p.Devices != 1 || p.OpenChanges != 1 || p.OpenFindings != 1 || p.Paused != 1 {
			t.Errorf("%+v", p)
		}
	}
}

func TestSummarySaysWhatTheLastScanAdded(t *testing.T) {
	s := open(t, state(t), DefaultLimits())
	dev := func(id string, seen time.Time) model.Device {
		return model.Device{ID: id, NetworkID: "n", Address: "10.0.0." + id, FirstSeen: seen}
	}
	for i := 1; i <= 2; i++ {
		r, o, c := run(i)
		if err := s.SaveScan(t.Context(), Scan{Run: r, Observations: o, Coverage: c, Devices: []model.Device{dev(string(rune('4'+i)), r.StartedAt.Add(time.Second))}}); err != nil {
			t.Fatal(err)
		}
		got, err := s.Summary(t.Context(), "")
		if want := i - 1; err != nil || got.New.Devices != want { // the first scan adds nothing: there is nothing before it
			t.Errorf("after scan %d: %+v %v", i, got.New, err)
		}
	}
}
