package api

import (
	"bytes"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/auth"
	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/report"
	"github.com/n0bra1nce11/Netra/internal/version"
)

type object = map[string]any

func list[T any](name string, v []T, err error) (any, error) {
	if v == nil {
		v = []T{}
	}
	return object{"schema_version": model.SchemaVersion, name: v}, err
}

// place is the place a list is narrowed to; without one it has all.
func place(r *http.Request) string { return r.URL.Query().Get("place") }

func query(r *http.Request) (model.Query, error) {
	v := r.URL.Query()
	q := model.Query{Search: v.Get("search"), NetworkID: v.Get("network"), RunID: v.Get("run"), PlaceID: place(r)}
	for name, p := range map[string]*int{"limit": &q.Limit, "offset": &q.Offset} {
		if s := v.Get(name); s != "" {
			n, err := strconv.ParseUint(s, 10, 31)
			if err != nil {
				return q, app.Inputf("%s must be a number", name)
			}
			*p = int(n)
		}
	}
	return q, nil
}

func paged[T any](f func(r *http.Request, q model.Query) (model.Page[T], error)) func(*http.Request) (any, error) {
	return func(r *http.Request) (any, error) {
		q, err := query(r)
		if err != nil {
			return nil, err
		}
		return f(r, q)
	}
}

type scopeRequest struct {
	Scope   model.Scope           `json:"scope"`
	Profile model.Profile         `json:"profile"`
	Digest  string                `json:"digest"`
	Ack     model.Acknowledgement `json:"acknowledgement"`
	Place   model.PlaceChoice     `json:"place"`
}

type scheduleRequest struct {
	Name     string `json:"name"`
	Minutes  int    `json:"interval_minutes"`
	Approval string `json:"approval_id"`
}

// Settings is what the settings page shows. Limits are changed in the
// configuration file, which needs a restart.
type settings struct {
	SchemaVersion int           `json:"schema_version"`
	Version       version.Info  `json:"version"`
	StateDir      string        `json:"state_dir"`
	Port          int           `json:"port"`
	Budget        model.Budget  `json:"budget"`
	MinInterval   time.Duration `json:"min_interval_ns"`
	Adapter       any           `json:"adapter"`
	// Saved is what the file holds; Restart says that it differs from what is
	// in use.
	Saved   []config.Setting `json:"saved"`
	Restart bool             `json:"restart"`
}

func (s *Server) table() []route {
	a := s.app
	id := func(r *http.Request) string { return r.PathValue("id") }
	get := func(p string, h func(*http.Request) (any, error)) route {
		return route{pattern: "GET /api/v1/" + p, status: http.StatusOK, h: h}
	}
	act := func(p string, h func(*http.Request) error) route {
		return route{pattern: p, status: http.StatusNoContent, h: func(r *http.Request) (any, error) { return nil, h(r) }}
	}
	saveApp := func(r *http.Request) (any, error) {
		var x struct {
			Name        string   `json:"name"`
			Description string   `json:"description"`
			Owner       string   `json:"owner"`
			Team        string   `json:"team"`
			Tags        []string `json:"tags"`
			Bookmarked  bool     `json:"bookmarked"`
		}
		if err := decode(r, &x); err != nil {
			return nil, err
		}
		return a.SaveApplication(r.Context(), model.Application{ID: id(r), Name: x.Name, Description: x.Description, Owner: x.Owner, Team: x.Team, Tags: x.Tags, Bookmarked: x.Bookmarked})
	}
	saveSchedule := func(r *http.Request) (any, error) {
		var x scheduleRequest
		if err := decode(r, &x); err != nil {
			return nil, err
		}
		if x.Minutes < 0 || x.Minutes > 1e6 {
			return nil, app.Inputf("the interval is out of range")
		}
		return a.SaveSchedule(r.Context(), model.Schedule{ID: id(r), Name: x.Name, Interval: time.Duration(x.Minutes) * time.Minute}, x.Approval)
	}
	return []route{
		{pattern: "POST /api/v1/session", raw: s.login, open: true},
		{pattern: "DELETE /api/v1/session", raw: s.logout},
		{pattern: "GET /api/v1/events", raw: s.events},

		get("status", func(r *http.Request) (any, error) { return a.Status(r.Context()) }),
		get("settings", func(*http.Request) (any, error) {
			saved, err := a.SavedSettings()
			return settings{model.SchemaVersion, version.Get(), a.Dir, int(netip.MustParseAddrPort(s.opts.Addr).Port()), a.Config.Budget, a.Config.MinInterval, a.Adapter(), saved.Settings(), saved != a.Config}, err
		}),
		act("PUT /api/v1/settings", func(r *http.Request) error {
			var x map[string]string
			if err := decode(r, &x); err != nil {
				return err
			}
			_, err := a.SaveSettings(x)
			return err
		}),
		get("networks", func(r *http.Request) (any, error) {
			v, err := a.Networks(r.Context(), place(r))
			return list("networks", v, err)
		}),
		act("PUT /api/v1/networks/{id}", func(r *http.Request) error {
			var x struct {
				Name string `json:"name"`
			}
			if err := decode(r, &x); err != nil {
				return err
			}
			return a.NameNetwork(r.Context(), id(r), x.Name)
		}),
		act("PUT /api/v1/networks/{id}/place", func(r *http.Request) error {
			var x model.PlaceChoice
			if err := decode(r, &x); err != nil {
				return err
			}
			return a.MoveNetwork(r.Context(), id(r), x)
		}),
		get("places", func(r *http.Request) (any, error) {
			p, here, err := a.Places(r.Context())
			return object{"schema_version": model.SchemaVersion, "places": p, "here": here}, err
		}),
		act("PUT /api/v1/places/{id}", func(r *http.Request) error {
			var x struct {
				Name string `json:"name"`
			}
			if err := decode(r, &x); err != nil {
				return err
			}
			return a.NamePlace(r.Context(), id(r), x.Name)
		}),
		act("DELETE /api/v1/places/{id}", func(r *http.Request) error { return a.RemovePlace(r.Context(), id(r)) }),
		get("doctor", func(r *http.Request) (any, error) { return list("checks", a.Doctor(r.Context()), nil) }),
		get("interfaces", func(r *http.Request) (any, error) {
			v, err := a.Interfaces(r.Context())
			return list("interfaces", v, err)
		}),
		get("profiles", func(*http.Request) (any, error) { return list("profiles", a.Profiles(), nil) }),

		{pattern: "POST /api/v1/scopes/preview", status: http.StatusOK, h: func(r *http.Request) (any, error) {
			var x scopeRequest
			if err := decode(r, &x); err != nil {
				return nil, err
			}
			return a.Preview(r.Context(), x.Scope, x.Profile)
		}},
		{pattern: "POST /api/v1/scopes/approve", status: http.StatusCreated, h: func(r *http.Request) (any, error) {
			var x scopeRequest
			if err := decode(r, &x); err != nil {
				return nil, err
			}
			return a.Approve(r.Context(), x.Scope, x.Profile, x.Digest, x.Ack, x.Place)
		}},
		get("approvals", func(r *http.Request) (any, error) {
			v, err := a.Approvals(r.Context(), place(r))
			return list("approvals", v, err)
		}),
		act("POST /api/v1/approvals/{id}/revoke", func(r *http.Request) error { return a.Revoke(r.Context(), id(r)) }),

		{pattern: "POST /api/v1/scans", status: http.StatusAccepted, h: func(r *http.Request) (any, error) {
			var x struct {
				Approval string `json:"approval_id"`
			}
			if err := decode(r, &x); err != nil {
				return nil, err
			}
			return a.StartScan(r.Context(), x.Approval)
		}},
		get("jobs", func(*http.Request) (any, error) { return list("jobs", a.Jobs(), nil) }),
		get("jobs/{id}", func(r *http.Request) (any, error) { return a.Job(id(r)) }),
		act("POST /api/v1/jobs/{id}/cancel", func(r *http.Request) error { return a.CancelJob(id(r)) }),
		{pattern: "POST /api/v1/import", status: http.StatusCreated, xml: true, h: func(r *http.Request) (any, error) { return a.Import(r.Context(), r.Body, place(r)) }},

		get("runs", paged(func(r *http.Request, q model.Query) (model.Page[model.Run], error) {
			return a.Runs(r.Context(), q)
		})),
		get("runs/{id}", func(r *http.Request) (any, error) { return a.Run(r.Context(), id(r)) }),
		act("DELETE /api/v1/runs/{id}", func(r *http.Request) error { return a.DeleteRun(r.Context(), id(r)) }),
		get("runs/{id}/observations", func(r *http.Request) (any, error) {
			v, err := a.Observations(r.Context(), id(r))
			return list("observations", v, err)
		}),
		act("POST /api/v1/runs/{id}/baseline", func(r *http.Request) error { return a.SetBaseline(r.Context(), id(r)) }),
		act("PUT /api/v1/runs/{id}/place", func(r *http.Request) error {
			var x struct {
				ID string `json:"id"`
			}
			if err := decode(r, &x); err != nil {
				return err
			}
			return a.MoveImport(r.Context(), id(r), x.ID)
		}),
		get("baselines", func(r *http.Request) (any, error) {
			v, err := a.Baselines(r.Context())
			return object{"schema_version": model.SchemaVersion, "baselines": v}, err
		}),
		act("DELETE /api/v1/baselines/{id}", func(r *http.Request) error { return a.ClearBaseline(r.Context(), id(r)) }),
		get("compare", func(r *http.Request) (any, error) {
			v, err := a.Compare(r.Context(), r.URL.Query().Get("before"), r.URL.Query().Get("after"))
			return list("changes", v, err)
		}),

		get("devices", paged(func(r *http.Request, q model.Query) (model.Page[model.Device], error) {
			return a.Devices(r.Context(), q)
		})),
		{pattern: "PUT /api/v1/devices/{id}", status: http.StatusNoContent, h: func(r *http.Request) (any, error) {
			var x struct {
				Label    string `json:"label"`
				Reviewed bool   `json:"reviewed"`
			}
			if err := decode(r, &x); err != nil {
				return nil, err
			}
			return nil, a.AnnotateDevice(r.Context(), id(r), x.Label, x.Reviewed)
		}},
		get("services", paged(func(r *http.Request, q model.Query) (model.Page[model.Service], error) {
			return a.Services(r.Context(), q)
		})),
		{pattern: "PUT /api/v1/services/{id}", status: http.StatusNoContent, h: func(r *http.Request) (any, error) {
			var x struct {
				Reviewed bool `json:"reviewed"`
			}
			if err := decode(r, &x); err != nil {
				return nil, err
			}
			return nil, a.ReviewService(r.Context(), id(r), x.Reviewed)
		}},
		get("endpoints", paged(func(r *http.Request, q model.Query) (model.Page[model.Endpoint], error) {
			return a.Endpoints(r.Context(), q)
		})),
		get("summary", func(r *http.Request) (any, error) { return a.Store.Summary(r.Context(), place(r)) }),
		get("topology", func(r *http.Request) (any, error) {
			v, err := a.Topology(r.Context(), place(r))
			return list("networks", v, err)
		}),

		get("applications", paged(func(r *http.Request, q model.Query) (model.Page[model.Application], error) {
			return a.Applications(r.Context(), q)
		})),
		{pattern: "POST /api/v1/applications", status: http.StatusCreated, h: saveApp},
		get("applications/{id}", func(r *http.Request) (any, error) { return a.Application(r.Context(), id(r)) }),
		{pattern: "PUT /api/v1/applications/{id}", status: http.StatusOK, h: saveApp},
		act("DELETE /api/v1/applications/{id}", func(r *http.Request) error { return a.DeleteApplication(r.Context(), id(r)) }),
		act("PUT /api/v1/applications/{id}/links/{endpoint}", func(r *http.Request) error {
			var x struct {
				Environment string `json:"environment"`
			}
			if err := decode(r, &x); err != nil {
				return err
			}
			return a.Link(r.Context(), id(r), r.PathValue("endpoint"), x.Environment)
		}),
		act("DELETE /api/v1/applications/{id}/links/{endpoint}", func(r *http.Request) error {
			return a.Unlink(r.Context(), id(r), r.PathValue("endpoint"))
		}),
		get("suggestions", func(r *http.Request) (any, error) {
			v, err := a.Suggestions(r.Context(), place(r))
			return list("suggestions", v, err)
		}),
		get("history", func(r *http.Request) (any, error) {
			v, err := a.History(r.Context(), r.URL.Query().Get("subject"))
			return list("entries", v, err)
		}),

		get("findings", paged(func(r *http.Request, q model.Query) (model.Page[model.Finding], error) {
			return a.Findings(r.Context(), q)
		})),
		act("POST /api/v1/findings/{id}/acknowledge", func(r *http.Request) error { return a.Acknowledge(r.Context(), "finding", id(r)) }),
		get("changes", paged(func(r *http.Request, q model.Query) (model.Page[model.Change], error) {
			return a.Changes(r.Context(), q)
		})),
		act("POST /api/v1/changes/{id}/acknowledge", func(r *http.Request) error { return a.Acknowledge(r.Context(), "change", id(r)) }),

		get("schedules", func(r *http.Request) (any, error) {
			v, err := a.Schedules(r.Context(), place(r))
			return list("schedules", v, err)
		}),
		get("schedules/events", func(r *http.Request) (any, error) {
			v, err := a.ScheduleEvents(r.Context(), r.URL.Query().Get("schedule"), place(r))
			return list("events", v, err)
		}),
		{pattern: "POST /api/v1/schedules", status: http.StatusCreated, h: saveSchedule},
		{pattern: "PUT /api/v1/schedules/{id}", status: http.StatusOK, h: saveSchedule},
		act("POST /api/v1/schedules/{id}/disable", func(r *http.Request) error { return a.DisableSchedule(r.Context(), id(r)) }),
		act("DELETE /api/v1/schedules/{id}", func(r *http.Request) error { return a.DeleteSchedule(r.Context(), id(r)) }),
		act("POST /api/v1/monitor/start", func(r *http.Request) error { return a.StartMonitor(r.Context()) }),
		act("POST /api/v1/monitor/stop", func(*http.Request) error { a.StopMonitor(); return nil }),

		{pattern: "POST /api/v1/reports", raw: s.report},
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var x struct {
		Token string `json:"token"`
	}
	if err := decode(r, &x); err != nil {
		s.failure(w, r, err)
		return
	}
	v, err := s.auth.Exchange(x.Token)
	if err != nil {
		s.failure(w, r, err)
		return
	}
	// Cookies go to every port of an address, so other local servers can see
	// this one. That is why the key exists and travels separately.
	http.SetCookie(w, &http.Cookie{Name: cookieName(v.Key), Value: v.Cookie, Path: "/api/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(auth.SessionLife.Seconds())})
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"schema_version":%d,"key":%q,"expires_at":%q}`, model.SchemaVersion, v.Key, v.Expires.UTC().Format(time.RFC3339))
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	name := cookieName(r.Header.Get(keyHeader))
	if c, err := r.Cookie(name); err == nil {
		s.auth.Revoke(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: name, Path: "/api/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	var x struct {
		RunIDs    []string      `json:"run_ids"`
		Format    report.Format `json:"format"`
		Addresses bool          `json:"addresses"`
		Names     bool          `json:"names"`
	}
	if err := decode(r, &x); err != nil {
		s.failure(w, r, err)
		return
	}
	types := map[report.Format]string{report.JSON: "application/json", report.CSV: "text/csv; charset=utf-8", report.HTML: "text/html; charset=utf-8"}
	if !slices.Contains([]report.Format{report.JSON, report.CSV, report.HTML}, x.Format) {
		s.failure(w, r, app.Inputf("the format must be json, csv or html"))
		return
	}
	rep, err := s.app.BuildReport(r.Context(), x.RunIDs, report.Disclosure{Addresses: x.Addresses, Names: x.Names})
	if err != nil {
		s.failure(w, r, err)
		return
	}
	var b bytes.Buffer
	if err := report.Render(r.Context(), &b, x.Format, rep); err != nil {
		s.failure(w, r, err)
		return
	}
	w.Header().Set("Content-Type", types[x.Format])
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="netra-report-%s.%s"`, rep.GeneratedAt.Format("20060102-150405"), x.Format))
	_, _ = w.Write(b.Bytes())
}
