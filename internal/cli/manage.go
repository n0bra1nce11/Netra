package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/control"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/storage"
)

// scheduleRequest is a schedule change sent to the running process.
type scheduleRequest struct {
	Schedule model.Schedule `json:"schedule"`
	Approval string         `json:"approval"`
}

func saveSchedule(c *cobra.Command, s model.Schedule, approval string) (out model.Schedule, err error) {
	b, err := json.Marshal(scheduleRequest{s, approval})
	if err != nil {
		return out, err
	}
	ok, err := remote(c, "schedule-save", string(b), &out)
	if ok || err != nil {
		return out, err
	}
	err = withApp(c, func(ctx context.Context, a *app.App) error { out, err = a.SaveSchedule(ctx, s, approval); return err })
	return out, err
}

// printSchedules shows schedules with the end of the approval each depends on.
func printSchedules(c *cobra.Command, w io.Writer, all ...model.Schedule) {
	until := map[string]time.Time{}
	_ = withApp(c, func(ctx context.Context, a *app.App) error { // without it the column stays empty
		for _, s := range all {
			if ap, err := a.Store.Approval(ctx, s.ApprovalID); err == nil {
				until[s.ID] = ap.ExpiresAt
			}
		}
		return nil
	})
	var rows [][]string
	for _, s := range all {
		rows = append(rows, append(scheduleRow(s), when(until[s.ID])))
	}
	table(w, scheduleHead, rows)
}

func scheduleRow(s model.Schedule) []string {
	state := string(s.State)
	if s.Reason != "" {
		state += ": " + s.Reason
	}
	return []string{s.ID, s.Name, s.Interval.String(), state, when(s.LastRunAt), s.LastResult, when(s.NextRunAt), fmt.Sprint(s.Missed)}
}

const scheduleHead = "ID|NAME|EVERY|STATE|LAST RUN|RESULT|NEXT|MISSED|APPROVED UNTIL"

func scheduleCmd() *cobra.Command {
	list := &cobra.Command{Use: "list", Short: "List schedules", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			all, err := a.Schedules(ctx, "")
			if err != nil {
				return err
			}
			return emit(c, map[string]any{"schema_version": model.SchemaVersion, "schedules": all}, func(w io.Writer) {
				printSchedules(c, w, all...)
				fmt.Fprintln(w, "Schedules run only while monitoring runs: netra monitor start")
			})
		})
	}}
	var name, every, approval string
	add := &cobra.Command{Use: "add", Short: "Repeat an approved scan while monitoring runs", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		d, err := duration("every", every)
		if err != nil {
			return err
		}
		s, err := saveSchedule(c, model.Schedule{Name: name, Interval: d}, approval)
		if err != nil {
			return err
		}
		return emit(c, s, func(w io.Writer) { printSchedules(c, w, s) })
	}}
	add.Flags().StringVar(&name, "name", "", "name of the schedule")
	add.Flags().StringVar(&every, "every", "1h", "interval, at least 15m")
	add.Flags().StringVar(&approval, "approval", "", "ID of the approval to use")
	var again string
	enable := &cobra.Command{Use: "enable SCHEDULE", Short: "Enable a schedule again under an approval", Args: args(cobra.ExactArgs(1)), RunE: func(c *cobra.Command, x []string) error {
		var s model.Schedule
		err := withApp(c, func(ctx context.Context, a *app.App) (err error) { s, err = a.Schedule(ctx, x[0]); return err })
		if err != nil {
			return err
		}
		if again == "" {
			again = s.ApprovalID
		}
		if s, err = saveSchedule(c, s, again); err != nil {
			return err
		}
		return emit(c, s, func(w io.Writer) { printSchedules(c, w, s) })
	}}
	enable.Flags().StringVar(&again, "approval", "", "ID of a new approval; the schedule's own if left out")
	act := func(cmd string, f func(*app.App, context.Context, string) error, msg string) func(c *cobra.Command, x []string) (string, error) {
		return func(c *cobra.Command, x []string) (string, error) {
			ok, err := remote(c, cmd, x[0], nil)
			if !ok && err == nil {
				err = withApp(c, func(ctx context.Context, a *app.App) error { return f(a, ctx, x[0]) })
			}
			return msg, err
		}
	}
	history := &cobra.Command{Use: "history [SCHEDULE]", Short: "Show what schedules did and missed", Args: args(cobra.MaximumNArgs(1)), RunE: func(c *cobra.Command, x []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			id := ""
			if len(x) == 1 {
				id = x[0]
			}
			ev, err := a.ScheduleEvents(ctx, id, "")
			if err != nil {
				return err
			}
			return emit(c, map[string]any{"schema_version": model.SchemaVersion, "events": ev}, func(w io.Writer) {
				var rows [][]string
				for _, e := range ev {
					rows = append(rows, []string{when(e.At), e.ScheduleID, e.Event, e.Detail})
				}
				table(w, "WHEN|SCHEDULE|EVENT|DETAIL", rows)
			})
		})
	}}
	return group("schedule", "Repeat approved scans", list, add, enable,
		simple("disable SCHEDULE", "Disable a schedule and stop its scan", 1, "", act("schedule-disable", (*app.App).DisableSchedule, "The schedule is disabled.")),
		simple("delete SCHEDULE", "Delete a schedule", 1, "deletes the schedule", act("schedule-delete", (*app.App).DeleteSchedule, "The schedule is deleted.")), history)
}

func storageCmd() *cobra.Command {
	usage := &cobra.Command{Use: "usage", Short: "Show how much is stored", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			u, err := a.Usage(ctx)
			if err != nil {
				return err
			}
			return emit(c, u, func(w io.Writer) {
				fmt.Fprintf(w, "%.1f MiB used of %.0f MiB; %.1f MiB of backups\n", float64(u.UsedBytes)/(1<<20), float64(u.LimitBytes)/(1<<20), float64(u.Backups)/(1<<20))
			})
		})
	}}
	backup := simple("backup FILE", "Write a copy of the database to a new file", 1, "", func(c *cobra.Command, x []string) (string, error) {
		p, err := filepath.Abs(x[0])
		if err != nil {
			return "", err
		}
		return "Backup written to " + p, withApp(c, func(ctx context.Context, a *app.App) error { return a.Backup(ctx, p) })
	})
	restore := simple("restore FILE", "Replace the database with a backup", 1, "replaces the current database (a copy is kept in the backups directory), revokes approvals and pauses schedules", func(c *cobra.Command, x []string) (string, error) {
		dir, err := stateDir(c)
		if err != nil {
			return "", err
		}
		if err := storage.PrivateDir(dir); err != nil {
			return "", err
		}
		// Holding the instance lock keeps a Netra process from starting.
		s, err := control.Listen(dir, func(context.Context, string, string) (any, error) {
			return nil, errors.New("a backup is being restored")
		})
		if errors.Is(err, control.ErrRunning) {
			return "", errors.New("Netra is running; stop it first with: netra stop")
		}
		if err != nil {
			return "", err
		}
		defer s.Close()
		return "The backup is restored. Approve scopes again before scanning.", storage.Restore(c.Context(), dir, x[0])
	})
	var older string
	prune := &cobra.Command{Use: "prune", Short: "Delete old runs and their evidence", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		d, err := duration("older-than", older)
		if err != nil {
			return err
		}
		if err := confirmed(c, "deletes the evidence of runs older than "+older+" for good"); err != nil {
			return err
		}
		n := 0
		if err := withApp(c, func(ctx context.Context, a *app.App) (err error) { n, err = a.Prune(ctx, d); return err }); err != nil {
			return err
		}
		return done(c, "%d runs deleted.", n)
	}}
	prune.Flags().StringVar(&older, "older-than", "", "age, such as 90d")
	prune.Flags().Bool("yes", false, "confirm")
	return group("storage", "Back up, restore and clean up", usage, backup, restore, prune)
}

func doctorCmd() *cobra.Command {
	return &cobra.Command{Use: "doctor", Short: "Check this installation; sends no traffic", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			r := a.Doctor(ctx)
			bad := 0
			for _, x := range r {
				if !x.OK {
					bad++
				}
			}
			if err := emit(c, map[string]any{"schema_version": model.SchemaVersion, "checks": r}, func(w io.Writer) {
				var rows [][]string
				for _, x := range r {
					rows = append(rows, []string{x.Name, map[bool]string{true: "ok", false: "attention"}[x.OK], x.Detail})
				}
				table(w, "CHECK|RESULT|DETAIL", rows)
			}); err != nil {
				return err
			}
			if bad > 0 {
				return fmt.Errorf("%d of %d checks need attention", bad, len(r))
			}
			return nil
		})
	}}
}

func adapterCmd() *cobra.Command {
	return &cobra.Command{Use: "adapter", Short: "Show what can be done with an external scanner", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		return withApp(c, func(_ context.Context, a *app.App) error {
			x := a.Adapter()
			return emit(c, x, func(w io.Writer) {
				fmt.Fprintf(w, "%s installed: %v\nImport: yes, with: netra import FILE\nActive scans: no. %s\n", x.Tool, x.Installed, x.Reason)
			})
		})
	}}
}

func statusCmd() *cobra.Command {
	return &cobra.Command{Use: "status", Short: "Show whether Netra runs and what it does", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		var s app.Status
		running, err := remote(c, "status", "", &s)
		if err != nil {
			return err
		}
		if !running {
			if err := withApp(c, func(ctx context.Context, a *app.App) (err error) { s, err = a.Status(ctx); return err }); err != nil {
				return err
			}
			s.PID = 0
		}
		return emit(c, map[string]any{"schema_version": model.SchemaVersion, "running": running, "status": s}, func(w io.Writer) {
			if running {
				fmt.Fprintf(w, "Netra %s is running (process %d)\n", s.Version, s.PID)
			} else {
				fmt.Fprintln(w, "Netra is not running in the background")
			}
			if s.Monitoring {
				fmt.Fprintf(w, "Monitoring since %s\n", when(s.MonitoringSince))
			} else {
				fmt.Fprintln(w, "Monitoring is off")
			}
			fmt.Fprintf(w, "%d schedules enabled, %d paused; %d unseen changes, %d unseen findings\n", s.Schedules, s.SchedulesPaused, s.OpenChanges, s.OpenFindings)
			for _, j := range s.Jobs {
				if !j.State.Done() {
					fmt.Fprintf(w, "Job %s: %s, %d of %d attempts\n", j.ID, j.Kind, j.Attempted, j.Planned)
				}
			}
		})
	}}
}
