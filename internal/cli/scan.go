package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/control"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
)

func scanCmd() *cobra.Command {
	var approval string
	c := &cobra.Command{Use: "scan", Short: "Run an approved scan", Args: args(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			if approval == "" {
				return usagef("a scan needs --approval; create one with: netra scope approve")
			}
			var last time.Time
			progress := func(j model.Job) {
				if time.Since(last) >= time.Second || j.Attempted == j.Planned {
					last = time.Now()
					fmt.Fprintf(c.ErrOrStderr(), "%d of %d attempts, %d open ports\n", j.Attempted, j.Planned, j.Found)
				}
			}
			return withApp(c, func(ctx context.Context, a *app.App) error {
				run, err := runScan(c, ctx, a, approval, progress)
				if run.ID == "" {
					return err
				}
				if perr := emit(c, run, func(w io.Writer) { printRun(w, run) }); perr != nil {
					return perr
				}
				if run.State != model.JobCompleted {
					if err == nil {
						err = errors.New("the plan was not covered completely: " + run.Coverage.Reason)
					}
					return &exitError{ExitPartial, err}
				}
				return err
			})
		}}
	c.Flags().StringVar(&approval, "approval", "", "ID of the approval to use")
	return c
}

// runScan scans in the running Netra process if there is one, so that there
// is a single budget, and in this one otherwise.
func runScan(c *cobra.Command, ctx context.Context, a *app.App, approval string, progress func(model.Job)) (model.Run, error) {
	var j model.Job
	ok, err := remote(c, "scan", approval, &j)
	if err != nil {
		return model.Run{}, err
	}
	if !ok {
		return a.RunScan(ctx, approval, "", progress)
	}
	ask := func(cmd string, out any) error {
		ok, err := remote(c, cmd, j.ID, out)
		if err == nil && !ok {
			err = errors.New("Netra was stopped during the scan; what it found is in: netra run list")
		}
		return err
	}
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for !j.State.Done() {
		select {
		case <-t.C:
		case <-ctx.Done():
			ctx = context.WithoutCancel(ctx) // to be able to say so
			c.SetContext(ctx)
			_ = ask("cancel", nil) // the job says below how it ended
		}
		if err := ask("job", &j); err != nil {
			return model.Run{}, err
		}
		progress(j)
	}
	if j.Error != "" {
		err = errors.New(j.Error)
	}
	if j.RunID == "" {
		if err == nil {
			err = context.Canceled
		}
		return model.Run{}, err
	}
	run, rerr := a.Run(ctx, j.RunID)
	return run, errors.Join(err, rerr)
}

func printRun(w io.Writer, r model.Run) {
	c := r.Coverage
	fmt.Fprintf(w, "Run %s: %s\n", r.ID, r.State)
	fmt.Fprintf(w, "%s to %s, profile %s, from %s\n", when(r.StartedAt), when(r.FinishedAt), sanitize.Terminal(r.Profile), sanitize.Terminal(c.Vantage))
	fmt.Fprintf(w, "%d of %d planned attempts\n", c.Attempted, c.Planned)
	if c.Reason != "" {
		fmt.Fprintln(w, "Note: "+sanitize.Terminal(c.Reason))
	}
	if r.Source == model.SourceNative {
		if r.ComparedWith != "" {
			fmt.Fprintf(w, "Changes are relative to run %s\n", r.ComparedWith)
		} else {
			fmt.Fprintln(w, "No changes were looked for: there is no earlier run with the same scope name and profile that asked the same")
		}
	}
	hosts := map[model.HostState]int{}
	open := 0
	for _, t := range c.Targets {
		hosts[t.Host]++
		open += len(t.Open)
	}
	fmt.Fprintf(w, "%d addresses answered, %d did not answer, %d known from the neighbour table only, %d untested or unknown; %d open ports\n",
		hosts[model.HostReachable], hosts[model.HostUnresponsive], hosts[model.HostPreviously], hosts[model.HostUntested]+hosts[model.HostUnknown], open)
	fmt.Fprintln(w, "An address or port that did not answer may still be there.")
}

func jobCmd() *cobra.Command {
	list := &cobra.Command{Use: "list", Short: "List the jobs of the running Netra process", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		jobs := []model.Job{}
		if _, err := remote(c, "jobs", "", &jobs); err != nil {
			return err
		}
		return emit(c, map[string]any{"schema_version": model.SchemaVersion, "jobs": jobs}, func(w io.Writer) {
			var rows [][]string
			for _, j := range jobs {
				rows = append(rows, []string{j.ID, j.Kind, string(j.State), when(j.StartedAt), fmt.Sprintf("%d of %d", j.Attempted, j.Planned), fmt.Sprint(j.Found), j.RunID, j.Error})
			}
			table(w, "ID|KIND|STATE|STARTED|ATTEMPTS|OPEN|RUN|ERROR", rows)
		})
	}}
	cancel := simple("cancel JOB", "Stop a job of the running Netra process; what it found is kept", 1, "", func(c *cobra.Command, x []string) (string, error) {
		ok, err := remote(c, "cancel", x[0], nil)
		if err == nil && !ok {
			err = control.ErrNotRunning
		}
		return "The job is cancelled.", err
	})
	return group("job", "Show and stop scans of the running Netra process", list, cancel)
}

func describeObservation(o model.Observation) string {
	switch {
	case o.Web != nil:
		return fmt.Sprintf("%s status %d %s", o.Web.Scheme, o.Web.Status, o.Web.Title)
	case o.Service != nil:
		return fmt.Sprintf("%s %s %s", o.Service.Name, o.Service.Product, o.Service.Version)
	}
	return string(o.Host) + " " + o.MAC
}

func runCmd() *cobra.Command {
	list := listCmd("list", "List runs, newest first", "ID|NETWORK|STARTED|SOURCE|STATE|SCOPE|PROFILE|OBSERVATIONS", (*app.App).Runs, func(r model.Run) []string {
		return []string{r.ID, short(r.NetworkID), when(r.StartedAt), string(r.Source), string(r.State), r.ScopeName, r.Profile, fmt.Sprint(r.Observations)}
	})
	show := &cobra.Command{Use: "show RUN", Short: "Show a run with its evidence", Args: args(cobra.ExactArgs(1)), RunE: func(c *cobra.Command, x []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			r, err := a.Run(ctx, x[0])
			if err != nil {
				return err
			}
			obs, err := a.Observations(ctx, x[0])
			if err != nil {
				return err
			}
			return emit(c, map[string]any{"schema_version": model.SchemaVersion, "run": r, "observations": obs}, func(w io.Writer) {
				printRun(w, r)
				var rows [][]string
				for _, o := range obs {
					conf := o.Evidence.Confidence
					if o.Service != nil {
						conf = o.Service.Confidence
					}
					port := "-"
					if o.Port != 0 {
						port = fmt.Sprintf("%d/%s", o.Port, o.Protocol)
					}
					rows = append(rows, []string{o.Address, port, string(o.Kind), describeObservation(o), string(conf), string(o.Evidence.Method)})
				}
				table(w, "ADDRESS|PORT|KIND|EVIDENCE|CONFIDENCE|METHOD", rows)
			})
		})
	}}
	del := simple("delete RUN", "Delete a run and its evidence", 1, "deletes the run's evidence for good", func(c *cobra.Command, x []string) (string, error) {
		return "The run is deleted.", withApp(c, func(ctx context.Context, a *app.App) error { return a.DeleteRun(ctx, x[0]) })
	})
	return group("run", "Show past runs", list, show, del)
}

func place(addr string, port uint16, host string) string {
	if port != 0 {
		addr = fmt.Sprintf("%s:%d", addr, port)
	}
	if host != "" {
		addr += " (" + host + ")"
	}
	return addr
}

func changeRow(x model.Change) []string {
	where := place(x.Address, x.Port, x.Hostname)
	seen := ""
	if x.Acknowledged {
		seen = "yes"
	}
	return []string{x.ID, short(x.NetworkID), when(x.DetectedAt), string(x.Kind), x.Subject, where, x.Detail, seen}
}

const changeHead = "ID|NETWORK|WHEN|CHANGE|SUBJECT|WHERE|DETAIL|SEEN"

func historyCmds() []*cobra.Command {
	compare := &cobra.Command{Use: "compare BEFORE AFTER", Short: "Compare two runs", Args: args(cobra.ExactArgs(2)), RunE: func(c *cobra.Command, x []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			ch, err := a.Compare(ctx, x[0], x[1])
			if err != nil {
				return err
			}
			return emit(c, map[string]any{"schema_version": model.SchemaVersion, "changes": ch}, func(w io.Writer) {
				var rows [][]string
				for _, y := range ch {
					rows = append(rows, changeRow(y))
				}
				table(w, changeHead, rows)
			})
		})
	}}
	findings := listCmd("findings", "List observations that deserve a look", "ID|NETWORK|LEVEL|FINDING|WHERE|EVIDENCE|CONFIDENCE|OBSERVED|SEEN", (*app.App).Findings, func(f model.Finding) []string {
		where := place(f.Address, f.Port, f.Hostname)
		observed := when(f.ObservedAt)
		if f.Stale {
			observed += " (no longer)"
		}
		return []string{f.ID, short(f.NetworkID), string(f.Level), f.Title, where, f.Evidence, string(f.Confidence), observed, map[bool]string{true: "yes"}[f.Acknowledged]}
	})
	ack := simple("ack change|finding ID", "Mark a change or finding as seen", 2, "", func(c *cobra.Command, x []string) (string, error) {
		return "Marked as seen.", withApp(c, func(ctx context.Context, a *app.App) error { return a.Acknowledge(ctx, x[0], x[1]) })
	})
	var network string
	baseline := &cobra.Command{Use: "baseline [RUN]", Short: "Report later differences from this run as findings", Args: args(cobra.MaximumNArgs(1))}
	baseline.Flags().StringVar(&network, "clear", "", "remove the baseline of this network ID instead")
	setBaseline := simple("", "", 1, "", func(c *cobra.Command, x []string) (string, error) {
		return "The run is the baseline of its network.", withApp(c, func(ctx context.Context, a *app.App) error { return a.SetBaseline(ctx, x[0]) })
	})
	baseline.RunE = func(c *cobra.Command, x []string) error {
		if (network == "") == (len(x) == 0) {
			return usagef("give either a run, or --clear with a network ID")
		}
		if network == "" {
			return setBaseline.RunE(c, x)
		}
		if err := withApp(c, func(ctx context.Context, a *app.App) error { return a.ClearBaseline(ctx, network) }); err != nil {
			return err
		}
		return done(c, "The network has no baseline any more.")
	}
	var in string
	imp := &cobra.Command{Use: "import FILE", Short: "Import Nmap XML as a separate run; sends no traffic", Args: args(cobra.ExactArgs(1)), RunE: func(c *cobra.Command, x []string) error {
		f, err := os.Open(x[0])
		if err != nil {
			return err
		}
		defer f.Close()
		return withApp(c, func(ctx context.Context, a *app.App) error {
			r, err := a.Import(ctx, f, in)
			if err != nil {
				return err
			}
			return emit(c, r, func(w io.Writer) {
				fmt.Fprintf(w, "Imported as run %s with %d observations. It stays separate from live results.\n", r.ID, r.Observations)
				if r.Coverage.Reason != "" {
					fmt.Fprintln(w, "Note: "+r.Coverage.Reason)
				}
			})
		})
	}}
	imp.Flags().StringVar(&in, "place", "", "the place it belongs to")
	return []*cobra.Command{compare, listCmd("changes", "List detected changes, newest first", changeHead, (*app.App).Changes, changeRow), findings, ack, baseline, imp}
}
