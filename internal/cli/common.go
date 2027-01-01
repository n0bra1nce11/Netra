package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/control"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
	"github.com/n0bra1nce11/Netra/internal/wire"
)

// openApp opens the application; tests replace it.
var openApp = wire.Open

// StateDir returns the directory for Netra's data.
func StateDir() (string, error) {
	if d := os.Getenv("NETRA_STATE_DIR"); d != "" {
		return filepath.Abs(d)
	}
	if d := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "netra"), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".local", "state", "netra"), nil
}

func stateDir(c *cobra.Command) (string, error) {
	if d, _ := c.Flags().GetString("state-dir"); d != "" {
		return filepath.Abs(d)
	}
	return StateDir()
}

func withApp(c *cobra.Command, f func(ctx context.Context, a *app.App) error) error {
	dir, err := stateDir(c)
	if err != nil {
		return err
	}
	a, err := openApp(c.Context(), dir)
	if err != nil {
		return err
	}
	defer a.Close()
	return f(c.Context(), a)
}

// remote asks the running process to do something. It returns false if there
// is none, and the caller then does it itself.
func remote(c *cobra.Command, cmd, arg string, out any) (bool, error) {
	dir, err := stateDir(c)
	if err != nil {
		return false, err
	}
	err = control.Call(c.Context(), dir, cmd, arg, out)
	if errors.Is(err, control.ErrNotRunning) {
		return false, nil
	}
	return true, err
}

func wantJSON(c *cobra.Command) bool { v, _ := c.Flags().GetBool("json"); return v }

// emit prints v as JSON, or lets text print it.
func emit(c *cobra.Command, v any, text func(w io.Writer)) error {
	if wantJSON(c) {
		return writeJSON(c.OutOrStdout(), v)
	}
	text(c.OutOrStdout())
	return nil
}

// table prints rows; every cell is made safe for a terminal.
func table(w io.Writer, head string, rows [][]string) {
	t := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(t, strings.ReplaceAll(head, "|", "\t"))
	for _, r := range rows {
		for i := range r {
			r[i] = sanitize.Terminal(r[i])
		}
		fmt.Fprintln(t, strings.Join(r, "\t"))
	}
	t.Flush()
}

func done(c *cobra.Command, format string, a ...any) error {
	msg := fmt.Sprintf(format, a...)
	return emit(c, map[string]any{"schema_version": model.SchemaVersion, "result": msg}, func(w io.Writer) { fmt.Fprintln(w, sanitize.Terminal(msg)) })
}

func when(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func more[T any](w io.Writer, p model.Page[T]) {
	if p.Offset+len(p.Items) < p.Total {
		fmt.Fprintf(w, "%d to %d of %d; use --offset and --limit for more\n", p.Offset+1, p.Offset+len(p.Items), p.Total)
	}
}

func confirmed(c *cobra.Command, what string) error {
	if yes, _ := c.Flags().GetBool("yes"); !yes {
		return usagef("this %s; repeat the command with --yes", what)
	}
	return nil
}

func duration(name, s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		if n, err := strconv.Atoi(d); err == nil && n > 0 && n < 100000 {
			return time.Duration(n) * 24 * time.Hour, nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, usagef("--%s: %q is not a duration such as 30m, 8h or 7d", name, s)
	}
	return d, nil
}

func queryFlags(c *cobra.Command, networks bool) func() model.Query {
	var q model.Query
	f := c.Flags()
	f.StringVar(&q.Search, "search", "", "show only entries containing this text")
	if networks {
		f.StringVar(&q.NetworkID, "network", "", "show only entries of this network: its name, or the beginning of its ID")
	}
	f.StringVar(&q.PlaceID, "place", "", "show only entries of this place: its name, or the beginning of its ID")
	f.IntVar(&q.Limit, "limit", model.DefaultPage, "entries per page, at most 500")
	f.IntVar(&q.Offset, "offset", 0, "entries to skip")
	return func() model.Query { return q }
}

// listCmd builds a command that prints one page of records.
func listCmd[T any](use, short, head string, get func(*app.App, context.Context, model.Query) (model.Page[T], error), row func(T) []string) *cobra.Command {
	c := &cobra.Command{Use: use, Short: short, Args: args(cobra.NoArgs)}
	q := queryFlags(c, strings.Contains(head, "NETWORK"))
	c.RunE = func(c *cobra.Command, _ []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			ask := q()
			if ask.NetworkID != "" {
				id, err := a.NetworkID(ctx, ask.NetworkID)
				if err != nil {
					return err
				}
				ask.NetworkID = id
			}
			if ask.PlaceID != "" {
				id, err := a.PlaceID(ctx, ask.PlaceID)
				if err != nil {
					return err
				}
				ask.PlaceID = id
			}
			p, err := get(a, ctx, ask)
			if err != nil {
				return err
			}
			named, err := networkCells(ctx, a, head)
			if err != nil {
				return err
			}
			return emit(c, p, func(w io.Writer) {
				rows := make([][]string, 0, len(p.Items))
				for _, x := range p.Items {
					rows = append(rows, named(row(x)))
				}
				table(w, head, rows)
				more(w, p)
			})
		})
	}
	return c
}

// networkCells returns a function that puts the user's name for a network in
// place of the short ID in the column NETWORK.
func networkCells(ctx context.Context, a *app.App, head string) (func([]string) []string, error) {
	col := slices.Index(strings.Split(head, "|"), "NETWORK")
	if col < 0 {
		return func(r []string) []string { return r }, nil
	}
	all, err := a.Store.NetworkNames(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for id, n := range all {
		names[short(id)] = n
	}
	return func(r []string) []string {
		if n := names[r[col]]; n != "" {
			r[col] = n
		}
		return r
	}, nil
}

// showCmd builds a command that prints one record and what the user recorded
// about it.
func showCmd[T any](use, short, subject string, get func(*app.App, context.Context, string) (T, error), lines func(T) [][2]string) *cobra.Command {
	return &cobra.Command{Use: use, Short: short, Args: args(cobra.ExactArgs(1)), RunE: func(c *cobra.Command, x []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			v, err := get(a, ctx, x[0])
			if err != nil {
				return err
			}
			h, err := a.History(ctx, subject+":"+x[0])
			if err != nil {
				return err
			}
			return emit(c, map[string]any{"schema_version": model.SchemaVersion, subject: v, "history": h}, func(w io.Writer) {
				for _, l := range lines(v) {
					if l[1] != "" {
						fmt.Fprintf(w, "%-14s%s\n", l[0], sanitize.Terminal(l[1]))
					}
				}
				for _, e := range h {
					fmt.Fprintf(w, "%s  %s %s\n", when(e.At), sanitize.Terminal(e.Action), sanitize.Terminal(e.Detail))
				}
			})
		})
	}}
}

func short(id string) string { return id[:min(8, len(id))] }

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func group(use, short string, sub ...*cobra.Command) *cobra.Command {
	c := &cobra.Command{Use: use, Short: short, RunE: func(c *cobra.Command, a []string) error {
		if len(a) > 0 {
			return usagef("unknown command %q for %q", a[0], c.CommandPath())
		}
		return c.Help()
	}}
	c.AddCommand(sub...)
	return c
}

// simple builds a command that takes IDs and reports one line.
func simple(use, short string, n int, danger string, f func(c *cobra.Command, args []string) (string, error)) *cobra.Command {
	c := &cobra.Command{Use: use, Short: short, Args: args(cobra.ExactArgs(n))}
	if danger != "" {
		c.Flags().Bool("yes", false, "confirm")
	}
	c.RunE = func(c *cobra.Command, a []string) error {
		if danger != "" {
			if err := confirmed(c, danger); err != nil {
				return err
			}
		}
		msg, err := f(c, a)
		if err != nil {
			return err
		}
		return done(c, "%s", msg)
	}
	return c
}
