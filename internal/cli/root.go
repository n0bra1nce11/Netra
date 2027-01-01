// Package cli is the command line surface. It holds no scanning logic of its
// own: every operation goes through package app.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
	"github.com/n0bra1nce11/Netra/internal/version"
)

// Exit codes are part of the command line contract.
const (
	ExitOK      = 0 // the operation finished
	ExitError   = 1 // the operation failed
	ExitUsage   = 2 // the command line was wrong
	ExitDenied  = 3 // scope or approval does not permit the operation
	ExitPartial = 4 // a scan ended before its plan was covered
)

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func usagef(format string, a ...any) error {
	return &exitError{ExitUsage, fmt.Errorf(format, a...)}
}

// Execute runs one command line and returns its exit code. Results go to out;
// progress and errors go to errOut, so JSON on out is always clean.
func Execute(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	root := newRoot()
	root.SetArgs(args)
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errOut)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return ExitOK
	}
	fmt.Fprintln(errOut, "netra: "+sanitize.Terminal(err.Error()))
	var ee *exitError
	var ie *app.InputError
	switch {
	case errors.As(err, &ee):
		return ee.code
	case errors.As(err, &ie):
		return ExitUsage
	case errors.Is(err, policy.ErrDenied):
		return ExitDenied
	}
	return ExitError
}

func newRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "netra",
		Short:         "Discover and track services on networks you are authorised to assess",
		SilenceErrors: true,
		SilenceUsage:  true,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return usagef("unknown command %q; see netra --help", args[0])
			}
			return nil
		},
		RunE: func(c *cobra.Command, _ []string) error { return c.Help() },
	}
	root.CompletionOptions.HiddenDefaultCmd = true
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &exitError{ExitUsage, err} })
	root.PersistentFlags().String("state-dir", "", "directory for Netra's data (default $NETRA_STATE_DIR, or ~/.local/state/netra)")
	root.PersistentFlags().Bool("json", false, "print JSON on standard output")
	root.AddCommand(versionCmd(), interfacesCmd(), scopeCmd(), profileCmd(), scanCmd(), jobCmd(), runCmd(), deviceCmd(), serviceCmd(), endpointCmd(), appCmd(),
		scheduleCmd(), networkCmd(), placeCmd(), settingsCmd(), storageCmd(), doctorCmd(), adapterCmd(), statusCmd(), serveCmd(), openCmd(), stopCmd(), monitorCmd(), reportCmd())
	root.AddCommand(historyCmds()...)
	return root
}

// args turns a cobra argument check into a usage error.
func args(p cobra.PositionalArgs) cobra.PositionalArgs {
	return func(c *cobra.Command, a []string) error {
		if err := p(c, a); err != nil {
			return &exitError{ExitUsage, err}
		}
		return nil
	}
}

func writeJSON(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

func versionCmd() *cobra.Command {
	return &cobra.Command{Use: "version", Short: "Print the version", Args: args(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			v := version.Get()
			if wantJSON(c) {
				return writeJSON(c.OutOrStdout(), v)
			}
			_, err := fmt.Fprintf(c.OutOrStdout(), "netra %s (%s%s, %s, %s)\n", v.Version, v.Commit, map[bool]string{true: " with changes"}[v.Modified], v.Go, v.Platform)
			return err
		}}
}
