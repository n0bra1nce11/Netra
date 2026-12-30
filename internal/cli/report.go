package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/report"
)

// writeFile writes a private file in one step. It never follows a link at
// path, and replaces a file only if told to.
func writeFile(path string, b []byte, overwrite bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".netra-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if overwrite {
		return os.Rename(f.Name(), path)
	}
	if err := os.Link(f.Name(), path); errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s exists already; use --overwrite to replace it", path)
	} else {
		return err
	}
}

func reportCmd() *cobra.Command {
	var format, output string
	var overwrite bool
	var d report.Disclosure
	c := &cobra.Command{Use: "report RUN...", Short: "Export runs as HTML, CSV or JSON",
		Long: "Export runs as HTML, CSV or JSON. Unless told otherwise, a report replaces addresses, host names and interfaces by neutral names and leaves out page titles, applications and owners. Look at a report before you share it.",
		Args: args(cobra.MinimumNArgs(1)),
		RunE: func(c *cobra.Command, ids []string) error {
			if f := report.Format(format); f != report.HTML && f != report.CSV && f != report.JSON {
				return usagef("--format must be html, csv or json")
			}
			return withApp(c, func(ctx context.Context, a *app.App) error {
				r, err := a.BuildReport(ctx, ids, d)
				if err != nil {
					return err
				}
				var b bytes.Buffer
				if err := report.Render(ctx, &b, report.Format(format), r); err != nil {
					return err
				}
				shown := map[bool]string{true: "shown", false: "hidden"}
				fmt.Fprintf(c.ErrOrStderr(), "%d runs, %d observations, %d findings, %d changes. Addresses are %s, names are %s.\n",
					len(r.Runs), len(r.Observations), len(r.Findings), len(r.Changes), shown[d.Addresses], shown[d.Names])
				if output == "" || output == "-" {
					_, err := c.OutOrStdout().Write(b.Bytes())
					return err
				}
				if err := writeFile(output, b.Bytes(), overwrite); err != nil {
					return err
				}
				return done(c, "Report written to %s", output)
			})
		}}
	f := c.Flags()
	f.StringVarP(&format, "format", "f", "html", "html, csv or json")
	f.StringVarP(&output, "output", "o", "", "file to write; standard output if left out")
	f.BoolVar(&overwrite, "overwrite", false, "replace the file if it exists")
	f.BoolVar(&d.Addresses, "addresses", false, "show IP addresses, host names, hardware addresses and interfaces")
	f.BoolVar(&d.Names, "names", false, "show page titles, scope names, applications and owners")
	return c
}
