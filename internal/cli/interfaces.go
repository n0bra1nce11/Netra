package cli

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/platform"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
)

func interfacesCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{Use: "interfaces", Short: "List network interfaces; sends no traffic", Args: args(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			ifs, err := platform.New().Interfaces(c.Context())
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(c.OutOrStdout(), struct {
					SchemaVersion int               `json:"schema_version"`
					Interfaces    []model.Interface `json:"interfaces"`
				}{model.SchemaVersion, ifs})
			}
			w := tabwriter.NewWriter(c.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tKIND\tIPV4\tSCANNABLE")
			for _, i := range ifs {
				var p []string
				for _, x := range i.Prefixes {
					p = append(p, x.String())
				}
				s := "yes"
				if !i.Scannable {
					s = "no: " + i.Reason
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", sanitize.Terminal(i.Name), i.Kind, strings.Join(p, " "), s)
			}
			return w.Flush()
		}}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}
