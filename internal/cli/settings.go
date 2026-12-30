package cli

import (
	"context"
	"io"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/model"
)

func networkCmd() *cobra.Command {
	list := &cobra.Command{Use: "list", Short: "List the networks that were scanned", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			all, err := a.Networks(ctx)
			if err != nil {
				return err
			}
			return emit(c, map[string]any{"schema_version": model.SchemaVersion, "networks": all}, func(w io.Writer) {
				var rows [][]string
				for _, n := range all {
					rows = append(rows, []string{n.ID, n.Name, n.Identity.Prefix, n.Identity.Interface, n.Identity.Gateway, n.Identity.GatewayMAC, when(n.LastRunAt)})
				}
				table(w, "ID|NAME|ADDRESSES|INTERFACE|GATEWAY|GATEWAY MAC|LAST SCAN", rows)
			})
		})
	}}
	name := simple("name NETWORK NAME", "Say what you call a network; an empty name removes it", 2, "", func(c *cobra.Command, x []string) (string, error) {
		return "Saved.", withApp(c, func(ctx context.Context, a *app.App) error {
			id, err := a.NetworkID(ctx, x[0])
			if err != nil {
				return err
			}
			return a.NameNetwork(ctx, id, x[1])
		})
	})
	return group("network", "Show and name the networks you scanned", list, name)
}

func settingsCmd() *cobra.Command {
	const later = "Saved. A running Netra uses it after: netra stop. Approvals keep their number of addresses and timeouts."
	list := &cobra.Command{Use: "list", Short: "Show the saved settings and their defaults", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		return withApp(c, func(_ context.Context, a *app.App) error {
			all := a.Config.Settings()
			return emit(c, map[string]any{"schema_version": model.SchemaVersion, "settings": all}, func(w io.Writer) {
				var rows [][]string
				for _, s := range all {
					rows = append(rows, []string{s.Name, s.Value, s.Default})
				}
				table(w, "SETTING|VALUE|DEFAULT", rows)
			})
		})
	}}
	set := simple("set SETTING VALUE", "Change a setting", 2, "", func(c *cobra.Command, x []string) (string, error) {
		return later, withApp(c, func(_ context.Context, a *app.App) error {
			if x[1] == "" {
				return app.Inputf("give a value, or use: netra settings reset %s", x[0])
			}
			_, err := a.SaveSettings(map[string]string{x[0]: x[1]})
			return err
		})
	})
	reset := simple("reset SETTING", "Go back to the default of a setting", 1, "", func(c *cobra.Command, x []string) (string, error) {
		return later, withApp(c, func(_ context.Context, a *app.App) error {
			_, err := a.SaveSettings(map[string]string{x[0]: ""})
			return err
		})
	})
	return group("settings", "Show and change limits and the port", list, set, reset)
}
