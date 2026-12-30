package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
)

func mark(on bool, s string) string {
	if on {
		return s
	}
	return ""
}

func deviceCmd() *cobra.Command {
	list := listCmd("list", "List devices", "ID|ADDRESS|MAC|LABEL|STATE|LAST SEEN|IDENTITY", (*app.App).Devices, func(d model.Device) []string {
		id := "matched by hardware address"
		if d.Superseded {
			id = "replaced by another device"
		} else if d.Uncertain {
			id = "uncertain: " + d.IdentityNote
		}
		return []string{d.ID, d.Address, d.MAC, d.Label, string(d.State), when(d.LastSeen), id}
	})
	var reviewed bool
	label := &cobra.Command{Use: "label DEVICE LABEL", Short: "Set your label of a device", Args: args(cobra.ExactArgs(2)), RunE: func(c *cobra.Command, x []string) error {
		if err := withApp(c, func(ctx context.Context, a *app.App) error { return a.AnnotateDevice(ctx, x[0], x[1], reviewed) }); err != nil {
			return err
		}
		return done(c, "The label is saved.")
	}}
	label.Flags().BoolVar(&reviewed, "reviewed", false, "also mark the device as reviewed")
	return group("device", "Show and label devices", list, label)
}

func serviceCmd() *cobra.Command {
	list := listCmd("list", "List services", "ID|ADDRESS|SERVICE|CONFIDENCE|STATE|LAST SEEN|REVIEWED", (*app.App).Services, func(s model.Service) []string {
		return []string{s.ID, fmt.Sprintf("%s:%d/%s", s.Address, s.Port, s.Protocol), strings.Join(strings.Fields(s.Hint.Name+" "+s.Hint.Product+" "+s.Hint.Version), " "),
			string(s.Hint.Confidence), string(s.State), when(s.LastSeen), mark(s.Reviewed, "yes")}
	})
	review := simple("review SERVICE", "Mark a service as reviewed", 1, "", func(c *cobra.Command, x []string) (string, error) {
		return "Marked as reviewed.", withApp(c, func(ctx context.Context, a *app.App) error { return a.ReviewService(ctx, x[0], true) })
	})
	return group("service", "Show services", list, review)
}

func endpointCmd() *cobra.Command {
	return group("endpoint", "Show web endpoints", listCmd("list", "List web endpoints", "ID|URL|TITLE|STATUS|STATE|LAST SEEN", (*app.App).Endpoints, func(e model.Endpoint) []string {
		return []string{e.ID, e.URL, e.Web.Title, fmt.Sprint(e.Web.Status), string(e.State), when(e.LastSeen)}
	}))
}

type appFlags struct {
	name, description, owner, team string
	tags                           []string
	bookmark                       bool
}

func (f *appFlags) add(c *cobra.Command) {
	c.Flags().StringVar(&f.name, "name", "", "name")
	c.Flags().StringVar(&f.description, "description", "", "description")
	c.Flags().StringVar(&f.owner, "owner", "", "owner")
	c.Flags().StringVar(&f.team, "team", "", "team")
	c.Flags().StringSliceVar(&f.tags, "tag", nil, "tag; repeat for more")
	c.Flags().BoolVar(&f.bookmark, "bookmark", false, "bookmark the application")
}

func (f *appFlags) apply(c *cobra.Command, x *model.Application) {
	for name, set := range map[string]func(){
		"name": func() { x.Name = f.name }, "description": func() { x.Description = f.description }, "owner": func() { x.Owner = f.owner },
		"team": func() { x.Team = f.team }, "tag": func() { x.Tags = f.tags }, "bookmark": func() { x.Bookmarked = f.bookmark },
	} {
		if c.Flags().Changed(name) {
			set()
		}
	}
}

func printApp(w io.Writer, x model.Application) {
	fmt.Fprintf(w, "%s  %s\n", x.ID, sanitize.Terminal(x.Name))
	for _, l := range [][2]string{{"Description", x.Description}, {"Owner", x.Owner}, {"Team", x.Team}, {"Tags", strings.Join(x.Tags, ", ")}} {
		if l[1] != "" {
			fmt.Fprintf(w, "%-12s%s\n", l[0], sanitize.Terminal(l[1]))
		}
	}
	for _, l := range x.Links {
		fmt.Fprintf(w, "Endpoint    %s %s\n", l.EndpointID, sanitize.Terminal(l.Environment))
	}
}

func appCmd() *cobra.Command {
	list := listCmd("list", "List applications", "ID|NAME|OWNER|TEAM|TAGS|ENDPOINTS", (*app.App).Applications, func(x model.Application) []string {
		return []string{x.ID, x.Name, x.Owner, x.Team, strings.Join(x.Tags, ", "), fmt.Sprint(len(x.Links))}
	})
	save := func(use, short string, n int) *cobra.Command {
		var f appFlags
		c := &cobra.Command{Use: use, Short: short, Args: args(cobra.ExactArgs(n)), RunE: func(c *cobra.Command, id []string) error {
			return withApp(c, func(ctx context.Context, a *app.App) error {
				var x model.Application
				var err error
				if n == 1 {
					if x, err = a.Application(ctx, id[0]); err != nil {
						return err
					}
				}
				f.apply(c, &x)
				if x, err = a.SaveApplication(ctx, x); err != nil {
					return err
				}
				return emit(c, x, func(w io.Writer) { printApp(w, x) })
			})
		}}
		f.add(c)
		return c
	}
	show := &cobra.Command{Use: "show APP", Short: "Show an application", Args: args(cobra.ExactArgs(1)), RunE: func(c *cobra.Command, id []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			x, err := a.Application(ctx, id[0])
			if err != nil {
				return err
			}
			return emit(c, x, func(w io.Writer) { printApp(w, x) })
		})
	}}
	var env string
	link := simple("link APP ENDPOINT", "Record that an endpoint belongs to an application", 2, "", func(c *cobra.Command, x []string) (string, error) {
		return "Linked.", withApp(c, func(ctx context.Context, a *app.App) error { return a.Link(ctx, x[0], x[1], env) })
	})
	link.Flags().StringVar(&env, "environment", "", "environment, such as production or test")
	unlink := simple("unlink APP ENDPOINT", "Remove such a record; the endpoint stays", 2, "", func(c *cobra.Command, x []string) (string, error) {
		return "Unlinked.", withApp(c, func(ctx context.Context, a *app.App) error { return a.Unlink(ctx, x[0], x[1]) })
	})
	del := simple("delete APP", "Delete an application; its endpoints stay", 1, "deletes the application's record", func(c *cobra.Command, x []string) (string, error) {
		return "The application is deleted.", withApp(c, func(ctx context.Context, a *app.App) error { return a.DeleteApplication(ctx, x[0]) })
	})
	suggest := &cobra.Command{Use: "suggest", Short: "Show endpoints that may belong together; links nothing", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			s, err := a.Suggestions(ctx)
			if err != nil {
				return err
			}
			return emit(c, map[string]any{"schema_version": model.SchemaVersion, "suggestions": s}, func(w io.Writer) {
				var rows [][]string
				for _, x := range s {
					rows = append(rows, []string{strings.Join(x.EndpointIDs, " "), x.Reason})
				}
				table(w, "ENDPOINTS|REASON", rows)
			})
		})
	}}
	return group("app", "Manage your directory of applications", list, show, save("add", "Add an application", 0), save("edit APP", "Change the given fields of an application", 1), link, unlink, del, suggest)
}
