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

func identity(d model.Device) string {
	switch {
	case d.Superseded:
		return "replaced by another device"
	case d.Uncertain:
		return "uncertain: " + d.IdentityNote
	}
	return "matched by hardware address"
}

func deviceCmd() *cobra.Command {
	list := listCmd("list", "List devices", "ID|NETWORK|ADDRESS|MAC|LABEL|STATE|LAST SEEN|IDENTITY", (*app.App).Devices, func(d model.Device) []string {
		return []string{d.ID, short(d.NetworkID), d.Address, d.MAC, d.Label, string(d.State), when(d.LastSeen), identity(d)}
	})
	var reviewed bool
	label := &cobra.Command{Use: "label DEVICE LABEL", Short: "Set your label of a device", Args: args(cobra.ExactArgs(2)), RunE: func(c *cobra.Command, x []string) error {
		if err := withApp(c, func(ctx context.Context, a *app.App) error {
			d, err := a.Device(ctx, x[0])
			if err != nil {
				return err
			}
			if !c.Flags().Changed("reviewed") {
				reviewed = d.Reviewed
			}
			return a.AnnotateDevice(ctx, x[0], x[1], reviewed)
		}); err != nil {
			return err
		}
		return done(c, "The label is saved.")
	}}
	label.Flags().BoolVar(&reviewed, "reviewed", false, "also mark the device as reviewed; --reviewed=false takes the mark back")
	show := showCmd("show DEVICE", "Show a device and what you recorded about it", "device", (*app.App).Device, func(d model.Device) [][2]string {
		return [][2]string{{"Device", d.ID}, {"Network", d.NetworkID}, {"Address", d.Address}, {"MAC", d.MAC}, {"Label", d.Label}, {"Reviewed", yesNo(d.Reviewed)}, {"State", string(d.State)},
			{"First seen", when(d.FirstSeen)}, {"Last seen", when(d.LastSeen)}, {"Last checked", when(d.LastChecked)}, {"Identity", identity(d)}, {"Maybe also", d.PossiblyDevice}}
	})
	return group("device", "Show and label devices", list, show, label)
}

func hint(s model.Service) string {
	return strings.Join(strings.Fields(s.Hint.Name+" "+s.Hint.Product+" "+s.Hint.Version), " ")
}

func serviceCmd() *cobra.Command {
	list := listCmd("list", "List services", "ID|NETWORK|ADDRESS|SERVICE|CONFIDENCE|STATE|LAST SEEN|REVIEWED", (*app.App).Services, func(s model.Service) []string {
		return []string{s.ID, short(s.NetworkID), fmt.Sprintf("%s:%d/%s", s.Address, s.Port, s.Protocol), hint(s),
			string(s.Hint.Confidence), string(s.State), when(s.LastSeen), mark(s.Reviewed, "yes")}
	})
	var undo bool
	review := simple("review SERVICE", "Mark a service as reviewed", 1, "", func(c *cobra.Command, x []string) (string, error) {
		msg := "Marked as reviewed."
		if undo {
			msg = "The mark is taken back."
		}
		return msg, withApp(c, func(ctx context.Context, a *app.App) error { return a.ReviewService(ctx, x[0], !undo) })
	})
	review.Flags().BoolVar(&undo, "undo", false, "take the mark back")
	show := showCmd("show SERVICE", "Show a service and how it was identified", "service", (*app.App).Service, func(s model.Service) [][2]string {
		return [][2]string{{"Service", s.ID}, {"Network", s.NetworkID}, {"Device", s.DeviceID}, {"Address", fmt.Sprintf("%s:%d/%s", s.Address, s.Port, s.Protocol)}, {"Name", hint(s)},
			{"Confidence", string(s.Hint.Confidence)}, {"Basis", s.Hint.Basis}, {"State", string(s.State)}, {"Reviewed", yesNo(s.Reviewed)},
			{"First seen", when(s.FirstSeen)}, {"Last seen", when(s.LastSeen)}, {"Last checked", when(s.LastChecked)}, {"Last run", s.LastRunID}}
	})
	return group("service", "Show services", list, show, review)
}

func endpointCmd() *cobra.Command {
	list := listCmd("list", "List web endpoints", "ID|NETWORK|URL|TITLE|STATUS|STATE|LAST SEEN", (*app.App).Endpoints, func(e model.Endpoint) []string {
		return []string{e.ID, short(e.NetworkID), e.URL, e.Web.Title, fmt.Sprint(e.Web.Status), string(e.State), when(e.LastSeen)}
	})
	show := showCmd("show ENDPOINT", "Show a web endpoint and its certificate", "endpoint", (*app.App).Endpoint, func(e model.Endpoint) [][2]string {
		out := [][2]string{{"Endpoint", e.ID}, {"Network", e.NetworkID}, {"Device", e.DeviceID}, {"URL", e.URL}, {"Address", e.Address}, {"Title", e.Web.Title}, {"Status", fmt.Sprint(e.Web.Status)},
			{"Redirects to", e.Web.RedirectTo}, {"Technologies", strings.Join(e.Web.Technologies, ", ")}, {"State", string(e.State)}, {"First seen", when(e.FirstSeen)}, {"Last seen", when(e.LastSeen)}, {"Last run", e.LastRunID}}
		if c := e.Web.Certificate; c != nil {
			out = append(out, [2]string{"Certificate", c.Subject}, [2]string{"Issuer", c.Issuer}, [2]string{"Names", strings.Join(c.Names, ", ")}, [2]string{"Valid", when(c.NotBefore) + " to " + when(c.NotAfter)},
				[2]string{"Validation", c.ValidationDetail}, [2]string{"SHA-256", c.Fingerprint}, [2]string{"TLS", c.TLSVersion})
		}
		return out
	})
	return group("endpoint", "Show web endpoints", list, show)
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

// address says where an endpoint is, or names it if it cannot be read.
func address(ctx context.Context, a *app.App, id string) string {
	if e, err := a.Endpoint(ctx, id); err == nil {
		return e.URL
	}
	return id
}

func printApp(ctx context.Context, a *app.App, w io.Writer, x model.Application) {
	fmt.Fprintf(w, "%s  %s\n", x.ID, sanitize.Terminal(x.Name))
	for _, l := range [][2]string{{"Description", x.Description}, {"Owner", x.Owner}, {"Team", x.Team}, {"Tags", strings.Join(x.Tags, ", ")}} {
		if l[1] != "" {
			fmt.Fprintf(w, "%-12s%s\n", l[0], sanitize.Terminal(l[1]))
		}
	}
	for _, l := range x.Links {
		note := ""
		if l.NeedsConfirmation {
			note = "(another device answers there now; link it again to confirm)"
		}
		fmt.Fprintln(w, strings.TrimSpace(fmt.Sprintf("Endpoint    %s  %s %s %s", l.EndpointID, sanitize.Terminal(address(ctx, a, l.EndpointID)), sanitize.Terminal(l.Environment), note)))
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
				return emit(c, x, func(w io.Writer) { printApp(ctx, a, w, x) })
			})
		}}
		f.add(c)
		return c
	}
	show := &cobra.Command{Use: "show APP", Short: "Show an application and its history", Args: args(cobra.ExactArgs(1)), RunE: func(c *cobra.Command, id []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			x, err := a.Application(ctx, id[0])
			if err != nil {
				return err
			}
			h, err := a.History(ctx, "application:"+x.ID)
			if err != nil {
				return err
			}
			return emit(c, x, func(w io.Writer) {
				printApp(ctx, a, w, x)
				for _, e := range h {
					fmt.Fprintf(w, "%s  %s %s\n", when(e.At), sanitize.Terminal(e.Action), sanitize.Terminal(e.Detail))
				}
			})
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
			s, err := a.Suggestions(ctx, "")
			if err != nil {
				return err
			}
			return emit(c, map[string]any{"schema_version": model.SchemaVersion, "suggestions": s}, func(w io.Writer) {
				var rows [][]string
				for _, x := range s {
					var where []string
					for _, id := range x.EndpointIDs {
						where = append(where, id+" "+address(ctx, a, id))
					}
					rows = append(rows, []string{strings.Join(where, ", "), x.Reason})
				}
				table(w, "ENDPOINTS|REASON", rows)
			})
		})
	}}
	return group("app", "Manage your directory of applications", list, show, save("add", "Add an application", 0), save("edit APP", "Change the given fields of an application", 1), link, unlink, del, suggest)
}
