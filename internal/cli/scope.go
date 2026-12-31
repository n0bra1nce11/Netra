package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
)

type scopeFlags struct {
	scope                     model.Scope
	hosts, methods            []string
	profile, ports, timeLimit string
	rate, concurrency         int
}

func (s *scopeFlags) add(c *cobra.Command) {
	f := c.Flags()
	f.StringVarP(&s.scope.Interface, "interface", "i", "", "network interface to scan from")
	f.StringSliceVarP(&s.scope.Targets, "target", "t", nil, "private IPv4 address or CIDR block; repeat for more")
	f.StringSliceVar(&s.scope.Exclusions, "exclude", nil, "address or CIDR block to leave out; repeat for more")
	f.StringSliceVar(&s.hosts, "host", nil, "host name to try, as name=address; Netra does not look names up")
	f.BoolVar(&s.scope.AllowRouted, "routed", false, "allow targets behind a gateway")
	f.StringVar(&s.scope.Name, "name", "", "name of the scope; runs with the same name and profile are compared")
	f.StringVarP(&s.profile, "profile", "p", "standard", "scan profile; see netra profile list")
	f.StringVar(&s.ports, "ports", "", "ports instead of the profile's, such as 80,443,8000-8010")
	f.StringSliceVar(&s.methods, "methods", nil, "methods instead of the profile's: tcp-connect, greeting, http, tls")
	f.IntVar(&s.rate, "rate", 0, "attempts per second, up to the configured limit")
	f.IntVar(&s.concurrency, "concurrency", 0, "simultaneous connections, up to the configured limit")
	f.StringVar(&s.timeLimit, "time-limit", "", "end the run after this time, up to the configured limit")
}

func parsePorts(s string) ([]uint16, error) {
	var out []uint16
	for part := range strings.SplitSeq(s, ",") {
		lo, hi, ranged := strings.Cut(strings.TrimSpace(part), "-")
		a, err := strconv.ParseUint(lo, 10, 16)
		b := a
		if err == nil && ranged {
			b, err = strconv.ParseUint(hi, 10, 16)
		}
		if err != nil || a == 0 || b < a {
			return nil, usagef("--ports: %q is not a port or a range", part)
		}
		for p := a; p <= b; p++ {
			out = append(out, uint16(p))
		}
	}
	return out, nil
}

func (s *scopeFlags) build(a *app.App) (model.Scope, model.Profile, error) {
	var p model.Profile
	i := slices.IndexFunc(a.Profiles(), func(p model.Profile) bool { return p.Name == s.profile })
	if i < 0 {
		return s.scope, p, usagef("there is no profile %q", s.profile)
	}
	p = a.Profiles()[i]
	if s.scope.Interface == "" || len(s.scope.Targets) == 0 {
		return s.scope, p, usagef("a scope needs --interface and --target")
	}
	var err error
	if s.ports != "" {
		if p.Ports, err = parsePorts(s.ports); err != nil {
			return s.scope, p, err
		}
		p.Name = "custom"
	}
	if s.methods != nil {
		p.Methods, p.Name = nil, "custom"
		for _, m := range s.methods {
			p.Methods = append(p.Methods, model.Method(m))
		}
	}
	if s.rate != 0 {
		p.Budget.AttemptsPerSecond = s.rate
	}
	if s.concurrency != 0 {
		p.Budget.MaxConcurrent = s.concurrency
	}
	if s.timeLimit != "" {
		if p.Budget.RunTimeout, err = duration("time-limit", s.timeLimit); err != nil {
			return s.scope, p, err
		}
	}
	s.scope.Hostnames = nil
	for _, h := range s.hosts {
		name, addr, _ := strings.Cut(h, "=")
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			return s.scope, p, usagef("--host: %q is not name=address", h)
		}
		s.scope.Hostnames = append(s.scope.Hostnames, model.HostMapping{Name: name, Address: ip})
	}
	return s.scope, p, nil
}

func printPlan(w io.Writer, p model.Plan) {
	b, e := p.Budget, p.Estimate
	route := "directly connected"
	if p.Routed {
		route = "includes routed targets"
	}
	fmt.Fprintf(w, "From      %s on %s (%s)\n", p.Source, sanitize.Terminal(p.Network.Interface), route)
	first, last := p.Targets[0].Address, p.Targets[len(p.Targets)-1].Address
	fmt.Fprintf(w, "Targets   %d addresses, %s to %s", len(p.Targets), first, last)
	if len(p.Excluded) > 0 {
		fmt.Fprintf(w, "; %d left out", len(p.Excluded))
	}
	fmt.Fprintf(w, "\nPorts     %s: %s\n", sanitize.Terminal(p.Profile), strings.Trim(fmt.Sprint(p.Ports), "[]"))
	fmt.Fprintf(w, "Methods   %s\n", strings.Trim(fmt.Sprint(p.Methods), "[]"))
	for _, h := range p.Hostnames {
		fmt.Fprintf(w, "Host name %s at %s\n", h.Name, h.Address)
	}
	fmt.Fprintf(w, "Limits    %d attempts per second, %d connections at a time, %s per run\n", b.AttemptsPerSecond, b.MaxConcurrent, b.RunTimeout)
	fmt.Fprintf(w, "Work      %d connection attempts, at most %d more to identify services, no retries\n", e.ConnectAttempts, e.MaxProbeAttempts)
	fmt.Fprintf(w, "Time      at least %s (computed from the limits, not a measurement)\n", e.MinimumDuration.Round(time.Second))
	for _, x := range p.Warnings {
		fmt.Fprintln(w, "Warning   "+x)
	}
}

const statement = "I am authorised"

func scopeCmd() *cobra.Command {
	var pf, af scopeFlags
	preview := &cobra.Command{Use: "preview", Short: "Show exactly what a scan would do; sends no traffic", Args: args(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			return withApp(c, func(ctx context.Context, a *app.App) error {
				s, p, err := pf.build(a)
				if err != nil {
					return err
				}
				plan, err := a.Preview(ctx, s, p)
				if err != nil {
					return err
				}
				return emit(c, plan, func(w io.Writer) { printPlan(w, plan) })
			})
		}}
	pf.add(preview)

	var ack model.Acknowledgement
	var validFor, in string
	var ask bool
	approve := &cobra.Command{Use: "approve", Short: "Approve a scope for scanning; sends no traffic",
		Long: "Approve a scope for scanning. An approval holds for exactly the previewed addresses, ports and methods, on this network and route, until it ends or is revoked.\n\nNetra records your statement that you are authorised to scan the targets. It cannot check it: obtain permission from whoever runs the network first.",
		Args: args(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			return withApp(c, func(ctx context.Context, a *app.App) error {
				s, p, err := af.build(a)
				if err != nil {
					return err
				}
				if ack.ValidFor, err = duration("valid-for", validFor); err != nil {
					return err
				}
				plan, err := a.Preview(ctx, s, p)
				if err != nil {
					return err
				}
				printPlan(c.ErrOrStderr(), plan)
				if ask && !ack.Authorized {
					fmt.Fprintf(c.ErrOrStderr(), "\nTo approve, type %q: ", statement)
					line, _ := bufio.NewReader(io.LimitReader(c.InOrStdin(), 1024)).ReadString('\n')
					ack.Authorized = strings.TrimSpace(line) == statement
				}
				if !ack.Authorized {
					return usagef("not approved: add --authorized to state that you are authorised to scan these targets")
				}
				ap, err := a.Approve(ctx, s, p, plan.Digest, ack, a.ChoosePlace(ctx, in))
				if err != nil {
					return err
				}
				return emit(c, ap, func(w io.Writer) {
					fmt.Fprintf(w, "Approval %s, valid until %s\nRun it with: netra scan --approval %s\n", ap.ID, when(ap.ExpiresAt), ap.ID)
				})
			})
		}}
	af.add(approve)
	f := approve.Flags()
	f.BoolVar(&ack.Authorized, "authorized", false, "state that you are authorised to scan these targets")
	f.BoolVar(&ask, "ask", false, "ask for that statement interactively")
	f.StringVar(&in, "place", "", "the place this network belongs to, such as Office; a new name makes a new place")
	f.StringVar(&ack.By, "by", "", "who gave permission, for your records")
	f.StringVar(&ack.Reference, "reference", "", "ticket or document that grants it, for your records")
	f.StringVar(&validFor, "valid-for", "8h", "how long the approval lasts, at most 30d")

	list := &cobra.Command{Use: "list", Short: "List approvals", Args: args(cobra.NoArgs), RunE: func(c *cobra.Command, _ []string) error {
		return withApp(c, func(ctx context.Context, a *app.App) error {
			all, err := a.Approvals(ctx, "")
			if err != nil {
				return err
			}
			return emit(c, map[string]any{"schema_version": model.SchemaVersion, "approvals": all}, func(w io.Writer) {
				var rows [][]string
				for _, x := range all {
					state := "valid until " + when(x.ExpiresAt)
					if x.Revoked {
						state = "revoked"
					} else if !time.Now().Before(x.ExpiresAt) {
						state = "expired"
					}
					rows = append(rows, []string{x.ID, x.Plan.Name, x.Plan.Network.Interface, fmt.Sprintf("%d addresses, %d ports", len(x.Plan.Targets), len(x.Plan.Ports)), state})
				}
				table(w, "ID|NAME|INTERFACE|SCOPE|STATE", rows)
			})
		})
	}}
	revoke := simple("revoke APPROVAL", "Withdraw an approval and stop what runs under it", 1, "", func(c *cobra.Command, x []string) (string, error) {
		ok, err := remote(c, "revoke", x[0], nil)
		if !ok && err == nil {
			err = withApp(c, func(ctx context.Context, a *app.App) error { return a.Revoke(ctx, x[0]) })
		}
		return "The approval is revoked.", err
	})
	return group("scope", "Preview, approve and revoke what may be scanned", preview, approve, list, revoke)
}

func profileCmd() *cobra.Command {
	return group("profile", "Show scan profiles", &cobra.Command{Use: "list", Short: "List scan profiles and their exact ports", Args: args(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			return withApp(c, func(_ context.Context, a *app.App) error {
				ps := a.Profiles()
				return emit(c, map[string]any{"schema_version": model.SchemaVersion, "profiles": ps}, func(w io.Writer) {
					for _, p := range ps {
						fmt.Fprintf(w, "%s: %s\n  %s\n", p.Name, p.Description, strings.Trim(fmt.Sprint(p.Ports), "[]"))
					}
				})
			})
		}})
}
