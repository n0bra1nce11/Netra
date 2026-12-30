package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/Netra/internal/api"
	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/control"
	"github.com/n0bra1nce11/Netra/internal/platform"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
	"github.com/n0bra1nce11/Netra/internal/storage"
	"github.com/n0bra1nce11/Netra/internal/webui"
)

const (
	logName    = "netra.log"
	launchName = "launch.html"
	maxLog     = 1 << 20
)

// Tests replace these.
var (
	openBrowser     = platform.OpenBrowser
	startBackground = func(dir string, args []string) error {
		if err := storage.PrivateDir(dir); err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(dir, logName), os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		return platform.StartDetached(append([]string{"--state-dir", dir}, args...), f)
	}
)

// capped stops writing when the log has its full size.
type capped struct {
	w    io.Writer
	left atomic.Int64
}

func (c *capped) Write(p []byte) (int, error) {
	if c.left.Add(-int64(len(p))) >= 0 {
		return c.w.Write(p)
	}
	return len(p), nil
}

func serveCmd() *cobra.Command {
	var port int
	var monitor bool
	c := &cobra.Command{Use: "serve", Short: "Run the dashboard and jobs in this terminal until interrupted", Args: args(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			dir, err := stateDir(c)
			if err != nil {
				return err
			}
			return serve(c.Context(), c.ErrOrStderr(), dir, port, monitor)
		}}
	c.Flags().IntVar(&port, "port", 0, "port on 127.0.0.1 (default 9878, or the configured one)")
	c.Flags().BoolVar(&monitor, "monitor", false, "also start monitoring: run the enabled schedules")
	return c
}

func serve(ctx context.Context, errOut io.Writer, dir string, port int, monitor bool) error {
	if err := storage.PrivateDir(dir); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	d := &daemon{dir: dir, stop: cancel, ready: make(chan struct{})}
	ctl, err := control.Listen(dir, d.handle)
	if err != nil {
		return err
	}
	// Closed last: once nothing answers here, everything has stopped.
	defer ctl.Close()
	a, err := openApp(ctx, dir)
	if err != nil {
		return err
	}
	defer a.Close()
	if port == 0 {
		port = a.Config.Port
	}
	addr := "127.0.0.1:" + strconv.Itoa(port)
	log := &capped{w: errOut}
	log.left.Store(maxLog)
	s, err := api.New(a, api.Options{Addr: addr, Assets: webui.Assets(), Log: log})
	if err != nil {
		return err
	}
	l, err := s.Listen()
	if err != nil {
		return err
	}
	h := s.HTTPServer()
	failed := make(chan error, 1)
	go func() { failed <- h.Serve(l) }()
	defer func() {
		s.Close()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if h.Shutdown(sctx) != nil {
			h.Close()
		}
		os.Remove(filepath.Join(dir, launchName))
	}()
	if monitor {
		if err := a.StartMonitor(ctx); err != nil {
			return err
		}
	}
	d.app, d.api, d.addr = a, s, addr
	close(d.ready)
	fmt.Fprintf(errOut, "Netra is running on http://%s. Open it with: netra open\n", addr)
	if monitor {
		fmt.Fprintln(errOut, "Monitoring is on.")
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// daemon answers the user's other commands.
type daemon struct {
	dir   string
	stop  context.CancelFunc
	ready chan struct{}
	app   *app.App
	api   *api.Server
	addr  string
}

func (d *daemon) handle(ctx context.Context, cmd, arg string) (any, error) {
	if cmd == "stop" {
		d.stop()
		return os.Getpid(), nil
	}
	if cmd == "pid" {
		return os.Getpid(), nil
	}
	select {
	case <-d.ready:
	case <-time.After(20 * time.Second):
		return nil, errors.New("Netra is still starting")
	case <-ctx.Done():
		return nil, errors.New("Netra is stopping")
	}
	switch cmd {
	case "status":
		return d.app.Status(ctx)
	case "launch":
		return "http://" + d.addr + "/#token=" + d.api.Issue(), nil
	case "scan":
		return d.app.StartScan(ctx, arg)
	case "job":
		return d.app.Job(arg)
	case "jobs":
		return d.app.Jobs(), nil
	case "cancel":
		return nil, d.app.CancelJob(arg)
	case "revoke":
		return nil, d.app.Revoke(ctx, arg)
	case "monitor-start":
		return nil, d.app.StartMonitor(ctx)
	case "monitor-stop":
		d.app.StopMonitor()
		return nil, nil
	case "schedule-save":
		var r scheduleRequest
		if err := json.Unmarshal([]byte(arg), &r); err != nil {
			return nil, err
		}
		return d.app.SaveSchedule(ctx, r.Schedule, r.Approval)
	case "schedule-disable":
		return nil, d.app.DisableSchedule(ctx, arg)
	case "schedule-delete":
		return nil, d.app.DeleteSchedule(ctx, arg)
	}
	return nil, fmt.Errorf("the running Netra does not know %q; perhaps it is an older version, then restart it", cmd)
}

// ensureRunning starts the background process unless there is one.
func ensureRunning(c *cobra.Command, port int) (started bool, err error) {
	var s app.Status
	if ok, err := remote(c, "status", "", &s); ok || err != nil {
		return false, err
	}
	dir, err := stateDir(c)
	if err != nil {
		return false, err
	}
	args := []string{"serve"}
	if port != 0 {
		args = append(args, "--port", strconv.Itoa(port))
	}
	if err := startBackground(dir, args); err != nil {
		return false, err
	}
	for range 100 {
		if ok, err := remote(c, "status", "", &s); ok {
			return true, err
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-c.Context().Done():
			return true, c.Context().Err()
		}
	}
	msg := ""
	if b, err := os.ReadFile(filepath.Join(dir, logName)); err == nil {
		msg = strings.TrimSpace(string(b[:min(len(b), 500)]))
	}
	return true, fmt.Errorf("Netra did not start: %s", msg)
}

func openCmd() *cobra.Command {
	var show, desktop bool
	var port int
	c := &cobra.Command{Use: "open", Short: "Open the dashboard, starting Netra in the background if needed", Args: args(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) (err error) {
			if desktop {
				defer func() {
					if err != nil {
						showError(c, err)
					}
				}()
			}
			started, err := ensureRunning(c, port)
			if err != nil {
				return err
			}
			if started {
				fmt.Fprintln(c.ErrOrStderr(), "Netra runs in the background until: netra stop")
			}
			var link string
			if ok, err := remote(c, "launch", "", &link); err != nil {
				return err
			} else if !ok {
				return errors.New("Netra stopped before the dashboard could be opened")
			}
			if show {
				_, err := fmt.Fprintln(c.OutOrStdout(), link)
				return err
			}
			dir, err := stateDir(c)
			if err != nil {
				return err
			}
			page := filepath.Join(dir, launchName)
			doc := `<!DOCTYPE html><meta charset="utf-8"><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0;url=` + html.EscapeString(link) + `"><title>Netra</title><p>Opening Netra.</p>`
			if err := writeFile(page, []byte(doc), true); err != nil {
				return err
			}
			if err := openBrowser((&url.URL{Scheme: "file", Path: page}).String()); err != nil {
				return fmt.Errorf("the browser could not be opened (%w); use: netra open --print", err)
			}
			return done(c, "The dashboard opens in your browser. If it does not, use: netra open --print")
		}}
	c.Flags().BoolVar(&show, "print", false, "print the link instead; it works once, within two minutes")
	c.Flags().IntVar(&port, "port", 0, "port to use if Netra has to be started")
	c.Flags().BoolVar(&desktop, "desktop", false, "show errors in the browser, for the menu entry, which has no terminal")
	return c
}

// showError tells the user in the browser why nothing opened.
func showError(c *cobra.Command, cause error) {
	dir, err := stateDir(c)
	if err != nil || storage.PrivateDir(dir) != nil {
		return
	}
	page := filepath.Join(dir, "open-error.html")
	doc := `<!DOCTYPE html><html lang="en"><meta charset="utf-8"><title>Netra</title><h1>Netra could not open</h1><p>` + html.EscapeString(sanitize.Terminal(cause.Error())) + `</p></html>`
	if writeFile(page, []byte(doc), true) == nil {
		_ = openBrowser((&url.URL{Scheme: "file", Path: page}).String()) // there is nowhere else to say it
	}
}

func stopCmd() *cobra.Command {
	return &cobra.Command{Use: "stop", Short: "Stop the background process, monitoring and running scans", Args: args(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			var pid, now int
			ok, err := remote(c, "stop", "", &pid)
			if err != nil {
				return err
			}
			if !ok {
				return done(c, "Netra is not running.")
			}
			for range 300 {
				// While it winds down it may refuse to answer; only its absence
				// counts, or another process that was started meanwhile.
				if ok, err := remote(c, "pid", "", &now); !ok || err == nil && now != pid {
					return done(c, "Netra has stopped.")
				}
				time.Sleep(100 * time.Millisecond)
			}
			return errors.New("Netra did not stop within 30 seconds")
		}}
}

func monitorCmd() *cobra.Command {
	var port int
	start := &cobra.Command{Use: "start", Short: "Run the enabled schedules in the background until stopped", Args: args(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			if _, err := ensureRunning(c, port); err != nil {
				return err
			}
			if ok, err := remote(c, "monitor-start", "", nil); err != nil {
				return err
			} else if !ok {
				return errors.New("Netra stopped before monitoring could start")
			}
			return done(c, "Monitoring is on. It ends with: netra monitor stop, netra stop, or a restart of the computer. On most systems it goes on after you log out.")
		}}
	start.Flags().IntVar(&port, "port", 0, "port of the dashboard if Netra has to be started")
	stop := &cobra.Command{Use: "stop", Short: "Stop monitoring and its scan; Netra keeps running", Args: args(cobra.NoArgs),
		RunE: func(c *cobra.Command, _ []string) error {
			if _, err := remote(c, "monitor-stop", "", nil); err != nil {
				return err
			}
			return done(c, "Monitoring is off.")
		}}
	status := statusCmd()
	status.Short = "Show whether monitoring runs"
	return group("monitor", "Start and stop scheduled scans", start, stop, status)
}
