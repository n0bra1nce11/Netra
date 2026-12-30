package control

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func start(t *testing.T, h Handler) string {
	t.Helper()
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	s, err := Listen(dir, h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return dir
}

func TestRoundTrip(t *testing.T) {
	dir := start(t, func(_ context.Context, cmd, arg string) (any, error) {
		if cmd == "bad" {
			return nil, errors.New("no")
		}
		return map[string]string{"cmd": cmd, "arg": arg}, nil
	})
	var got map[string]string
	if err := Call(t.Context(), dir, "scan", "id", &got); err != nil || got["cmd"] != "scan" || got["arg"] != "id" {
		t.Errorf("%v %v", got, err)
	}
	var re *RemoteError
	if err := Call(t.Context(), dir, "bad", "", nil); !errors.As(err, &re) || re.Error() != "no" {
		t.Errorf("%v", err)
	}
	if i, _ := os.Stat(filepath.Join(dir, socketName)); i.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", i.Mode().Perm())
	}
}

func TestNotRunning(t *testing.T) {
	dir := t.TempDir()
	if err := Call(t.Context(), dir, "status", "", nil); !errors.Is(err, ErrNotRunning) {
		t.Errorf("%v", err)
	}
	// A socket left behind by a crash is not a running process.
	l, _ := net.Listen("unix", filepath.Join(dir, socketName))
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if err := Call(t.Context(), dir, "status", "", nil); !errors.Is(err, ErrNotRunning) {
		t.Errorf("%v", err)
	}
	s, err := Listen(dir, func(context.Context, string, string) (any, error) { return 1, nil })
	if err != nil {
		t.Fatalf("a stale socket blocks the start: %v", err)
	}
	defer s.Close()
	if _, err := Listen(dir, nil); !errors.Is(err, ErrRunning) {
		t.Errorf("a second instance started: %v", err)
	}
}

func TestBoundedRequests(t *testing.T) {
	dir := start(t, func(context.Context, string, string) (any, error) { return 1, nil })
	for _, raw := range []string{"garbage\n", strings.Repeat("x", 100000), `{"cmd":1}` + "\n"} {
		c, err := net.Dial("unix", filepath.Join(dir, socketName))
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		c.Write([]byte(raw))
		var r map[string]any
		if err := json.NewDecoder(c).Decode(&r); err == nil && r["error"] == nil {
			t.Errorf("accepted %.20q", raw)
		}
		c.Close()
	}
	if err := Call(t.Context(), dir, "status", "", nil); err != nil {
		t.Errorf("a bad request broke the server: %v", err)
	}
}

func TestCloseDoesNotWaitForIdleClients(t *testing.T) {
	dir := t.TempDir()
	s, err := Listen(dir, func(context.Context, string, string) (any, error) { return 1, nil })
	if err != nil {
		t.Fatal(err)
	}
	p, err := shortPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	c, err := net.Dial("unix", p.name)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(50 * time.Millisecond)
	at := time.Now()
	s.Close()
	if d := time.Since(at); d > time.Second {
		t.Errorf("Close took %s", d)
	}
}

func TestLongDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 120))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Call(t.Context(), dir, "x", "", nil); !errors.Is(err, ErrNotRunning) {
		t.Errorf("%v", err)
	}
	s, err := Listen(dir, func(context.Context, string, string) (any, error) { return 1, nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := Call(t.Context(), dir, "x", "", nil); err != nil {
		t.Error(err)
	}
	s.Close()
	if _, err := os.Lstat(filepath.Join(dir, socketName)); !os.IsNotExist(err) {
		t.Error("the socket was left behind")
	}
}
