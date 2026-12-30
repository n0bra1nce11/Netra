// Package control lets the user's other commands talk to the running Netra
// process, over a socket file in the private state directory. The peer must be
// the same user.
package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/n0bra1nce11/Netra/internal/policy"
)

const (
	socketName = "control.sock"
	maxRequest = 4 << 10
	maxReply   = 4 << 20
)

// Errors callers distinguish.
var (
	ErrNotRunning = errors.New("Netra is not running")
	ErrRunning    = errors.New("Netra is already running")
)

// RemoteError is a failure the running process reported.
type RemoteError struct {
	msg    string
	denied bool
}

func (e *RemoteError) Error() string { return e.msg }

// Is lets a refusal be recognised on this side of the socket too.
func (e *RemoteError) Is(target error) bool { return e.denied && target == policy.ErrDenied }

// Handler carries out one command.
type Handler func(ctx context.Context, cmd, arg string) (any, error)

type request struct {
	Cmd string `json:"cmd"`
	Arg string `json:"arg"`
}

type reply struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
	Denied bool            `json:"denied,omitempty"`
}

// Server answers commands.
type Server struct {
	l      *net.UnixListener
	lock   *os.File
	path   *socketPath
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// maxPath is the longest socket name the kernel takes.
const maxPath = 107

// socketPath is a name for the socket that is short enough. For a long
// directory it leads through an open descriptor, which must stay open.
type socketPath struct {
	name string
	dir  *os.File
}

func shortPath(dir string) (*socketPath, error) {
	p := &socketPath{name: filepath.Join(dir, socketName)}
	if len(p.name) <= maxPath {
		return p, nil
	}
	var err error
	if p.dir, err = os.Open(dir); err != nil {
		return nil, err
	}
	p.name = fmt.Sprintf("/proc/self/fd/%d/%s", p.dir.Fd(), socketName)
	return p, nil
}

func (p *socketPath) close() {
	if p.dir != nil {
		p.dir.Close()
	}
}

// Listen starts to answer on the socket in dir. A lock file decides who is
// the running instance, so a socket left by a crash can be replaced safely.
func Listen(dir string, h Handler) (*Server, error) {
	lock, err := os.OpenFile(filepath.Join(dir, "instance.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrRunning
		}
		return nil, err
	}
	path, err := shortPath(dir)
	if err != nil {
		lock.Close()
		return nil, err
	}
	if i, err := os.Lstat(path.name); err == nil && i.Mode()&os.ModeSocket != 0 {
		os.Remove(path.name)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path.name, Net: "unix"})
	if err != nil {
		path.close()
		lock.Close()
		return nil, err
	}
	if err := os.Chmod(path.name, 0o600); err != nil {
		l.Close()
		path.close()
		lock.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{l: l, lock: lock, path: path, cancel: cancel}
	slots := make(chan struct{}, 16)
	s.wg.Go(func() {
		for {
			c, err := l.AcceptUnix()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			slots <- struct{}{}
			s.wg.Go(func() {
				defer func() { c.Close(); <-slots }()
				serve(ctx, c, h)
			})
		}
	})
	return s, nil
}

// Close stops answering and waits for commands in progress.
func (s *Server) Close() {
	s.l.Close() // also removes the socket file
	s.path.close()
	s.cancel()
	s.wg.Wait()
	s.lock.Close()
}

func sameUser(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		u, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		ok = err == nil && int(u.Uid) == os.Geteuid()
	})
	return err == nil && ok
}

func serve(ctx context.Context, c *net.UnixConn, h Handler) {
	if !sameUser(c) {
		return
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	// A client that has not said anything yet does not hold up the end.
	defer context.AfterFunc(ctx, func() { c.SetReadDeadline(time.Now()) })()
	var r reply
	line, err := bufio.NewReader(io.LimitReader(c, maxRequest)).ReadBytes('\n')
	var q request
	if err != nil || json.Unmarshal(line, &q) != nil {
		r.Error = "malformed request"
	} else if v, err := h(ctx, q.Cmd, q.Arg); err != nil {
		r.Error, r.Denied = err.Error(), errors.Is(err, policy.ErrDenied)
	} else if r.Result, err = json.Marshal(v); err != nil {
		r = reply{Error: "internal error"}
	}
	b, _ := json.Marshal(r)
	c.Write(append(b, '\n'))
}

// Call sends one command to the process running on dir and decodes its answer
// into out, unless out is nil.
func Call(ctx context.Context, dir, cmd, arg string, out any) error {
	path, err := shortPath(dir)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotRunning
	}
	if err != nil {
		return err
	}
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path.name, Net: "unix"})
	path.close()
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return ErrNotRunning
	}
	if err != nil {
		return err
	}
	defer c.Close()
	if !sameUser(c) {
		return errors.New("the running process belongs to another user")
	}
	defer context.AfterFunc(ctx, func() { c.Close() })()
	c.SetDeadline(time.Now().Add(35 * time.Second))
	b, err := json.Marshal(request{cmd, arg})
	if err != nil {
		return err
	}
	if _, err := c.Write(append(b, '\n')); err != nil {
		return err
	}
	var r reply
	if err := json.NewDecoder(io.LimitReader(c, maxReply)).Decode(&r); err != nil {
		return fmt.Errorf("no answer from the running process: %w", err)
	}
	if r.Error != "" {
		return &RemoteError{r.Error, r.Denied}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(r.Result, out)
}
