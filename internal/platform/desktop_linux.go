package platform

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// StartDetached starts this program again in a session of its own, so that it
// outlives the terminal. Nothing makes it start at login or after a restart.
func StartDetached(args []string, log *os.File) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	c := exec.Command(exe, args...)
	c.Dir = "/"
	c.Stdout, c.Stderr = log, log
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := c.Start(); err != nil {
		return err
	}
	return c.Process.Release()
}

// OpenBrowser opens a file or address with the desktop's own choice of
// program. The target must not hold a secret: other users can read the
// command lines of running programs.
func OpenBrowser(target string) error {
	exe, err := exec.LookPath("xdg-open")
	if err != nil {
		return errors.New("xdg-open is not installed")
	}
	c := exec.Command(exe, target)
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := c.Start(); err != nil {
		return err
	}
	return c.Process.Release()
}
