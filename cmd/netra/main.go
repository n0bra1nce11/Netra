// Command netra is the Netra executable.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/n0bra1nce11/Netra/internal/cli"
)

func main() {
	// Every file Netra creates is private to its owner, SQLite's own side
	// files included.
	syscall.Umask(0o077)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Execute(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
