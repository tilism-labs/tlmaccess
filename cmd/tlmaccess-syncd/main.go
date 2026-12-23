// Command tlmaccess-syncd fetches signed updates and sends status reports, with no root.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/tilism-labs/tlmaccess/internal/host/spool"
	"github.com/tilism-labs/tlmaccess/internal/host/syncd"
	"github.com/tilism-labs/tlmaccess/internal/version"
)

const (
	name        = "tlmaccess-syncd"
	description = "Tilism Access: fetches signed updates and sends status reports (no root)"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.Geteuid())
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, euid int) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(stderr, "%s\n\nUsage: %s -base SPOOLDIR | --version\n", description, name)
	}
	base := fs.String("base", "", "the spool directory, /var/lib/tlmaccess (/var/db/tlmaccess on FreeBSD)")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	switch {
	case fs.NArg() > 0:
		_, _ = fmt.Fprintf(stderr, "%s: unexpected argument %q\n", name, fs.Arg(0))
		return 2
	case *showVersion:
		_, _ = fmt.Fprintln(stdout, name, version.String())
		return 0
	case *base == "":
		fs.Usage()
		return 2
	case euid == 0:
		// Sync is the network side: as root it could read the host key and write state/, which its own uid keeps it from.
		_, _ = fmt.Fprintf(stderr, "%s: refusing to run as root; run it as its own user, tlmaccess\n", name)
		return 2
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	err := syncd.Run(ctx, syncd.Config{
		Base:   *base,
		Layout: spool.Layout{RootUID: 0, SyncUID: euid, SyncGID: os.Getegid()},
		Build:  version.BuildID(),
		Log:    log,
	})
	switch {
	case errors.Is(err, syncd.ErrNoCoordinator):
		log.Info("stopped", "why", syncd.ErrNoCoordinator.Error())
		return noCoordinatorExit
	case err != nil:
		log.Error("cannot start", "err", err)
		return 1
	}
	return 0
}

// noCoordinatorExit is the status of a sync that stops on a host with no coordinator, which tlmaccess-syncd.service
// names in RestartPreventExitStatus and SuccessExitStatus, so that systemd neither restarts it nor counts it failed.
const noCoordinatorExit = 64
