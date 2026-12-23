package cmdtab

import (
	"context"
	"errors"
	"os"

	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
	"github.com/tilism-labs/tlmaccess/internal/release"
	"github.com/tilism-labs/tlmaccess/packaging"
)

// hostAddHandler is `tlmaccess host add NAME` over [publish.Publisher.AddHost]: a refused command line is exit 2, a run that needs
// the owner to look is exit 3, and a busy lock or locked read key before the host was touched is left to [exitCode]. The
// question about a key that nothing vouches for is asked only of a person at a terminal, and no flag answers it.
func hostAddHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("host add takes 1 server name. Run tlmaccess help host add for its form")}
	}
	add := hostAddOf(c)
	if add.Release != "" {
		// The keys are the binary's own and no flag names them, so that a release directory can't vouch for itself. A build
		// that pins none refuses here, before anything is read.
		var err error
		if add.Keys, err = release.Keys(packaging.ReleasePub()); err != nil {
			return err
		}
	}
	p := publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}
	if c.local() {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		pusher, err := c.pusher(exe)
		if err != nil {
			return err
		}
		p.PushOver = pusher.Over
	}
	return hostAddExit(p.AddHost(ctx, add))
}

// hostSetupRootHandler is `tlmaccess host setup-root NAME` over [publish.Publisher.SetupRoot]. A name that is no host name is
// exit 2, and a publish that kept a change that waits for more admin keys is exit 4 with the text that says where
// policy.yaml stands.
func hostSetupRootHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("host setup-root takes 1 server name. Run tlmaccess help host setup-root for its form")}
	}
	return ownerEditExit(publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}.SetupRoot(ctx, c.Args[0]))
}

// hostInstallCommandHandler is `tlmaccess host install-command [--json] [--os OS]`. The command holds only the installer
// that this build pins, this device's coordinator and the account check of the last verified head, so it reads them
// without a lock or the network. A device with no account or no usable stored head, and a build that pins no installer,
// exit 1 and print nothing on stdout.
func hostInstallCommandHandler(ctx context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("host install-command takes no arguments. Run tlmaccess help host install-command for its form")}
	}
	goos := "linux"
	if v := c.Values("os"); len(v) == 1 {
		goos = v[0]
	}
	check, err := packaging.HashCheckFor(goos)
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	admin := c.adminFor()
	paths, state, err := admin.Owner()
	if err != nil {
		return err
	}
	if state.Tenant == "" {
		return keys.ErrNoAccount
	}
	account, err := publish.Publisher{Admin: admin}.StoredAccountCheck(ctx, paths)
	if err != nil {
		return err
	}
	installer, err := packaging.PinnedInstaller()
	if err != nil {
		return err
	}
	command := packaging.InstallCommand(installer, check, state.CoordinatorURL, state.CoordinatorPin, account)
	if c.Has("json") {
		return jsondoc.Write(c.Stdout, struct {
			V       int    `json:"v"`
			Command string `json:"command"`
		}{1, command})
	}
	say(c.Stdout, "%s\n", command)
	return nil
}

// ownerEditExit gives the refusals of the owner's edits of policy.yaml their codes: 2 for a name that is no host name, and 4
// for a kept change that waits for more admin keys. A busy lock or a locked read key that host remove met after it rolled
// the host back or published is exit 3, because 75 and 77 promise that nothing was done.
func ownerEditExit(err error) error {
	var usage *publish.UsageError
	var look *publish.LookError
	switch {
	case errors.As(err, &usage):
		return &ExitError{ExitUsage, err}
	case errors.Is(err, publish.ErrChangeWaits):
		return &ExitError{ExitWaiting, err}
	case errors.As(err, &look):
		return &ExitError{ExitLook, err}
	}
	return err
}

// hostAddOf is what the command line of c asks of host add, without the release keys, which only the binary names. It is the
// 1 reader of the flags, and [publish.HostAdd.Command] writes back the words that it reads.
func hostAddOf(c *Call) publish.HostAdd {
	one := func(name string) string {
		if v := c.Values(name); len(v) == 1 {
			return v[0]
		}
		return ""
	}
	return publish.HostAdd{Name: c.Args[0], Target: one("target"), Fingerprint: one("fingerprint"), Release: one("release"), Service: one("service"),
		ProbeConfig: enrol.ProbeConfig{Environ: os.Environ()}, CAChoice: c.caChoice()}
}

// hostAddExit gives the refusals of AddHost their codes, and leaves every other error as it is.
func hostAddExit(err error) error {
	var usage *publish.UsageError
	var look *publish.LookError
	switch {
	case errors.As(err, &usage):
		return &ExitError{ExitUsage, err}
	case errors.As(err, &look):
		return &ExitError{ExitLook, err}
	}
	return err
}
