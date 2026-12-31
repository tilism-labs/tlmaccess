package cmdtab

import (
	"context"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/agentdir"
	"github.com/tilism-labs/tlmaccess/internal/client/ensure"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/login"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
	"github.com/tilism-labs/tlmaccess/internal/tty"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// ensureHandler is `tlmaccess ensure [--state DIR | --agent-dir DIR] HOST`, which ssh runs before it connects. It passes only
// Stderr to the package and gives the signing an empty stdin, so that nothing under it reads stdin or writes stdout.
func ensureHandler(ctx context.Context, c *Call) error {
	switch {
	case len(c.Args) != 1:
		return &ExitError{ExitUsage, errors.New("ensure takes 1 host. Run tlmaccess help ensure for its form")}
	case c.State != "" && c.AgentDir != "":
		return &ExitError{ExitUsage, errors.New("ensure takes --state or --agent-dir, not both")}
	case c.AgentDir != "":
		return agentEnsure(ctx, c)
	}
	paths, err := localstate.Resolve(c.Admin.Getenv, c.State, "")
	if err != nil {
		return err
	}
	admin, byHand, controlling := c.ensureAdmin()
	in := ensure.Input{
		State:    paths.Owner,
		Host:     c.Args[0],
		Terminal: admin.StderrTerminal || controlling,
		ByHand:   byHand,
		Quiet:    c.Quiet,
		Now:      admin.Now,
		Err:      c.Stderr,
		Head: func(ctx context.Context) (policydoc.Doc, string, error) {
			head, err := publish.Publisher{Admin: admin}.StoredHead(ctx, paths)
			if err != nil {
				return policydoc.Doc{}, "", err
			}
			return head.Doc(), head.Hash(), nil
		},
		LoginKey: func(ctx context.Context, s keys.State, start bool) (ssh.PublicKey, error) {
			return admin.LoginKey(ctx, paths.Owner, s, start)
		},
		Renew:  login.Login{Admin: admin, Life: login.MaxLife}.Renew,
		Budget: ensure.OwnerBudget,
	}
	err = ensure.Run(ctx, in)
	if errors.Is(err, ensure.ErrHost) {
		return &ExitError{ExitUsage, err}
	}
	return err
}

// agentEnsure passes the package what [ensureHandler] passes for the owner: only Stderr, and an Admin with an empty stdin.
func agentEnsure(ctx context.Context, c *Call) error {
	paths, err := localstate.Resolve(c.Admin.Getenv, "", c.AgentDir)
	if err != nil {
		return err
	}
	admin, byHand, controlling := c.ensureAdmin()
	in := ensure.AgentInput{
		Dir:      paths.Agent,
		Host:     c.Args[0],
		Terminal: admin.StderrTerminal || controlling,
		ByHand:   byHand,
		Quiet:    c.Quiet,
		Now:      admin.Now,
		Err:      c.Stderr,
		Admin:    admin,
		Follow: func(ctx context.Context, key *keys.AgentKey) (policydoc.Doc, string, error) {
			head, name, err := agentdir.FollowAs(ctx, paths.Agent, key, admin.Now())
			if err != nil {
				return policydoc.Doc{}, "", err
			}
			return head.Doc(), name, nil
		},
		Budget: ensure.AgentBudget,
	}
	err = ensure.RunAgent(ctx, in)
	if errors.Is(err, ensure.ErrHost) {
		return &ExitError{ExitUsage, err}
	}
	return err
}

// ensureAdmin is the Admin that signs for ensure, with an empty stdin, and whether stdin and /dev/tty are terminals. A
// person who is only at /dev/tty, as under ssh's `Match exec`, can answer a passphrase there, so the Admin counts as at a
// terminal for it too.
func (c *Call) ensureAdmin() (admin keys.Admin, byHand, controlling bool) {
	admin = c.adminFor()
	admin.In, admin.Out = strings.NewReader(""), c.Stderr
	byHand, controlling = admin.Terminal, c.controllingTerminal()
	admin.Terminal = byHand || controlling
	return admin, byHand, controlling
}

// controllingTerminal is whether /dev/tty opens as a terminal, which is how a person who ran ssh is found when ssh redirects
// the streams of its `Match exec` command.
func (c *Call) controllingTerminal() bool {
	if c.controlling != nil {
		return c.controlling()
	}
	return tty.Controlling()
}
