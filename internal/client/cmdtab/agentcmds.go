package cmdtab

import (
	"context"
	"errors"

	"github.com/tilism-labs/tlmaccess/internal/client/agentdir"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
	"github.com/tilism-labs/tlmaccess/internal/client/relaypin"
)

// agentAddHandler is `tlmaccess agent add NAME`. [publish.Publisher.AddAgent] decides everything and prints the token, and this
// gives each kind of outcome its exit code.
func agentAddHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("agent add takes 1 agent name. Run tlmaccess help agent add for its form")}
	}
	if c.local() {
		return agentAddExit(c.localAgentAdd(ctx, c.Args[0]))
	}
	return agentAddExit(agentPublisher(c).AddAgent(ctx, c.Args[0]))
}

// localAgentAdd is agent add on an account with no service: 1 approval makes the agent's directory and keys, publishes
// and, once the command ends, pushes ([agentdir.Setup.AddLocal]).
func (c *Call) localAgentAdd(ctx context.Context, name string) error {
	p := agentPublisher(c)
	_, s, err := p.Admin.Owner()
	if err != nil {
		return err
	}
	paths, err := localstate.Resolve(c.Admin.Getenv, c.State, c.AgentDir)
	if err != nil {
		return err
	}
	publish, err := p.AddLocalAgent(paths, name)
	if err != nil {
		return err
	}
	head, err := p.StoredHead(ctx, paths)
	if err != nil {
		return err
	}
	return agentdir.Setup{Admin: p.Admin}.AddLocal(ctx, paths, s.Account(), head, publish)
}

// agentApproveHandler is `tlmaccess agent approve NAME`. [publish.Publisher.ApproveAgent] decides everything, and its
// outcomes have agent add's exit codes.
func agentApproveHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("agent approve takes 1 agent name. Run tlmaccess help agent approve for its form")}
	}
	return agentAddExit(agentPublisher(c).ApproveAgent(ctx, c.Args[0]))
}

// agentPublisher carries the vendor relay keys of this release ([relaypin.Release]), the only keys that its check of the hosted
// CA's binding trusts, because its publish gives the routine CA to the hosted CA when the head names none.
func agentPublisher(c *Call) publish.Publisher {
	return publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife, RelayPins: relaypin.Release()}
}

// agentAddExit gives the outcomes of AddAgent and ApproveAgent their codes. A name that is no agent's and a run with no
// terminal are exit 2, and a look, a kept change and a key left from a cancelled invite are exit 3. A busy lock and a locked
// read key before the invite was sent or read stay 75 and 77, and any other refusal, an approval that belongs on another
// device included, is exit 1.
func agentAddExit(err error) error {
	var usage *publish.UsageError
	var look *publish.LookError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &usage), errors.Is(err, publish.ErrNeedsTerminal):
		return &ExitError{ExitUsage, err}
	case errors.As(err, &look), errors.Is(err, publish.ErrApprovedCancelled), errors.Is(err, publish.ErrChangeWaits), errors.Is(err, publish.ErrPairWaits):
		return &ExitError{ExitLook, err}
	}
	return err
}
