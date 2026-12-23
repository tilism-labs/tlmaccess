package publish

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/join"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/pkg/agentdoc"
)

// AddAgent is `tlmaccess agent add NAME`. Admin.Out holds the join token and nothing else, because the token is a secret that the
// owner carries by hand, and everything else, the publish's diff included, is said on Admin.Err. A busy lock or a locked read
// key comes back as it is before the invite is sent and as a [LookError] after.
func (p Publisher) AddAgent(ctx context.Context, name string) (err error) {
	tokenOut := p.Admin.Out
	p.Admin.Out = p.Admin.Err
	run, err := p.InviteAgent(ctx, name)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := run.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	word := canon.ShellWord(name)
	return afterRemote(run.approve(ctx, tokenOut), "the invite for "+word+" was sent", "tlmaccess agent approve "+word)
}

// ApproveAgent is `tlmaccess agent approve NAME`: the approval, on this device, of the 1 open invite for the agent called name, by
// the same steps as [Publisher.AddAgent]'s. It refuses what [Publisher.openApproval] refuses before anything is opened, pinned or
// revealed. A busy lock and a locked read key after the invite was read are a [LookError].
func (p Publisher) ApproveAgent(ctx context.Context, name string) (err error) {
	p.Admin.Out = p.Admin.Err
	a, err := p.openApproval(ctx, name)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := a.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	word := canon.ShellWord(name)
	say(p.Admin.Err, "Waiting for %s to join the open invite until %s.\n", word, Clock(a.expires))
	return afterRemote(a.finish(ctx), "the invite for "+word+" is open", "tlmaccess agent approve "+word)
}

// approve clears the invite secret once the token is printed, because the approval needs no secret.
func (r *InviteRun) approve(ctx context.Context, tokenOut io.Writer) error {
	token, err := r.Token().Encode()
	if err != nil {
		return err
	}
	word := canon.ShellWord(r.name)
	say(tokenOut, "%s\n", token)
	r.pending.Forget()
	say(r.p.Admin.Err, "On the agent machine, put this token in a file and run tlmaccess init agent --token-file FILE, or run tlmaccess init agent --token and paste it. The token is a secret that works once.\n"+
		"Waiting for %s to join until %s. Ctrl-C stops the wait and leaves the invite open until %[2]s: tlmaccess agent approve %[1]s on any of your devices approves it until then, and the next tlmaccess agent add %[1]s offers to cancel it.\n", word, Clock(r.expires))
	return r.finish(ctx)
}

func (r *Approval) finish(ctx context.Context) (err error) {
	defer func() { err = r.leftOpen(err) }()
	m, err := r.AwaitJoin(ctx)
	if err != nil {
		return err
	}
	if err := r.PublishAgent(ctx, m); err != nil {
		return err
	}
	if err := r.AfterPublish(ctx); err != nil {
		return err
	}
	say(r.p.Admin.Err, "%s is in your policy. On the agent machine, tlmaccess init agent finishes the setup.\n", canon.ShellWord(r.name))
	return nil
}

func (r *Approval) leftOpen(err error) error {
	if err == nil || r.ended || r.cancelOnClose || errors.Is(err, join.ErrExpired) || errors.Is(err, ErrOtherOpenInvite) || errors.Is(err, errOtherDeviceFirst) {
		return err
	}
	return fmt.Errorf("%w. The invite stays open until %s, and tlmaccess agent approve %s can approve it until then", err, Clock(r.expires), canon.ShellWord(r.name))
}

// publishAgent is unexported because the publish that adds an agent's key is the approval of the agent's join, allowed only
// after the pairing code matched. [Approval.PublishAgent] is the exported entry, and it takes the [join.Matched] that only a
// matched code makes. The one other entry is [Publisher.AddLocalAgent], for an account with no service.
func (p Publisher) publishAgent(ctx context.Context, paths localstate.Paths, name, keyLine, caKey, lead string) error {
	add := func(old []byte) ([]byte, error) { return policy.AddAgent(old, name, keyLine, caKey) }
	words := editWords{lead: lead, kept: "names the agent", change: "Adding the agent"}
	p.hostedByDefault = true
	return p.withPolicyEdit(ctx, paths, add, p.Publish, words)
}

// errNotThisMatch is a [join.Matched] that this run's invite did not make, which includes the zero value.
var errNotThisMatch = errors.New("the key was not approved by the code of this run's invite, so it is not published")

// PublishAgent publishes the agent's key that the owner's code approved, which is the approval of the join. It takes the
// [join.Matched] of [Approval.AwaitJoin], the only value that a matched code makes, and refuses one that another invite made
// or one of a device invite ([errNotThisMatch]). A publish that does not happen restores policy.yaml, and only the owner's no
// ([errNotConfirmed]) cancels the invite; any other failure leaves it open.
func (r *Approval) PublishAgent(ctx context.Context, m join.Matched) error {
	if m.Flow() != agentdoc.FlowAgentInvite || m.InviteID() != r.id {
		return errNotThisMatch
	}
	err := r.p.publishAgent(ctx, r.paths, m.Agent(), keyLine(m.Key()), "", "the code matched")
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrChangeWaits), errors.Is(err, ErrPairWaits):
		r.ended = true
	case errors.Is(err, errNotConfirmed):
		r.cancelOnClose = true
		return fmt.Errorf("%w. The invite for %[2]s is cancelled when this command ends, so run tlmaccess agent add %[2]s again and give the agent the new token", err, canon.ShellWord(m.Agent()))
	}
	return err
}

// errNoInviteSkipped is [Publisher.AddLocalAgent] on an account at a service, whose agents go in the policy only after a
// matched code.
var errNoInviteSkipped = errors.New("an agent's key goes in the policy of an account at a service only through tlmaccess agent add and its invite")

// AddLocalAgent is the publish of agent add on an account with no service, whose owner and agents are 1 user on 1 machine,
// so no invite or code stands between them. It checks name before any key is made and returns the publish, which puts
// name in the policy with the 2 key lines that [agentdir.Setup.AddLocal] made. Any other account is [errNoInviteSkipped].
func (p Publisher) AddLocalAgent(paths localstate.Paths, name string) (func(ctx context.Context, key, caKey string) error, error) {
	if !p.noService() {
		return nil, errNoInviteSkipped
	}
	if err := validAgentName(name); err != nil {
		return nil, err
	}
	if err := refuseTakenName(paths, name); err != nil {
		return nil, err
	}
	return func(ctx context.Context, key, caKey string) error {
		return p.publishAgent(ctx, paths, name, key, caKey, "the agent's keys are made")
	}, nil
}
