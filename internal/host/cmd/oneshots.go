//go:build unix

package cmd

import (
	"context"
	"errors"
	"flag"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/host/apply"
	"github.com/tilism-labs/tlmaccess/internal/hostanswer"
)

type confirmed struct {
	Applied   string   `bundle:"applied,omitempty"`
	Confirmed []string `bundle:"confirmed,omitempty"`
	Reverted  []string `bundle:"reverted,omitempty"`
	V         uint64   `bundle:"v"`
}

// confirm keeps the change that waits for the owner's `--confirm-within`, and lists every document of its window,
// delegate-signed ones included, so that the owner sees each document that 1 confirm accepts.
func confirm(ctx context.Context, e Env, args []string) error {
	if err := flags(flag.NewFlagSet("confirm", flag.ContinueOnError), args); err != nil {
		return err
	}
	var c apply.Confirmation
	rep, err := oneShot(ctx, e, apply.Trigger{}, func(ctx context.Context, p Pipeline) (err error) {
		c, err = p.Confirm(ctx)
		return err
	})
	if err != nil {
		return err
	}
	if len(c.Documents) == 0 {
		note(e, "no change waited to be confirmed")
	}
	return answer(e, &confirmed{Applied: c.Applied, Confirmed: c.Documents, Reverted: rep.Refused, V: outputVersion})
}

type reverted struct {
	Reverted []string `bundle:"reverted,omitempty"`
	V        uint64   `bundle:"v"`
}

// revertNow goes back to the last confirmed document at once, whatever the deadline of the change that waits. Its run
// marks the change before the prologue's probe, so the answer lists what the whole run undid.
func revertNow(ctx context.Context, e Env, args []string) error {
	if err := flags(flag.NewFlagSet("revert", flag.ContinueOnError), args); err != nil {
		return err
	}
	rep, err := oneShot(ctx, e, apply.Trigger{Revert: true}, func(ctx context.Context, p Pipeline) error {
		_, err := p.Revert(ctx)
		return err
	})
	if err != nil {
		return err
	}
	if len(rep.Refused) == 0 {
		note(e, "no change waited, so there was nothing to revert")
	}
	return answer(e, &reverted{Reverted: rep.Refused, V: outputVersion})
}

var errRollBackPending = errors.New("the rollback is pending: sshd may still serve Tilism Access's drop-in and trust its CA, " +
	"since its reload did not land; every run tries the reload again, and tlmaccess-apply status says so until it lands")

// rollback takes tlmaccess out of sshd's configuration until the host enrols again: the run marks the host as rolled back, withdraws tlmaccess's drop-in link,
// has sshd reload, and once that has landed takes back the sudoers drop-ins and group memberships that tlmaccess added. A rollback whose reload has not
// landed answers that it is pending and fails. One that landed answers rolled_back even when a later step failed, which every later run tries again.
func rollback(ctx context.Context, e Env, args []string) error {
	if err := flags(flag.NewFlagSet("rollback", flag.ContinueOnError), args); err != nil {
		return err
	}
	rep, err := oneShot(ctx, e, apply.Trigger{RollBack: true}, nil)
	switch {
	case rep.RollBackPending:
		return errors.Join(err, answer(e, &hostanswer.RolledBack{Pending: true, V: outputVersion}), errRollBackPending)
	case err != nil && !rep.RolledBack:
		return err
	case err != nil:
		noteDanger(e, "the rollback landed, and a later step of its run failed, so sessions that a revocation ends may still be "+
			"running, and every run tries that step again: %v", err)
	}
	return answer(e, &hostanswer.RolledBack{RolledBack: true, V: outputVersion})
}

// oneShot is 1 apply run of a one-shot verb with body, on an enrolled host, which writes a fresh applied report at its end
// so that sync posts what the verb changed at once.
func oneShot(ctx context.Context, e Env, t apply.Trigger, body func(context.Context, Pipeline) error) (apply.Report, error) {
	h, err := openHost(ctx, e)
	if err != nil {
		return apply.Report{}, err
	}
	defer h.close()
	if _, err := h.enrolment(ctx); err != nil {
		return apply.Report{}, err
	}
	return h.pipelineRun(ctx, t, true, body, time.Time{})
}
