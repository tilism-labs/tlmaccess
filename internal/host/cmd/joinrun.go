//go:build unix

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/host/state"
	"github.com/tilism-labs/tlmaccess/internal/host/verify"
)

// runEnrolment is the host's enrolment, or the enrolment of its pending join with that join, read under the state lock taken
// only for the read. It is [state.ErrNotEnrolled] for a host with neither or whose pending join this read ended, and the run
// reads it all again under the pipeline's lock ([host.rejudge]).
func (h *host) runEnrolment(ctx context.Context) (verify.Enrolment, *state.PendingJoin, error) {
	unlock, err := h.store.Lock(ctx)
	if err != nil {
		return verify.Enrolment{}, nil, err
	}
	en, p, err := h.judgeJoin(ctx)
	return en, p, errors.Join(err, unlock())
}

// judgeJoin is runEnrolment under the lock. A host that holds an enrolment refuses and drops a pending join, since its first
// document is verified under the enrolment and never under the join, unless a rollback left it with no applied and no staged
// document. A rollback marker that cannot be read leaves the pending join, and the run goes on under the enrolment.
func (h *host) judgeJoin(ctx context.Context) (verify.Enrolment, *state.PendingJoin, error) {
	// enrolment.json is asked for by name, since the store answers the pending join's enrolment once a first read has
	// asked it to.
	en, err := verify.Enrolment{}, state.ErrNotEnrolled
	switch enrolled, herr := h.store.HasEnrolment(ctx); {
	case herr != nil:
		return verify.Enrolment{}, nil, herr
	case enrolled:
		if en, err = h.store.Enrolment(ctx); err != nil {
			return verify.Enrolment{}, nil, err
		}
		switch afresh, aerr := h.enrolsAfresh(ctx); {
		case errors.Is(aerr, errRolledBack) || aerr == nil && !afresh:
			h.refuseJoin(ctx)
			return en, nil, nil
		case aerr != nil:
			return en, nil, nil //nolint:nilerr // a marker that cannot be read is apply's run's to degrade on
		}
	}
	p, ok, perr := h.store.PendingJoin(ctx)
	switch {
	case perr != nil:
		return verify.Enrolment{}, nil, perr
	case !ok:
		return en, nil, err
	}
	why, jerr := h.joinEnded(ctx, p)
	if jerr != nil {
		return verify.Enrolment{}, nil, jerr
	}
	if why != "" {
		if jerr := h.endJoin(ctx); jerr != nil {
			return verify.Enrolment{}, nil, jerr
		}
		note(h.e, "the pending join of %s ended with nothing applied, since %s", p.Anchor.Server, why)
		return en, nil, err
	}
	if err := h.joinAfresh(ctx, p); err != nil {
		return verify.Enrolment{}, nil, err
	}
	h.store.EnrolByPendingJoin()
	en, err = h.store.Enrolment(ctx)
	return en, &p, err
}

// joinAfresh takes a host that a rollback left with no applied and no staged document out of the rollback once its pending
// join p is in force. It forgets the other tenant first, while enrolment.json still names it, then drops the enrolment, and
// the rollback mark last, so that a crash between any 2 steps leaves it rolled back until the next run.
func (h *host) joinAfresh(ctx context.Context, p state.PendingJoin) error {
	switch afresh, err := h.enrolsAfresh(ctx); {
	case errors.Is(err, errRolledBack):
		return nil
	case err != nil || !afresh:
		return err
	}
	if err := h.forgetOtherTenant(ctx, p.Anchor.Tenant); err != nil {
		return err
	}
	if err := h.store.DropEnrolment(ctx); err != nil {
		return err
	}
	return h.store.EndRollBack(ctx)
}

// refuseJoin drops the pending join of a host that has an enrolment, with its files, on every run whether or not join.json
// is there, so that a crash between endJoin's 2 drops leaves no file of the join for long. A failure does not stop the run,
// since the enrolment decides what it applies.
func (h *host) refuseJoin(ctx context.Context) {
	_, had, err := h.store.PendingJoin(ctx)
	if err := h.endJoin(ctx); err != nil {
		note(h.e, "the pending join beside this server's enrolment was not dropped, and the next run tries again: %v", err)
		return
	}
	if had || err != nil {
		note(h.e, "this server is enrolled already, so it refused its pending join and dropped it")
	}
}

// joinEnded is why p ends before a document has applied under it, and "" while it is in force: it expired by the later of
// the clock and the time mark, or sync delivered Ended for the sid whose message 3 carries Ta. A pending join under which a
// document has applied or is staged never ends.
func (h *host) joinEnded(ctx context.Context, p state.PendingJoin) (string, error) {
	if held, err := h.store.AppliedOrStaged(ctx); err != nil || held {
		return "", err
	}
	mark, err := h.store.TimeMark(ctx)
	if err != nil {
		return "", err
	}
	if now := h.e.Clock(); p.Expired(now) || p.Expired(time.Unix(int64(mark), 0)) { //nolint:gosec // G115: the mark is at most 2^53-1
		return "it expired at " + p.Expires.UTC().Format(time.RFC3339), nil
	}
	sid, ok, err := h.spool.ConfirmedJoin()
	if err != nil || !ok {
		return "", err
	}
	a, err := h.spool.TakeJoinAnswer()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	case err != nil:
		note(h.e, "the inbox's join answer was refused, and the pending join stays: %v", err)
		return "", nil
	case a.Ended && bytes.Equal(a.SID, sid):
		return "the owner's device ended the join or the coordination service gave up its record", nil
	}
	return "", nil
}

// endJoin drops the pending join, then the join's files and the etc/sync.json written from its anchor. The pending join
// goes first, so that a crash in between never leaves a pending join that has lost the message 3 by whose sid a cancel is
// read.
func (h *host) endJoin(ctx context.Context) error {
	if err := h.store.DropPendingJoin(ctx); err != nil {
		return err
	}
	return errors.Join(h.spool.DropJoin(), h.forgetJoinSync(ctx))
}

// forgetJoinSync removes etc/sync.json from a host that holds no enrolment, so that sync stops fetching from an account
// with which the server holds no join. An enrolled host keeps the file, which is its enrolment's.
func (h *host) forgetJoinSync(ctx context.Context) error {
	if enrolled, err := h.store.HasEnrolment(ctx); err != nil || enrolled {
		return err
	}
	return h.spool.RemoveSyncConfig()
}

// commitJoin makes the pending join p the host's enrolment once a grants document has applied under it: etc/sync.json, then the policy
// follower, then state/enrolment.json, which is the commit point, then the drop of the pending join. Its next run finishes it after a crash
// at any step. A follower that holds p's policy anchor already is left as it is, since anchoring it again would be refused.
func (h *host) commitJoin(ctx context.Context) error {
	if enrolled, err := h.store.HasEnrolment(ctx); err != nil || enrolled {
		return err
	}
	p, ok, err := h.store.PendingJoin(ctx)
	if err != nil || !ok {
		return err
	}
	if _, applied, err := h.store.Applied(ctx); err != nil || !applied {
		return err
	}
	if off, err := h.store.RolledBack(ctx); err != nil || off {
		return err
	}
	if err := h.spool.WriteSyncConfig(syncConfigOf(p.Anchor)); err != nil {
		return err
	}
	saved, anchored, err := h.store.Follower().Load(ctx)
	if err != nil {
		return err
	}
	if !anchored || saved.Anchor.Hash != p.Policy.Hash || saved.Anchor.Version != p.Policy.Version {
		if err := h.anchorFollower(ctx, p.Policy); err != nil {
			return fmt.Errorf("anchor the policy follower of the pending join: %w", err)
		}
	}
	if err := h.store.SetEnrolment(ctx, state.EnrolmentOf(p.Anchor)); err != nil {
		return err
	}
	// A join always names a coordinator, so once it is committed nothing may keep a no-coordinator marker stopping sync.
	if err := h.spool.ClearNoCoordinator(); err != nil {
		return fmt.Errorf("the server is enrolled, and its sync could not be started, which the next run does: %w", err)
	}
	if err := h.endJoin(ctx); err != nil {
		return fmt.Errorf("the server is enrolled, and its pending join was not dropped, which the next run does: %w", err)
	}
	note(h.e, "%s joined the account of tenant %s, and Tilism Access now manages its ssh logins", p.Anchor.Server, p.Anchor.Tenant)
	return nil
}
