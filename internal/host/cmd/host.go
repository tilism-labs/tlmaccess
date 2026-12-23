//go:build unix

package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/host/apply"
	"github.com/tilism-labs/tlmaccess/internal/host/netdenial"
	"github.com/tilism-labs/tlmaccess/internal/host/render"
	"github.com/tilism-labs/tlmaccess/internal/host/report"
	"github.com/tilism-labs/tlmaccess/internal/host/spool"
	"github.com/tilism-labs/tlmaccess/internal/host/state"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
)

// host is the state directory and the spool of 1 verb. started is the start of the run that marked status.json running,
// in Unix seconds, and 0 before one has.
type host struct {
	e         Env
	store     *state.Store
	spool     *spool.Spool
	v         sigdoc.Verifier
	done      func()
	started   int64
	deadman   *time.Timer
	denial    report.Denial
	denialErr error
}

var errNoExit = errors.New("the environment has no Exit, so a run could not end itself at its hard bound")

// openHost opens the state directory and the spool, each held to the owner and mode that install gave it, and starts the
// timer that ends the process at the hard bound. Every verb that opens the state goes through it, so none can outlive it.
func openHost(ctx context.Context, e Env) (_ *host, err error) {
	if e.Exit == nil {
		return nil, errNoExit
	}
	deadman := time.AfterFunc(cmp.Or(e.HardBound, hardBound), func() { exitAtHardBound(e) })
	defer func() {
		if err != nil {
			deadman.Stop()
		}
	}()
	l, err := e.Layout()
	if err != nil {
		return nil, err
	}
	sp, err := spool.Open(e.Paths.Base, l)
	if err != nil {
		return nil, err
	}
	v, done, err := e.Verifier(ctx)
	if err != nil {
		sp.Close()
		return nil, err
	}
	store, err := state.Open(e.Paths.State(), e.Run, v)
	if err != nil {
		sp.Close()
		done()
		return nil, err
	}
	denial, denialErr := probeDenial(e)
	return &host{e: e, store: store, spool: sp, v: v, done: done, deadman: deadman, denial: denial, denialErr: denialErr}, nil
}

// probeDenial asks the kernel whether it denies this process the network. Only a refusal of the address family is
// denial, and a host whose init cannot be told gets the louder tier, so that no failure of that check hides a fault.
func probeDenial(e Env) (report.Denial, error) {
	found, err := e.Probe()
	switch found {
	case netdenial.Denied:
		return report.DenialInForce, nil
	case netdenial.Open:
		if !systemdOrUnknown(e) {
			return report.DenialResidual, nil
		}
		noteDanger(e, "kernel network denial is not in force for tlmaccess-apply, so only its code guards keep it off the network")
		return report.DenialOff, nil
	case netdenial.Unknown:
	}
	noteDanger(e, "tlmaccess-apply could not tell whether kernel network denial is in force, so only its code guards keep it off the network: %v", err)
	return report.DenialUnknown, err
}

// systemdOrUnknown is whether systemd runs, and true when that cannot be told, so that a failed check takes the louder tier.
func systemdOrUnknown(e Env) bool {
	systemd, err := e.Systemd()
	return systemd || err != nil
}

// exitAtHardBound ends the process, as a kill would: nothing a run holds is released, and the state is left for the next
// run's prologue to finish.
func exitAtHardBound(e Env) {
	noteDanger(e, "the run is past its hard bound and ends itself; the next run finishes what it left")
	e.Exit(exitHardBound)
}

func (h *host) close() {
	h.deadman.Stop()
	h.spool.Close()
	h.done()
}

var errNoReissue = errors.New("no applied report describes the applied document, so the next run writes one")

// report writes a fresh applied report for a one-shot, with a fresh nonce, the next ts and sync's key as it is now, and
// the caller holds the state lock. A host that has applied nothing gets one made whole from state/, a host whose newest
// report names the applied document gets that report again, and any other host gets errNoReissue.
func (h *host) report(ctx context.Context, key ssh.Signer, now time.Time) error {
	en, err := h.store.Enrolment(ctx)
	if err != nil {
		return err
	}
	doc, applied, err := h.store.Applied(ctx)
	if err != nil {
		return err
	}
	fetcher, err := h.spool.FetcherKey()
	if err != nil {
		return err
	}
	last, had, err := h.last()
	if err != nil {
		return err
	}
	if applied && (!had || last.Host != en.Server || last.Hash != doc.Hash()) {
		return errNoReissue
	}
	return h.publish(ctx, seal(key), now, func(pub report.Publisher, logins report.LoginRun) error {
		if applied {
			if err := pub.Reissue(last, logins, h.serverAccounts(ctx), h.caReport(ctx), fetcher, now); err != nil {
				return err
			}
			h.reported(ctx, logins)
			return nil
		}
		mark, err := report.AdvanceMark(ctx, h.store, now, bundle.Grants{})
		if err != nil {
			return err
		}
		return h.fresh(ctx, pub, apply.Report{}, logins, mark, now)
	})
}

// fresh writes with pub the applied report that state/, rep and logins describe at the time mark mark. The caller holds the state lock and is inside publish.
func (h *host) fresh(ctx context.Context, pub report.Publisher, rep apply.Report, logins report.LoginRun, mark uint64, now time.Time) error {
	en, err := h.store.Enrolment(ctx)
	if err != nil {
		return err
	}
	doc, applied, err := h.store.Applied(ctx)
	if err != nil {
		return err
	}
	fetcher, err := h.spool.FetcherKey()
	if err != nil {
		return err
	}
	in := report.Applied{Host: en.Server, Build: h.e.Build, Mark: mark, FetcherKey: fetcher, Rejected: rep.Rejected,
		Dangers: rep.Dangers, InboxLeft: rep.Pulled.Inbox.Left, InboxUnread: rep.Pulled.Inbox.Unread, Logins: logins,
		Denial: h.denial, DenialErr: h.denialErr, ServerAccounts: h.serverAccounts(ctx), CA: h.caReport(ctx)}
	var g bundle.Grants
	// A record that arrives before a document applies is Deferred and never kept, so a host that has applied none has a
	// digest of none.
	var recs iter.Seq2[bundle.Stored, error]
	if applied {
		var ok bool
		if g, ok = doc.Grants(); !ok {
			return fmt.Errorf("the applied document is %v, not a grants document", doc.Kind())
		}
		in.Hash, in.Version, recs = doc.Hash(), g.Version, h.store.Records(ctx)
		in.Expired = rep.Expired && rep.LiveDocument == in.Hash
	}
	if in.Records, err = bundle.DigestOf(g, recs, time.Unix(int64(mark), 0)); err != nil { //nolint:gosec // G115: the mark is at most 2^53-1
		return err
	}
	last, had, err := h.last()
	if err != nil {
		return err
	}
	if in.RolledBack = report.RolledBack(last, had, in.Hash, in.Version); in.RolledBack {
		if in.Kept, err = h.kept(ctx, in.Version); err != nil {
			return err
		}
	}
	// The record copies that a push left pending are released only once a report that covers them is sealed, since a copy
	// that went out before the report of the document that admitted its signer would be refused for good.
	if err := pub.Applied(in, now); err != nil {
		return err
	}
	h.reported(ctx, in.Logins)
	return h.spool.ReleaseRecords()
}

// serverAccounts is what the report says of the server's own accounts, or nil with a note when the user database or the
// accounts record can't be read, so the report says unknown. The read holds the state lock, so it has the scan's bound
// (apply.ScanBound).
func (h *host) serverAccounts(ctx context.Context) *report.ServerAccounts {
	s, err := h.readServerAccounts(ctx)
	if err != nil {
		note(h.e, "the applied report does not list the server's own accounts: %v", err)
		return nil
	}
	return s
}

func (h *host) readServerAccounts(ctx context.Context) (*report.ServerAccounts, error) {
	facts, err := h.e.Facts()
	if err != nil {
		return nil, err
	}
	rec, err := h.store.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	created := render.Input{RoutineAccounts: rec.CreatedSet()}.Created
	bound := cmp.Or(h.e.UsersBound, apply.ScanBound)
	readCtx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	listed, unlisted, err := facts.Users(readCtx)
	switch {
	case err != nil && errors.Is(readCtx.Err(), context.DeadlineExceeded):
		note(h.e, "the user database did not answer within %v, so the applied report lists none of the server's own accounts and says the list is cut: %v", bound, err)
		return &report.ServerAccounts{Unlisted: true, Created: created}, nil
	case err != nil:
		return nil, fmt.Errorf("the user database does not read: %w", err)
	}
	return &report.ServerAccounts{Listed: listed, Unlisted: unlisted, Created: created}, nil
}

// reported spends the losses that the login notice of logins showed, once an applied report with that notice is durable
// ([report.Reported]). A failure is only told: the losses stay counted, and the next report shows them again.
func (h *host) reported(ctx context.Context, logins report.LoginRun) {
	if err := report.Reported(ctx, h.store, logins); err != nil {
		note(h.e, "the login state still counts %d login log losses that this report showed, so the next report shows them again: %v", logins.Unshown, err)
	}
}

// kept is the rejection that every report names while the host is rolled back, or nil when none was kept or the applied
// version has reached the kept one's.
func (h *host) kept(ctx context.Context, applied uint64) (*report.Rejected, error) {
	hash, version, ok, err := h.store.KeptRejected(ctx)
	if err != nil || !ok || version <= applied {
		return nil, err
	}
	return report.KeptRejection(hash, version), nil
}

// publish runs the login step and then write under the outbox's report lock, so that every applied report follows a
// read of the login log and no other writer takes a login report's number. A failed login step does not stop write,
// because a failed read never blocks narrowing.
func (h *host) publish(ctx context.Context, sealer report.Seal, now time.Time, write func(report.Publisher, report.LoginRun) error) error {
	unlock, err := h.spool.LockReports(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	pub := report.Publisher{Out: h.spool, Seal: sealer}
	logins := h.logins(ctx, pub, now)
	if logins.Err != nil {
		noteDanger(h.e, "the login log is not reported by this run, and the next report tries again: %v", logins.Err)
	}
	return write(pub, logins)
}

func (h *host) logins(ctx context.Context, pub report.Publisher, now time.Time) report.LoginRun {
	en, err := h.store.Enrolment(ctx)
	if err != nil {
		return report.LoginRun{Err: err}
	}
	facts, err := h.e.Facts()
	if err != nil {
		return report.LoginRun{Err: err}
	}
	step := report.LoginStep{State: h.store, Outbox: h.spool, Pub: pub, Log: facts.Logins, Clock: h.e.Clock}
	return step.Run(ctx, en.Server, now)
}

// last is the newest applied report in the outbox, and false when there is none. A report that does not decode is none,
// since apply only reads it to compare and to reissue.
func (h *host) last() (hostreport.AppliedReport, bool, error) {
	s, err := h.spool.LastApplied()
	if errors.Is(err, fs.ErrNotExist) {
		return hostreport.AppliedReport{}, false, nil
	}
	if err != nil {
		note(h.e, "the last applied report is not read, and the next one replaces it: %v", err)
		return hostreport.AppliedReport{}, false, nil
	}
	r, err := report.Last(s)
	if err != nil {
		note(h.e, "the last applied report is not read, and the next one replaces it: %v", err)
		return hostreport.AppliedReport{}, false, nil
	}
	return r, true, nil
}

// locked runs fn under the state lock, which it takes as soon as no run holds it, until ctx is done. When ctx ends while
// a run holds the lock, the error is [state.ErrLocked] with ctx's cause, even when ctx ended just after a poll woke and
// before the next try, which Lock refuses for ctx alone.
func (h *host) locked(ctx context.Context, poll time.Duration, fn func() error) error {
	var held error
	for {
		unlock, err := h.store.Lock(ctx)
		if err == nil {
			return errors.Join(fn(), unlock())
		}
		if held != nil && ctx.Err() != nil {
			return fmt.Errorf("%w: %w", held, context.Cause(ctx))
		}
		if !errors.Is(err, state.ErrLocked) {
			return err
		}
		held = err
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", err, context.Cause(ctx))
		case <-time.After(poll):
		}
	}
}
