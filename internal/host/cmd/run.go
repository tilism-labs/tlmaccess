//go:build unix

package cmd

import (
	"context"
	"errors"
	"flag"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/host/apply"
	"github.com/tilism-labs/tlmaccess/internal/host/hostspool"
	"github.com/tilism-labs/tlmaccess/internal/host/report"
	"github.com/tilism-labs/tlmaccess/internal/host/spool"
	"github.com/tilism-labs/tlmaccess/internal/host/state"
	"github.com/tilism-labs/tlmaccess/internal/host/verify"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

type Pipeline interface {
	Run(ctx context.Context, t apply.Trigger, body func(context.Context) error) (apply.Report, error)
	Confirm(ctx context.Context) (apply.Confirmation, error)
	Revert(ctx context.Context) ([]string, error)
}

var _ Pipeline = (*apply.Pipeline)(nil)

// reportEvery is how old the last applied report may be before a run writes the next one whatever changed, well inside the
// coordinator's stale-host alarm of 135 s.
const reportEvery = 50

type ran struct {
	Applied string   `bundle:"applied,omitempty"`
	Dangers uint64   `bundle:"dangers,omitempty"`
	Refused []string `bundle:"refused,omitempty"`
	Skipped string   `bundle:"skipped,omitempty"`
	V       uint64   `bundle:"v"`
}

const skippedUnenrolled = "not_enrolled"

// run is 1 apply run. It marks status.json running as soon as it holds the state lock and clears the mark as it ends, both
// under the lock, so that sync waits out the run before it writes into the inbox.
func run(ctx context.Context, e Env, args []string) error {
	if err := flags(flag.NewFlagSet("run", flag.ContinueOnError), args); err != nil {
		return err
	}
	h, err := openHost(ctx, e)
	if err != nil {
		return err
	}
	defer h.close()
	en, joining, err := h.runEnrolment(ctx)
	switch {
	case errors.Is(err, state.ErrNotEnrolled):
		note(e, "this server is not enrolled, so the run applies nothing")
		return answer(e, &ran{Skipped: skippedUnenrolled, V: outputVersion})
	case err != nil:
		return err
	}
	t := apply.Trigger{}
	in, err := h.inbox(en, joining)
	if err != nil {
		noteDanger(e, "the inbox waits for the next run, since %v", err)
	} else {
		defer in.From.Close()
		t.Inbox = in
	}
	t.Begin = func(ctx context.Context) {
		h.rejudge(ctx, in)
		h.begin(ctx, in)
	}
	rep, err := h.pipelineRun(ctx, t, false, nil, time.Time{})
	if err != nil {
		return err
	}
	return answer(e, &ran{Applied: h.applied(ctx), Dangers: uint64(len(rep.Dangers)), Refused: rep.Refused, V: outputVersion})
}

// enrolment is the host's enrolment, read under the state lock, which it takes only for the read: a run that finds the
// host enrolled and is cut by an enrol in between only applies under the new enrolment.
func (h *host) enrolment(ctx context.Context) (verify.Enrolment, error) {
	unlock, err := h.store.Lock(ctx)
	if err != nil {
		return verify.Enrolment{}, err
	}
	en, err := h.store.Enrolment(ctx)
	return en, errors.Join(err, unlock())
}

func (h *host) inbox(en verify.Enrolment, joining *state.PendingJoin) (*apply.Inbox, error) {
	in := &apply.Inbox{}
	if err := h.aim(in, en, joining); err != nil {
		return nil, err
	}
	tr, err := h.transport()
	if err != nil {
		return nil, err
	}
	in.From = tr
	return in, nil
}

func (h *host) aim(in *apply.Inbox, en verify.Enrolment, joining *state.PendingJoin) error {
	var cfg spool.SyncConfig
	switch {
	case joining == nil && en.NoCoordinator:
		// An owner on no service pushes every document, so a run reads only what was pushed and syncs with nothing.
		in.Sync, in.Want, in.NoSync = spool.SyncConfig{}, verify.Expect{Host: en.Server}, true
		return nil
	case joining != nil:
		cfg = syncConfigOf(joining.Anchor)
	default:
		// An enrol with a coordinator that stopped between its commit and its marker step leaves sync stopped, so every
		// pull of such a host clears the marker. Clearing one that is not there changes nothing.
		if err := h.spool.ClearNoCoordinator(); err != nil {
			return err
		}
		var err error
		if cfg, err = h.spool.ReadSyncConfig(); err != nil {
			return err
		}
	}
	coord, err := svc.New(cfg.CoordinatorURL, cfg.CoordinatorPin, cfg.CoordinatorCA, "")
	if err != nil {
		return err
	}
	aud, err := readauth.Audience(cfg.Tenant, coord)
	if err != nil {
		return err
	}
	in.Sync, in.Want, in.NoSync = cfg, verify.Expect{Aud: aud, Host: en.Server}, false
	return nil
}

// rejudge judges the pending join again under the pipeline's lock, since an enroll, a join or the end of a pending join can
// come in between. A state that cannot be read leaves in with no sync config, so that the run fails rather than point sync
// at an account it did not judge.
func (h *host) rejudge(ctx context.Context, in *apply.Inbox) {
	en, joining, err := h.judgeJoin(ctx)
	switch {
	case in == nil:
		return
	case errors.Is(err, state.ErrNotEnrolled):
		note(h.e, "the run's inbox writes no sync.json, since the pending join ended after the run began")
		in.Sync, in.NoSync = spool.SyncConfig{}, false
		return
	case err == nil:
		err = h.aim(in, en, joining)
	}
	if err != nil {
		noteDanger(h.e, "the run's inbox writes no sync.json, since what the run applies under could not be read again: %v", err)
		in.Sync, in.NoSync = spool.SyncConfig{}, false
	}
}

func (h *host) transport() (*hostspool.Transport, error) {
	l, err := h.e.Layout()
	if err != nil {
		return nil, err
	}
	return hostspool.Open(h.e.Paths.Base, l, h.e.Build, verify.New(h.v, h.store, liveGenerations(h.e.Paths.Etc)))
}

// begin marks status.json running and tidies the outbox when the run has its inbox. Neither stops the run, since
// status.json is advice and a tidy that fails leaves files for the next one.
func (h *host) begin(ctx context.Context, in *apply.Inbox) {
	h.started = h.e.Clock().Unix()
	h.mark(spool.Status{Running: true, Started: h.started})
	if in != nil {
		pruned, err := in.From.Tidy(ctx, h.e.Clock())
		if err != nil {
			note(h.e, "the outbox was not tidied, and the next run tries again: %v", err)
		}
		if pruned > 0 {
			noteDanger(h.e, "%d record copies went past the 256 that the outbox keeps and were removed, and any that sync had not posted yet never reaches the coordinator", pruned)
		}
	}
}

// mark writes st to status.json, and only after begin has: a run that never took the lock leaves another run's mark.
func (h *host) mark(st spool.Status) {
	if h.started == 0 {
		return
	}
	if err := h.spool.WriteStatus(st); err != nil {
		note(h.e, "status.json was not written, so sync and pull may wait for the timer's run: %v", err)
	}
}

// pipelineRun is 1 apply run of a verb, with body as its body. Its End commits a pending join under which a document has
// applied, writes the applied report before the lock goes, when asked or when it is due, and then clears the running mark
// that Begin made.
func (h *host) pipelineRun(ctx context.Context, t apply.Trigger, asked bool, body func(context.Context, Pipeline) error, until time.Time) (apply.Report, error) {
	p, err := h.e.Pipeline(ctx, h.store, h.v)
	if err != nil {
		return apply.Report{}, err
	}
	t.Last = h.last
	t.End = func(ctx context.Context, rep apply.Report) error {
		// The commit goes before the report, which then names the host by its enrolment, and the routine CA's step goes
		// between them, after the document that it reads has applied, so that a report that it changes is written at once.
		commit := h.commitJoin(ctx)
		changed := h.steerCA(ctx)
		err := errors.Join(commit, h.reportRun(ctx, rep, asked || changed))
		h.mark(spool.Status{Running: false, Started: h.started})
		return err
	}
	var inner func(context.Context) error
	if body != nil {
		inner = func(ctx context.Context) error { return body(ctx, p) }
	}
	rep, err := h.runFree(ctx, p, t, inner, until)
	for _, d := range rep.Dangers {
		noteDanger(h.e, "%s", d)
	}
	for _, s := range rep.Signings {
		note(h.e, "%s", s)
	}
	return rep, err
}

// runFree runs p, and while another run holds the state lock tries again every poll until the wall clock reaches until; a
// zero until runs it once. A run that finds the lock held has done nothing, so trying again repeats nothing.
func (h *host) runFree(ctx context.Context, p Pipeline, t apply.Trigger, inner func(context.Context) error, until time.Time) (apply.Report, error) {
	for {
		rep, err := p.Run(ctx, t, inner)
		if !errors.Is(err, state.ErrLocked) || !time.Now().Before(until) {
			return rep, err
		}
		select {
		case <-ctx.Done():
			return rep, err
		case <-time.After(h.e.Pull.Poll):
		}
	}
}

// reportRun writes the applied report when asked or when it is due. A rolled-back host writes none, since one that
// named the applied document would say that tlmaccess's access is in force. Every run reads the login log first all the
// same, so that a rolled-back host's logins are still reported and every report follows a read.
func (h *host) reportRun(ctx context.Context, rep apply.Report, asked bool) error {
	now := h.e.Clock()
	// A key that cannot be loaded fails the login step that needs it to seal, and fails the run only when a report is
	// due, since a run that writes no report needs no key.
	key, keyErr := loadReportKey(h.e.Paths.Etc)
	sealer := report.Seal(func(string, []byte) ([]byte, error) { return nil, keyErr })
	if keyErr == nil {
		sealer = seal(key)
	}
	return h.publish(ctx, sealer, now, func(pub report.Publisher, logins report.LoginRun) error {
		switch off, err := h.store.RolledBack(ctx); {
		case err != nil:
			return err
		case off:
			return nil
		}
		if !asked {
			due, err := h.reportDue(ctx, rep, now)
			if err != nil || !due {
				return err
			}
		}
		if keyErr != nil {
			return keyErr
		}
		mark, err := h.store.TimeMark(ctx)
		if err != nil {
			return err
		}
		err = h.fresh(ctx, pub, rep, logins, mark, now)
		if errors.Is(err, spool.ErrNoFetcherKey) {
			note(h.e, "the applied report waits for tlmaccess-syncd to make its key")
			return nil
		}
		return err
	})
}

// reportDue is whether a run that did rep writes the applied report. Only a due run writes one, since each new report
// has sync fetch at once, and a run that a sync proof alone started would loop through sync.
func (h *host) reportDue(ctx context.Context, rep apply.Report, now time.Time) (bool, error) {
	last, had, err := h.last()
	if err != nil || !had {
		return true, err
	}
	en, err := h.store.Enrolment(ctx)
	if err != nil {
		return false, err
	}
	doc, applied, err := h.store.Applied(ctx)
	if err != nil {
		return false, err
	}
	var hash string
	if applied {
		hash = doc.Hash()
	}
	return reportChanged(last, en.Server, hash, rep) || now.Unix()-reportEvery >= int64(last.TS), nil //nolint:gosec // G115: a report's ts is at most 2^53-1
}

// reportChanged is whether a run that did rep changed what last says. A kept record counts whatever became of its
// render, since the digest that a proof must hold moved with it.
func reportChanged(last hostreport.AppliedReport, host, hash string, rep apply.Report) bool {
	return last.Host != host || last.Hash != hash || rep.Rejected != nil || len(rep.Refused) > 0 || rep.Kept > 0
}

func (h *host) applied(ctx context.Context) string {
	doc, ok, err := h.store.Applied(ctx)
	if err != nil || !ok {
		return ""
	}
	return doc.Hash()
}
