package apply

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/tilism-labs/tlmaccess/internal/host/generation"
	"github.com/tilism-labs/tlmaccess/internal/host/hostspool"
	"github.com/tilism-labs/tlmaccess/internal/host/spool"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/wire"
	"github.com/tilism-labs/tlmaccess/internal/host/verify"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
)

// Inbox is the inbox that an apply run walks. Pushed is the owner's push in place of what sync delivered: the run
// delivers it and drains no inbox, so Sync and Want are left empty.
type Inbox struct {
	From   *hostspool.Transport
	Sync   spool.SyncConfig
	Want   verify.Expect
	Pushed *spool.Result
	// NoSync is a host whose enrolment names no coordinator. Its owner pushes every document, so a run that was not pushed
	// pulls nothing, where an empty Sync would fail the run.
	NoSync bool
}

// inbox gives what sync delivered to the pipeline and renders the records that the host kept, then judges the refused records again under the applied document.
// A new revocation is live before the readmission starts, and every step runs whatever an earlier one did, so neither the readmission nor a failed grants stage
// holds a revocation off.
func (p *Pipeline) inbox(ctx context.Context, in Inbox, sink hostspool.Sink) error {
	err := p.pull(ctx, in, sink)
	firstLanding, first := p.revoke(ctx)
	readmit := p.readmitPending(ctx)
	lastLanding, last := p.revoke(ctx)
	p.recordsLive(firstLanding, lastLanding)
	return errors.Join(err, first, readmit, last)
}

// landing is what 1 revoke did with the records that the host holds: live when the generation that sshd reads renders them,
// and waits when the render waits for a revoked set that would pass its bound while a record is quarantined.
type landing struct{ live, waits bool }

// recordsLive counts the records that the run accepted as failed unless 1 of the run's revokes made the generation that
// renders them live, since the owner who pushes an emergency revocation must not be told that it landed while the key
// still logs in.
func (p *Pipeline) recordsLive(revokes ...landing) {
	for _, l := range revokes {
		if l.live {
			return
		}
	}
	if len(revokes) == 0 || !revokes[len(revokes)-1].waits {
		p.report.Pulled.Records.Fail(verify.Accepted)
	}
}

// sink is the pipeline as the transport hands it each stage of in. Only a pushed run queues the copy of each record that
// it keeps for sync to post, because the coordinator already holds what its own sync delivered.
func (p *Pipeline) sink(in Inbox) inboxSink {
	s := inboxSink{p: p, want: in.Want}
	if in.Pushed != nil {
		s.queue = in.From.QueueRecord
	}
	return s
}

// pull gives what sync delivered, or what the owner pushed, to sink, and counts it in the run's report. It is the 1 place
// that picks between the 2, so a push goes through the stages of the inbox and no others.
func (p *Pipeline) pull(ctx context.Context, in Inbox, sink hostspool.Sink) error {
	var pulled hostspool.Pulled
	var err error
	switch {
	case in.Pushed != nil:
		pulled, err = in.From.Deliver(ctx, p.mark, *in.Pushed, sink)
	case in.NoSync:
	default:
		pulled, err = in.From.Pull(ctx, p.mark, in.Sync, sink)
	}
	p.report.Pulled, p.ahead = pulled, nil
	return err
}

type inboxSink struct {
	p     *Pipeline
	want  verify.Expect
	queue func(context.Context, verify.Signed) error
}

var _ hostspool.Sink = inboxSink{}

// Ahead keeps the records stage for publish, which runs it before a document that finishes an earlier document's
// readmission.
func (s inboxSink) Ahead(run func(context.Context)) { s.p.ahead = run }

// Grants publishes what verify decided. A document that publish defers while a change waits stands Deferred, so that the
// transport neither counts it as applied nor tries the documents after it again, and sync delivers it again.
func (s inboxSink) Grants(ctx context.Context, v verify.GrantsVerdict, in verify.Signed) (verify.Verdict, error) {
	out, err := s.p.publish(ctx, v, in, Options{})
	return out.Verdict, err
}

// stagingNothingSink is the pipeline as a run that stages no grants document walks the inbox, a rolled-back host's or one
// whose prologue failed. It keeps revocation records and sync proofs and applies no grants document, so an accepted one
// stands Deferred with why and sync delivers it again.
type stagingNothingSink struct {
	inboxSink
	why error
}

var _ hostspool.Sink = stagingNothingSink{}

func (s stagingNothingSink) Grants(_ context.Context, v verify.GrantsVerdict, _ verify.Signed) (verify.Verdict, error) {
	if v.Outcome == verify.Accepted {
		return verify.Verdict{Outcome: verify.Deferred, Reason: s.why}, nil
	}
	return v.Verdict, nil
}

// Requests drops the requests, since such a run has no signer step, and sync stages each request again while the
// coordinator lists it as pending. It is written out because the embedded inboxSink would otherwise keep them for a
// signer step that never runs.
func (stagingNothingSink) Requests([]wire.Envelope) {}

func (s inboxSink) Requests(items []wire.Envelope) {
	for _, e := range items {
		s.p.requests = append(s.p.requests, verify.Signed{Raw: e.Object, Sigs: e.Sigs})
	}
}

// Records keeps each record that a verdict keeps, goes on past one that fails, and returns each failure at the record's
// index. A pushed run writes the copy for sync before it keeps the record, so a crash never leaves a kept record that no
// copy follows, and a failed copy still keeps the record, since a refusal never blocks a revocation.
func (s inboxSink) Records(ctx context.Context, round []verify.Signed, verdicts []verify.RecordVerdict) []error {
	errs := make([]error, len(verdicts))
	for i, v := range verdicts {
		switch {
		case v.Kept:
			errs[i] = errors.Join(s.queueCopy(ctx, round[i]), s.keep(ctx, round[i], v))
		case errors.Is(v.Reason, verify.ErrSafetyNet):
			s.p.danger(fmt.Sprintf("the record %s is not kept: %v", bundle.RecordID(round[i].Raw), v.Reason))
		}
	}
	return errs
}

func (s inboxSink) queueCopy(ctx context.Context, r verify.Signed) error {
	if s.queue == nil {
		return nil
	}
	err := s.queue(ctx, r)
	if err != nil {
		s.p.danger(fmt.Sprintf("the record %s is kept but not queued for the coordinator, so sync cannot post it and the 2 digests of the host's records stay apart: %v",
			bundle.RecordID(r.Raw), err))
	}
	return err
}

func (s inboxSink) keep(ctx context.Context, r verify.Signed, v verify.RecordVerdict) error {
	err := s.p.cfg.Store.KeepRecord(ctx, r, v)
	if err == nil {
		s.p.report.Kept++
	}
	return err
}

// Expect is what a proof must say of this host: the caller's aud and host, the digest of the records that the host keeps
// under the applied document at the time mark, and the clock that the proof's ts is held to. The transport calls it
// after Records so that this run's records count.
func (s inboxSink) Expect(ctx context.Context) (verify.Expect, error) {
	want := s.want
	want.Now = s.p.cfg.Clock()
	doc, ok, err := s.p.cfg.Store.Applied(ctx)
	if err != nil || !ok {
		return want, err
	}
	g, err := grantsOf(doc)
	if err != nil {
		return want, err
	}
	set, err := bundle.DigestOf(g, s.p.cfg.Store.Records(ctx), s.p.mark)
	if err != nil {
		return want, err
	}
	want.Records = set.Digest()
	return want, nil
}

// Sync records a proof that verified as the host's last verified sync, by the proof's ts and not the time mark, which
// is bounded by that ts. A withheld proof or no sync changes nothing.
func (s inboxSink) Sync(ctx context.Context, proof bundle.SyncProof, verdict error) error {
	if verdict == nil {
		return s.p.cfg.Store.RecordSync(ctx, proof.TS)
	}
	return nil
}

// Revoke renders the applied document again with the revocations that the host holds now, and does nothing unless the
// state's unrendered marker stands (state.Store.Unrendered). It publishes only when no staged document is live and the
// live generation renders the applied document, or on a rolled-back host the staged or confirmed one. Rendering the
// applied document over any other could undo a revert or give back what a narrowing took.
func (p *Pipeline) Revoke(ctx context.Context) error {
	_, err := p.revoke(ctx)
	return err
}

// revoke is Revoke, and says whether the records that the host holds are live in the generation that sshd reads. It never
// renders while the staged document's generation is the live one, since a render under a new name would make the next
// run's settle take back the Arm of a document that is applied and live.
func (p *Pipeline) revoke(ctx context.Context) (landing, error) {
	if !p.running {
		return landing{}, ErrNotLocked
	}
	if waiting, err := p.cfg.Store.Unrendered(ctx); err != nil || !waiting {
		return landing{live: err == nil}, err
	}
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil || !ok {
		return landing{}, err
	}
	hash := doc.Hash()
	g, err := grantsOf(doc)
	if err != nil {
		return landing{}, err
	}
	rolledBack, err := p.cfg.Store.RolledBack(ctx)
	if err != nil {
		return landing{}, err
	}
	switch held, err := p.heldByStage(ctx, rolledBack); {
	case err != nil:
		return landing{}, err
	case held != "":
		p.danger(fmt.Sprintf("the revocation records wait until the next run's settle ends the wait, since the staged document %s is live", held))
		return landing{}, nil
	}
	switch liveDoc, err := p.cfg.Generations.LiveDocument(); {
	case errors.Is(err, generation.ErrBrokenLink), errors.Is(err, generation.ErrDamaged):
		p.danger("the revocation records wait for Heal, since the live generation is damaged: " + err.Error())
		return landing{}, nil
	case err != nil:
		return landing{}, err
	case liveDoc != hash:
		known, ok, err := p.knownLive(ctx, rolledBack, liveDoc)
		if err != nil {
			return landing{}, err
		}
		if !ok {
			p.danger("the revocation records wait, and each run renders them again, since the live generation does not render the applied document " + hash)
			return landing{}, nil
		}
		hash, g = liveDoc, known
	}
	in, err := p.grantsInput(ctx, g)
	if p.waitsWhileFull(err) {
		return landing{waits: true}, nil
	}
	if err != nil {
		return landing{}, err
	}
	dangers, err := p.cfg.Publisher.Publish(ctx, "revoke-"+rand.Text(), hash, in)
	p.danger(dangers...)
	switch {
	case errors.Is(err, generation.ErrPublished):
		p.danger(err.Error())
	case err != nil:
		return landing{}, err
	}
	if p.scanCut {
		p.keptLive(ctx)
		return landing{live: true}, nil
	}
	p.full.ended()
	return landing{live: true}, p.cfg.Store.Rendered(ctx)
}

// heldByStage is the hash of the live staged document that revoke must not render over, and "" for none. A rolled-back host
// holds none, since it never settles again, and a wait there would leave a revoked key working with nothing to end it.
func (p *Pipeline) heldByStage(ctx context.Context, rolledBack bool) (string, error) {
	if rolledBack {
		return "", nil
	}
	stage, _, live, err := p.liveStage(ctx)
	if err != nil || !live {
		return "", err
	}
	return stage.Doc.Hash(), nil
}

// knownLive is the document that revoke renders on a rolled-back host: the one of the documents the state keeps whose hash
// the live generation renders, which is never wider than what sshd serves. It says false on a host that is not rolled back
// and for a live document that the state does not keep.
func (p *Pipeline) knownLive(ctx context.Context, rolledBack bool, liveDoc string) (bundle.Grants, bool, error) {
	if !rolledBack {
		return bundle.Grants{}, false, nil
	}
	switch stage, staged, err := p.cfg.Store.Staged(ctx); {
	case err != nil:
		return bundle.Grants{}, false, err
	case staged && stage.Doc.Hash() == liveDoc:
		g, err := grantsOf(stage.Doc)
		return g, err == nil, err
	}
	kept, there, err := p.cfg.Store.ConfirmedHash(ctx)
	if err != nil || !there || kept != liveDoc {
		return bundle.Grants{}, false, err
	}
	g, err := p.cfg.Store.Confirmed(ctx, kept)
	return g, err == nil, err
}

// liveStage is the 1 place that decides whether the document that applying.json stages went live, so that settle and revoke
// cannot disagree about which stage is live. A broken live link names no generation, so such a stage never went live.
func (p *Pipeline) liveStage(ctx context.Context) (a verify.Applying, staged, live bool, err error) {
	a, staged, err = p.cfg.Store.Staged(ctx)
	if err != nil || !staged {
		return a, false, false, err
	}
	name, err := p.cfg.Generations.Live()
	if err != nil && !errors.Is(err, generation.ErrBrokenLink) {
		return a, true, false, err
	}
	return a, true, name == a.Generation, nil
}
