//go:build unix

package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/host/apply"
	"github.com/tilism-labs/tlmaccess/internal/host/hostspool"
	"github.com/tilism-labs/tlmaccess/internal/host/spool"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/pushanswer"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/wire"
	"github.com/tilism-labs/tlmaccess/internal/host/state"
	"github.com/tilism-labs/tlmaccess/internal/host/verify"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/names"
)

// tallyOf counts each object in exactly 1 field, so one that t holds nowhere never reached a verdict and counts as
// failed.
func tallyOf(t hostspool.Tally, objects int) pushanswer.Tally {
	n := func(o verify.Outcome) uint64 { return uint64(max(0, t[o])) }
	out := pushanswer.Tally{Accepted: n(verify.Accepted), Deferred: n(verify.Deferred), Failed: n(hostspool.Failed), Refused: n(verify.Refused),
		Replay: n(verify.Replay), Stale: n(verify.Stale)}
	out.Failed += uint64(max(0, objects-countOf(t)))
	return out
}

func countOf(t hostspool.Tally) int {
	total := 0
	for _, n := range t {
		total += n
	}
	return total
}

func objectsOf(items []wire.Envelope, k wire.Kind) (n int) {
	for _, e := range items {
		if e.Kind == k {
			n++
		}
	}
	return n
}

var errNotLanded = errors.New("not everything in the push landed, which the answer says")

// receive applies the owner's push on standard input. The push is read in full, under its cap, before the state is opened, so that a slow sender holds no lock, and the inbox's own stages
// judge it, so a push gets no trust that a delivery would not. The exit is 1 when the push is refused, the run failed, or any line or object did not land.
func receive(ctx context.Context, e Env, _ []string) error {
	raw, err := io.ReadAll(io.LimitReader(e.Stdin, wire.MaxPush+1))
	if err != nil {
		return fmt.Errorf("read the push: %w", err)
	}
	push, err := wire.ParsePush(raw)
	if err != nil {
		return err
	}
	h, err := openHost(ctx, e)
	if err != nil {
		return err
	}
	defer h.close()
	// sync's path unit starts a run as the push lands in the inbox, so the state lock can be held for a while; a push
	// waits for it, up to the wait, and then fails saying so.
	wait := cmp.Or(e.ReceiveWait, receiveWait)
	until := time.Now().Add(wait)
	if err := h.enrolledWhenFree(ctx, until); err != nil {
		return lockWaited(err, wait)
	}
	tr, err := h.transport()
	if err != nil {
		return err
	}
	defer tr.Close()
	res := spool.ResultOfPush(push)
	in := &apply.Inbox{From: tr, Pushed: &res}
	// Begin runs once the run holds the state lock, so a run that never began has nothing to answer.
	ran := false
	t := apply.Trigger{Inbox: in, Begin: func(ctx context.Context) {
		ran = true
		h.begin(ctx, in)
	}}
	rep, err := h.pipelineRun(ctx, t, true, nil, until)
	if !ran {
		return lockWaited(err, wait)
	}
	ans := &pushanswer.Answer{Applied: h.applied(ctx), Dangers: uint64(len(rep.Dangers)),
		Grants:  tallyOf(rep.Pulled.Grants, objectsOf(push.Items, wire.KindGrants)),
		Records: tallyOf(rep.Pulled.Records, objectsOf(push.Items, wire.KindRevocation)),
		Refused: refusalTexts(push.Lines, rep.Pulled.Refusals), Unread: uint64(len(push.Lines)), V: outputVersion}
	aerr := answer(e, ans)
	if err == nil && (ans.Unread > 0 || !ans.Grants.Landed() || !ans.Records.Landed()) {
		err = errNotLanded
	}
	return errors.Join(err, aerr)
}

// enrolledWhenFree is [host.enrolment] taken as soon as no run holds the state lock, until the wall clock reaches until.
func (h *host) enrolledWhenFree(ctx context.Context, until time.Time) error {
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	return h.locked(ctx, h.e.Pull.Poll, func() error {
		_, err := h.store.Enrolment(ctx)
		return err
	})
}

// lockWaited says how long receive waited when err is a lock that another run still held.
func lockWaited(err error, wait time.Duration) error {
	if !errors.Is(err, state.ErrLocked) {
		return err
	}
	return fmt.Errorf("%w; receive waited %s for that run to end", err, wait)
}

// refusalTexts are the answer's words for each refused line, then each refused object. Each is made printable and held to
// the length of a refusal notice.
func refusalTexts(lines []wire.LineRefusal, objects []string) []string {
	out := make([]string, 0, len(lines)+len(objects))
	for _, l := range lines {
		out = append(out, names.Plain(fmt.Sprintf("line %d was not read: %v", l.Line, l.Why), hostreport.MaxRefusedText))
	}
	for _, o := range objects {
		out = append(out, names.Plain(o, hostreport.MaxRefusedText))
	}
	return out
}
