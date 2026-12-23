//go:build unix

// Package syncd is tlmaccess-syncd, the host's unprivileged sync process and the only host component that talks to the
// coordinator. It moves signed bytes and verifies nothing, and never opens state/, /etc/tlmaccess or the host key.
package syncd

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/host/spool"
)

type Config struct {
	Base   string
	Layout spool.Layout
	// Build is sync's build ID, which apply refuses an envelope for when it is not its own.
	Build string
	Log   *slog.Logger
}

type timing struct {
	gap            time.Duration
	backoff        time.Duration
	maxBackoff     time.Duration
	call           time.Duration
	applyWait      time.Duration
	applyPoll      time.Duration
	poll           time.Duration
	resend         time.Duration
	joinPoll       time.Duration
	joinBackoff    time.Duration
	joinMaxBackoff time.Duration
	joinWatch      time.Duration
	codeLife       time.Duration
	pendingLife    time.Duration
}

// resendAfter is how long sync remembers the entries that it delivered when the applied report does not change. A host
// that writes no report would otherwise never be sent an entry that its run lost again.
const resendAfter = 50 * time.Second

var defaultTiming = timing{gap: 5 * time.Second, backoff: 5 * time.Second, maxBackoff: 60 * time.Second,
	call: 30 * time.Second, applyWait: 30 * time.Second, applyPoll: 200 * time.Millisecond, poll: 5 * time.Second, resend: resendAfter,
	joinPoll: time.Second, joinBackoff: 2 * time.Second, joinMaxBackoff: 60 * time.Second, joinWatch: 60 * time.Second,
	codeLife: 900 * time.Second, pendingLife: 604_800 * time.Second}

type syncd struct {
	Config
	t      timing
	side   *spool.SyncSide
	key    *ecdsa.PrivateKey
	conn   *conn
	posted [32]byte
	// accepted is the grants hash that the last applied report named when the coordinator accepted it, and "" before it
	// has accepted one. The record copies wait for it, since the coordinator judges a posted record under it.
	accepted  string
	waits     map[string]backoff
	proved    string
	report    [32]byte
	sent      map[string]bool
	clearedAt time.Time
	// rotated holds the IDs of the requests that a listing has staged since it last emptied. Requests that apply keeps
	// refusing fill a round's wire.RequestFiles while they stay listed, so this is what lets the older ones through.
	rotated     map[string]bool
	afterRecord *string
	after       *string
	afterOf     string
	skipped     int
	backlog     bool
	waiting     bool
	// approved holds the IDs of the entries of outbox/approvals.json that the current coordinator answered, so that each
	// certificate is posted until then. A restart loses it and posts the file again, which the coordinator answers DUPLICATE,
	// STALE or WINDOW.
	approved map[string]bool
	// off is whether a round found that enrol has since said this host has no coordinator.
	off          bool
	afterReport  func()
	roundStarted func(time.Time)
}

// Run is sync until ctx ends, which is a clean exit. It returns [ErrNoCoordinator] on a host with no coordinator, and
// another error only when it cannot start: the spool is not as installed, another sync holds it, or sync/key is not a
// usable key.
func Run(ctx context.Context, c Config) error { return run(ctx, c, defaultTiming) }

func run(ctx context.Context, c Config, t timing) error {
	s, w, err := start(c, t)
	if err != nil {
		return err
	}
	defer s.stop(w)
	if s.noCoordinator() {
		return ErrNoCoordinator
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The join's relay runs beside the rounds, because a host that joins has no sync.json for a round to start from, and
	// its long poll would hold back a round's Fetch. It ends before stop closes the spool that it reads.
	relayed := make(chan struct{})
	go func() {
		defer close(relayed)
		newJoinRelay(s.side, c.Log, t).run(ctx)
	}()
	s.loop(ctx, w)
	cancel()
	<-relayed
	if s.off {
		return ErrNoCoordinator
	}
	return nil
}

// ErrNoCoordinator is sync's stop on a host whose enrolment names no coordinator. Its key, which the host's reports carry,
// is made by then, and it has nothing to fetch from or report to.
var ErrNoCoordinator = errors.New("this server has no coordinator, so sync has nothing to fetch and stays stopped")

// noCoordinator is whether enrol put etc/no-coordinator in place of sync.json. A file that can't be read counts as none,
// and sync runs on with no sync.json, which dials nothing, and says why in each round.
func (s *syncd) noCoordinator() bool {
	off, err := s.side.NoCoordinator()
	return off && err == nil
}

// start opens and locks the spool, removes what a crashed sync left staged, loads the key, refuses a sync.json that it
// cannot make a client of, and starts the watch. A missing sync.json is not refused, because a host that enrol has not
// reached yet has none.
func start(c Config, t timing) (*syncd, *watch, error) {
	side, err := spool.OpenSync(c.Base, c.Layout)
	if err != nil {
		return nil, nil, err
	}
	if err := side.SweepOwn(); err != nil {
		c.Log.Warn("sync's temporary files could not all be removed", "err", logText(err))
	}
	key, err := loadKey(side)
	if err != nil {
		side.Close()
		return nil, nil, err
	}
	s := &syncd{Config: c, t: t, side: side, key: key, waits: map[string]backoff{}, sent: map[string]bool{}, approved: map[string]bool{}}
	if _, err := s.client(); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.dropConn()
		side.Close()
		return nil, nil, err
	}
	w := newWatch(filepath.Join(c.Base, "outbox"), t.poll, c.Log)
	return s, w, nil
}

func (s *syncd) stop(w *watch) {
	w.close()
	s.dropConn()
	s.side.Close()
}

// loop runs rounds until ctx ends, and 2 round starts are at least t.gap apart. A failed round is tried again after its backoff; otherwise the
// loop waits for the watch and for the time that the entries of the last round are sent again.
func (s *syncd) loop(ctx context.Context, w *watch) {
	var last time.Time
	var failures backoff
	for {
		if !sleep(ctx, time.Until(last.Add(s.t.gap))) {
			return
		}
		last = time.Now()
		if s.roundStarted != nil {
			s.roundStarted(last)
		}
		e, err := s.round(ctx, w)
		if ctx.Err() != nil {
			return
		}
		if err != nil && s.noCoordinator() {
			s.off = true
			return
		}
		if err != nil {
			wait := failures.failed(time.Now(), s.t)
			s.Log.Log(ctx, s.failureLevel(err), "round failed", "err", logText(err), "retry_in", wait)
			if !sleep(ctx, wait) {
				return
			}
			continue
		}
		failures.succeeded()
		if e == endProof || e == endWoken || e == endBusy || e == endConfig || s.backlog {
			continue
		}
		if !s.wait(ctx, w) {
			return
		}
	}
}

// wait blocks until the watch wakes, until the entries that sync delivered since clearedAt may be sent again, or until
// ctx ends, and reports false when ctx ended.
func (s *syncd) wait(ctx context.Context, w *watch) bool {
	var due <-chan time.Time
	if d := time.Until(s.clearedAt.Add(s.t.resend)); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		due = t.C
	}
	select {
	case <-ctx.Done():
		return false
	case <-w.c:
	case <-due:
	}
	return true
}

func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type end string

const (
	endNothing  end = "nothing"
	endProof    end = "proof"
	endOffChain end = "off-chain"
	endCap      end = "cap"
	endWoken    end = "woken"
	endBusy     end = "busy"
	endConfig   end = "config"
)

// round posts what apply wrote, fetches what follows its report, and delivers what is new of it. Each kind of report
// keeps its own backoff, so posting never blocks fetching, and a round fetches only into a drained inbox so that the
// inbox never holds more than 1 batch.
func (s *syncd) round(ctx context.Context, w *watch) (end, error) {
	w.drain()
	s.backlog = false
	if err := s.side.Refresh(); err != nil {
		return "", err
	}
	w.rearm()
	api, err := s.client()
	if err != nil {
		return "", err
	}
	read := s.conn
	report, err := s.side.Applied()
	if errors.Is(err, os.ErrNotExist) {
		s.Log.Info("no applied report in the outbox yet")
		return endNothing, nil
	}
	if err != nil {
		return "", err
	}
	if s.afterReport != nil {
		s.afterReport()
	}
	// Enrol removes the old tenant's report before it writes sync.json and writes the new tenant's after, so a report
	// goes only to the config that sync.json held both before and after the read: otherwise it may be either tenant's.
	if _, err := s.client(); err != nil {
		return "", err
	}
	if s.conn != read {
		s.Log.Info("sync.json changed while the round read the report, so the round starts again")
		return endConfig, nil
	}
	sum := sha256.Sum256(report.Payload)
	if now := time.Now(); sum != s.report || now.Sub(s.clearedAt) >= s.t.resend {
		s.report, s.sent, s.clearedAt = sum, map[string]bool{}, now
	}
	s.post(ctx, api, report, sum)
	a, ok := s.route(report)
	if !ok {
		return endNothing, nil
	}
	busy, err := s.inboxBusy()
	if err != nil {
		return "", err
	}
	if busy {
		return endBusy, nil
	}
	hold := s.holds(a.nonce)
	fctx, cancel := context.WithCancel(ctx)
	defer cancel()
	woken := cancelOnWake(w, hold, cancel)
	b := newBatch(s.side)
	b.after = s.resume(a)
	e, ferr := s.fetch(fctx, api, a, hold, b)
	wasWoken := woken()
	if h, ok := s.heldPolicy(); ok && ctx.Err() == nil {
		s.policy(ctx, api, b, h)
		s.pending(ctx, api, b, h)
	}
	n, err := s.deliver(ctx, b)
	s.settle(b, n, a.nonce)
	s.keepAfter(a, b, e == endCap && ferr == nil && err == nil)
	if err != nil {
		return "", err
	}
	if wasWoken {
		return endWoken, nil
	}
	if ferr != nil {
		return "", ferr
	}
	level := slog.LevelInfo
	if len(b.staged) == 0 {
		level = slog.LevelDebug
	}
	s.Log.Log(ctx, level, "round", "end", string(e), "files", len(b.staged), "bytes", b.bytes)
	return e, nil
}

// holds says whether a round's first Fetch call holds for news, which is only after a round that ended on a proof for
// the same nonce. The first call after a new report must not hold, so that its proof comes at once.
func (s *syncd) holds(nonce string) bool { return nonce != "" && nonce == s.proved }

func (s *syncd) inboxBusy() (bool, error) {
	drained, err := s.side.InboxDrained()
	if err != nil {
		return false, err
	}
	if !drained && !s.waiting {
		s.Log.Info("apply has not drained the last batch from the inbox, so sync waits before it fetches")
	}
	s.waiting = !drained
	return !drained, nil
}

// cancelOnWake calls cancel when the watch wakes, and returns the function that stops the wait and says whether it
// woke. Once that function has returned, only the loop takes from w.c.
func cancelOnWake(w *watch, hold bool, cancel func()) func() bool {
	if !hold {
		return func() bool { return false }
	}
	stop, woke := make(chan struct{}), make(chan bool, 1)
	go func() {
		select {
		case <-w.c:
			cancel()
			woke <- true
		case <-stop:
			woke <- false
		}
	}()
	return func() bool {
		close(stop)
		return <-woke
	}
}

// deliver waits out a marked apply run, at most t.applyWait, and then renames the round's staged files into the inbox in
// 1 burst, so that apply's path trigger sees all of them. A round cut short by the end of ctx discards what it staged.
func (s *syncd) deliver(ctx context.Context, b *batch) (int, error) {
	if len(b.staged) == 0 {
		return 0, nil
	}
	deadline := time.Now().Add(s.t.applyWait)
	for spool.ApplyRunning(s.Base, time.Now()) && time.Now().Before(deadline) {
		if !sleep(ctx, s.t.applyPoll) {
			break
		}
	}
	if ctx.Err() != nil {
		s.side.Discard(b.staged)
		return 0, ctx.Err()
	}
	return s.side.Deliver(b.staged)
}

// settle records what the first n staged files of b delivered: the entries, which fresh then skips, and the proof,
// after which the nonce counts as proved.
func (s *syncd) settle(b *batch, n int, nonce string) {
	for _, id := range b.order[:n] {
		if id != "" {
			s.sent[id] = true
		}
	}
	if b.proof > 0 && b.proof <= n {
		s.proved = nonce
	}
}
