//go:build unix

package cmd

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/host/apply"
	"github.com/tilism-labs/tlmaccess/internal/host/hostspool"
	"github.com/tilism-labs/tlmaccess/internal/host/spool"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/pushanswer"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/wire"
	"github.com/tilism-labs/tlmaccess/internal/host/state"
	"github.com/tilism-labs/tlmaccess/internal/host/verify"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
)

type countingReader struct{ left, read int }

func (c *countingReader) Read(p []byte) (int, error) {
	if c.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), c.left)
	for i := range n {
		p[i] = 'a'
	}
	c.left -= n
	c.read += n
	return n, nil
}

type spyPipeline struct {
	*fakePipeline
	trigger *apply.Trigger
}

func (s spyPipeline) Run(ctx context.Context, t apply.Trigger, body func(context.Context) error) (apply.Report, error) {
	*s.trigger = t
	return s.fakePipeline.Run(ctx, t, body)
}

func (r *rig) receive(stdin io.Reader, args ...string) (code int, opened bool, trigger apply.Trigger) {
	r.out.Reset()
	r.errOut.Reset()
	e := r.env("")
	e.Stdin = stdin
	verifier := e.Verifier
	e.Verifier = func(ctx context.Context) (sigdoc.Verifier, func(), error) {
		opened = true
		return verifier(ctx)
	}
	if r.pipe != nil {
		e.Pipeline = func(_ context.Context, st *state.Store, _ sigdoc.Verifier) (Pipeline, error) {
			r.pipe.store = st
			return spyPipeline{r.pipe, &trigger}, nil
		}
	}
	return Main(r.t.Context(), append([]string{"receive"}, args...), e), opened, trigger
}

func push(t *testing.T, n int) string {
	t.Helper()
	raw, err := wire.Encode(wire.Envelope{Build: "owner-build", Kind: wire.KindGrants, Object: []byte("object"), Sigs: [][]byte{[]byte("sig")}})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Repeat(string(raw)+"\n", n)
}

func recordLine(t *testing.T) string {
	t.Helper()
	raw, err := wire.Encode(wire.Envelope{Build: "owner-build", Kind: wire.KindRevocation, Object: []byte("record"), Sigs: [][]byte{[]byte("sig")}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw) + "\n"
}

func proofLine(t *testing.T) string {
	t.Helper()
	raw, err := wire.Encode(wire.Envelope{Build: "owner-build", Kind: wire.KindSync, Object: []byte("proof"), Sigs: [][]byte{[]byte("sig")}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw) + "\n"
}

func TestReceiveRefusesAPushOverTheCapBeforeItOpensTheState(t *testing.T) {
	for _, c := range []struct {
		name  string
		stdin *countingReader
		args  []string
		code  int
		read  int
	}{
		{name: "a push over the byte cap", stdin: &countingReader{left: wire.MaxPush + 1000}, code: exitFail, read: wire.MaxPush + 1},
		{name: "an argument", stdin: &countingReader{left: 10}, args: []string{"extra"}, code: exitUsage, read: 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			code, opened, _ := r.receive(c.stdin, c.args...)
			if code != c.code || opened || r.out.Len() != 0 || c.stdin.read != c.read {
				t.Errorf("receive exited %d (%s), opened the state: %v, printed %q, read %d bytes; want %d, not opened, nothing printed and %d bytes read",
					code, r.errOut.String(), opened, r.out.String(), c.stdin.read, c.code, c.read)
			}
		})
	}
}

func TestReceiveAnswersWhatItsRunDidAndExitsOneUnlessEveryObjectLanded(t *testing.T) {
	good := push(t, 1)
	unclipped := slices.Repeat([]string{strings.Repeat(`"`, 3*hostreport.MaxRefusedText)}, wire.MaxFiles)
	clipped := slices.Repeat([]string{`"` + strings.Repeat(`\"`, hostreport.MaxRefusedText) + `"`}, wire.MaxFiles)
	for _, c := range []struct {
		name   string
		stdin  string
		rep    apply.Report
		err    error
		noPipe bool
		code   int
		answer string
	}{
		{name: "every object lands", stdin: good, rep: apply.Report{Pulled: hostspool.Pulled{Grants: hostspool.Tally{verify.Accepted: 1},
			Records: hostspool.Tally{verify.Replay: 1, verify.Stale: 2}}}, code: exitOK,
			answer: `{"applied":"","dangers":0,"grants":{"accepted":1},"records":{"replay":1,"stale":2},"refused":[],"unread":0,"v":1}`},
		{name: "a document is deferred", stdin: good, rep: apply.Report{Pulled: hostspool.Pulled{Grants: hostspool.Tally{verify.Deferred: 1}}}, code: exitFail,
			answer: `{"applied":"","dangers":0,"grants":{"deferred":1},"records":{},"refused":[],"unread":0,"v":1}`},
		{name: "a record could not be kept", stdin: good, rep: apply.Report{Pulled: hostspool.Pulled{Grants: hostspool.Tally{verify.Accepted: 1},
			Records: hostspool.Tally{hostspool.Failed: 1}}}, code: exitFail,
			answer: `{"applied":"","dangers":0,"grants":{"accepted":1},"records":{"failed":1},"refused":[],"unread":0,"v":1}`},
		{name: "a run that ended before its inbox step leaves every object failed", stdin: good + recordLine(t), err: errors.New("the prologue failed"), code: exitFail,
			answer: `{"applied":"","dangers":0,"grants":{"failed":1},"records":{"failed":1},"refused":[],"unread":0,"v":1}`},
		{name: "a document is refused and worded", stdin: good, rep: apply.Report{Dangers: []string{"a", "b"}, Pulled: hostspool.Pulled{
			Grants: hostspool.Tally{verify.Refused: 1}, Refusals: []string{"grants document sha256:ab: bad\x00 signature"}}}, code: exitFail,
			answer: `{"applied":"","dangers":2,"grants":{"refused":1},"records":{},"refused":["grants document sha256:ab: bad? signature"],"unread":0,"v":1}`},
		{name: "the largest run of refusals is clipped to a line under the cap", stdin: good, rep: apply.Report{Pulled: hostspool.Pulled{
			Grants: hostspool.Tally{verify.Refused: wire.MaxFiles}, Refusals: unclipped}}, code: exitFail,
			answer: `{"applied":"","dangers":0,"grants":{"refused":16},"records":{},"refused":[` + strings.Join(clipped, ",") + `],"unread":0,"v":1}`},
		{name: "a proof line is not read", stdin: good + proofLine(t), rep: apply.Report{Pulled: hostspool.Pulled{Grants: hostspool.Tally{verify.Accepted: 1}}},
			code: exitFail, answer: `{"applied":"","dangers":0,"grants":{"accepted":1},"records":{},"refused":["line 2 was not read: a push carries no sync proof"],` +
				`"unread":1,"v":1}`},
		{name: "the run fails after every object landed", stdin: good, rep: apply.Report{Pulled: hostspool.Pulled{Grants: hostspool.Tally{verify.Accepted: 1}}},
			err: errors.New("the render failed"), code: exitFail,
			answer: `{"applied":"","dangers":0,"grants":{"accepted":1},"records":{},"refused":[],"unread":0,"v":1}`},
		{name: "no run began", stdin: good, noPipe: true, code: exitFail},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			if !c.noPipe {
				r.pipe = &fakePipeline{r: r, rep: c.rep, err: c.err}
			}
			code, _, _ := r.receive(strings.NewReader(c.stdin))
			want := c.answer
			if want != "" {
				want += "\n"
			}
			if r.out.Len() > pushanswer.MaxAnswer {
				t.Errorf("receive printed %d bytes with its LF, over the %d that spec/push.md allows", r.out.Len(), pushanswer.MaxAnswer)
			}
			if code != c.code || r.out.String() != want {
				t.Errorf("receive exited %d (%s) printing %q; want %d printing %q", code, r.errOut.String(), r.out.String(), c.code, want)
			}
			if want != "" {
				if _, err := pushanswer.Decode([]byte(strings.TrimSuffix(r.out.String(), "\n"))); err != nil {
					t.Errorf("receive printed %q, which pushanswer.Decode refuses: %v", r.out.String(), err)
				}
			}
		})
	}
}

func TestReceiveWaitsBoundedForARunThatHoldsTheStateLock(t *testing.T) {
	for _, c := range []struct {
		name    string
		release time.Duration
		code    int
		note    string
	}{
		{"the run ends within the wait", 50 * time.Millisecond, exitOK, ""},
		{"the run outlasts the wait", time.Hour, exitFail, "receive waited 500ms for that run to end"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			r.pipe = &fakePipeline{r: r, locks: true, rep: apply.Report{Pulled: hostspool.Pulled{Grants: hostspool.Tally{verify.Accepted: 1}}}}
			r.receiveWait = 500 * time.Millisecond
			unlock, err := r.store().Lock(t.Context())
			must(t, err)
			released := time.AfterFunc(c.release, func() { must(t, unlock()) })
			defer func() {
				if released.Stop() {
					must(t, unlock())
				}
			}()
			code, _, _ := r.receive(strings.NewReader(push(t, 1)))
			if code != c.code || !strings.Contains(r.errOut.String(), c.note) || (c.note == "" && r.errOut.Len() > 0) {
				t.Errorf("receive exited %d with %q; want %d and %q", code, r.errOut.String(), c.code, c.note)
			}
		})
	}
}

func TestReceiveReleasesItsRecordCopiesOnlyAfterTheReportThatCoversThemIsSealed(t *testing.T) {
	for _, c := range []struct {
		name   string
		killed bool
		block  bool
		rolled bool
		want   []string
		sealed bool
	}{
		{name: "a run that seals its report", want: []string{"1.json"}, sealed: true},
		{name: "a run that dies after the copy, and the next run's report", killed: true, want: []string{"1.json"}, sealed: true},
		{name: "a report that cannot be written", block: true, want: []string{"1.pending"}},
		{name: "a rolled-back host, which writes no report", rolled: true, want: []string{"1.pending"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).withApplied()
			before, err := r.applied()
			must(t, err)
			switch {
			case c.block:
				must(t, os.Remove(r.path("outbox", spool.AppliedName)))
				r.mkdir(r.path("outbox", spool.AppliedName), spool.OutboxMode)
			case c.rolled:
				r.write(r.path("state", "rolled-back.json"), "{}")
			}
			r.pipe = &fakePipeline{r: r, copies: 1, kill: c.killed}
			if c.killed {
				r.killed(func() { r.receive(strings.NewReader(push(t, 1))) })
				if got := r.recordNames(); !slices.Equal(got, []string{"1.pending"}) {
					t.Fatalf("after the run that died the records directory holds %v, want its copy pending", got)
				}
				r.pipe.kill, r.pipe.copies = false, 0
			}
			r.receive(strings.NewReader(push(t, 1)))
			if got := r.recordNames(); !slices.Equal(got, c.want) {
				t.Errorf("the records directory holds %v, want %v", got, c.want)
			}
			if after, err := r.applied(); c.sealed != (err == nil && after.Nonce != before.Nonce) {
				t.Errorf("the report has nonce %q after the run and %q before (%v); want a new one: %v", after.Nonce, before.Nonce, err, c.sealed)
			}
		})
	}
}

func (r *rig) recordNames() []string {
	r.t.Helper()
	ents, err := os.ReadDir(r.path("outbox", spool.RecordsDir))
	must(r.t, err)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

func TestReceiveHandsThePipelineThePushAndReadsNoSyncConfig(t *testing.T) {
	r := newRig(t).enrolled(testTenant)
	r.pipe = &fakePipeline{r: r, rep: apply.Report{Pulled: hostspool.Pulled{Grants: hostspool.Tally{verify.Accepted: 2}}}}
	if err := os.Remove(r.path(spool.SyncConfigName)); err != nil {
		t.Fatal(err)
	}
	code, _, trigger := r.receive(strings.NewReader(push(t, 2)))
	in := trigger.Inbox
	if code != exitOK || in == nil || in.Pushed == nil || len(in.Pushed.Items) != 2 || in.Sync != (spool.SyncConfig{}) {
		t.Errorf("receive exited %d (%s) with the inbox %+v; want 0 and 2 pushed objects with no sync config", code, r.errOut.String(), in)
	}
}
