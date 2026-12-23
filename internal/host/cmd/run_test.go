//go:build unix

package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/host/apply"
	"github.com/tilism-labs/tlmaccess/internal/host/hostspool"
	"github.com/tilism-labs/tlmaccess/internal/host/report"
	"github.com/tilism-labs/tlmaccess/internal/host/spool"
	"github.com/tilism-labs/tlmaccess/internal/host/state"
	"github.com/tilism-labs/tlmaccess/internal/host/verify"
	"github.com/tilism-labs/tlmaccess/internal/hostanswer"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
)

type fakePipeline struct {
	r        *rig
	store    *state.Store
	rep      apply.Report
	err      error
	kill     bool
	confirm  apply.Confirmation
	reverted []string
	marked   []string
	inside   string
	seen     *hostreport.AppliedReport
	hold     chan struct{}
	copies   int
	first    *verify.Signed
	verdict  verify.Verdict
	between  func()
	// locks makes Run take the state lock first, as the real pipeline does.
	locks bool
}

var errKilledRun = errors.New("the run was killed")

func (f *fakePipeline) Run(ctx context.Context, t apply.Trigger, body func(context.Context) error) (apply.Report, error) {
	if f.locks {
		unlock, err := f.store.Lock(ctx)
		if err != nil {
			return apply.Report{}, err
		}
		defer func() { must(f.r.t, unlock()) }()
	}
	f.seen = nil
	if t.Last != nil {
		if last, had, err := t.Last(); had && err == nil {
			f.seen = &last
		}
	}
	if t.RollBack {
		must(f.r.t, f.store.RollBack(ctx))
	}
	if f.between != nil {
		f.between()
	}
	if t.Begin != nil {
		t.Begin(ctx)
	}
	var pullErr error
	if t.Inbox != nil && t.Inbox.Pushed == nil {
		sp := f.r.spool()
		pullErr = sp.WriteSyncConfig(t.Inbox.Sync)
		sp.Close()
	}
	for range f.copies {
		must(f.r.t, t.Inbox.From.QueueRecord(ctx, verify.Signed{Raw: []byte("a record"), Sigs: [][]byte{[]byte("sig")}}))
	}
	var checkErr error
	if f.first != nil {
		v, err := verify.New(f.r.verifier, f.store, nil).Grants(ctx, f.first.Raw, f.first.Sigs, f.r.now)
		if f.verdict, checkErr = v.Verdict, err; err == nil && v.Outcome == verify.Accepted {
			must(f.r.t, f.store.RecordApplied(ctx, *f.first, v.Doc, v.Step))
		}
	}
	if t.Revert {
		f.rep.Refused = append(f.rep.Refused, f.marked...)
	}
	if f.kill {
		panic(errKilledRun)
	}
	if f.hold != nil {
		<-f.hold
	}
	f.inside = f.r.read(f.r.path(spool.StatusName))
	var err error
	if body != nil {
		err = body(ctx)
	}
	return f.rep, errors.Join(pullErr, checkErr, err, f.err, t.End(ctx, f.rep))
}

func (f *fakePipeline) Confirm(context.Context) (apply.Confirmation, error) { return f.confirm, nil }

func (f *fakePipeline) Revert(context.Context) ([]string, error) {
	f.rep.Refused = append(f.rep.Refused, f.reverted...)
	return f.reverted, nil
}

func statusOf(t *testing.T, st spool.Status) string {
	t.Helper()
	b, err := canon.Encode(&st)
	must(t, err)
	return string(b)
}

func (r *rig) killedRun(args ...string) {
	r.t.Helper()
	r.killed(func() { r.run("", args...) })
}

func (r *rig) killed(run func()) {
	r.t.Helper()
	defer func() {
		switch v := recover(); {
		case v == nil:
			r.t.Fatal("the run was not killed")
		case v != errKilledRun: //nolint:errorlint // the panic value itself, which is never wrapped
			panic(v)
		}
	}()
	run()
}

func TestARunMarksStatusJSONWhileItRunsAndAOneShotNever(t *testing.T) {
	begun, ended := spool.Status{Running: true, Started: testNow.Unix()}, spool.Status{Started: testNow.Unix()}
	for _, c := range []struct {
		name               string
		do                 func(r *rig)
		inside, statusJSON string
	}{
		{"a run marks status.json while it runs", func(r *rig) {
			if code := r.run("", "run"); code != 0 {
				r.t.Fatalf("run exited %d: %s", code, r.errOut.String())
			}
		}, statusOf(t, begun), statusOf(t, ended)},
		{"a run killed after its mark leaves it running", func(r *rig) {
			r.pipe.kill = true
			r.killedRun("run")
			if !spool.ApplyRunning(r.paths.Base, testNow.Add(time.Minute)) || spool.ApplyRunning(r.paths.Base, testNow.Add(spool.RunStale)) {
				r.t.Error("sync does not wait out the killed run's mark until it is stale")
			}
		}, "", statusOf(t, begun)},
		{"the run after a killed one replaces its mark", func(r *rig) {
			r.pipe.kill = true
			r.killedRun("run")
			r.pipe.kill, r.now = false, testNow.Add(time.Minute)
			if code := r.run("", "run"); code != 0 {
				r.t.Fatalf("run exited %d: %s", code, r.errOut.String())
			}
		}, statusOf(t, spool.Status{Running: true, Started: testNow.Add(time.Minute).Unix()}), statusOf(t, spool.Status{Started: testNow.Add(time.Minute).Unix()})},
		{"a one-shot leaves status.json as the run left it", func(r *rig) {
			r.write(r.path(spool.StatusName), statusOf(r.t, ended))
			if code := r.run("", "confirm"); code != 0 {
				r.t.Fatalf("confirm exited %d: %s", code, r.errOut.String())
			}
		}, statusOf(t, ended), statusOf(t, ended)},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			r.pipe = &fakePipeline{r: r}
			c.do(r)
			if r.pipe.inside != c.inside || r.read(r.path(spool.StatusName)) != c.statusJSON {
				t.Errorf("status.json was %q inside the run and is %q after it; want %q and %q", r.pipe.inside,
					r.read(r.path(spool.StatusName)), c.inside, c.statusJSON)
			}
		})
	}
}

func TestARunOnAnUnenrolledHostIsSkipped(t *testing.T) {
	r := newRig(t)
	r.write(r.path("inbox", "grants-1"), "a file from sync")
	if code := r.run("", "run"); code != 0 || r.out.String() != `{"skipped":"not_enrolled","v":1}`+"\n" {
		t.Errorf("run exited %d printing %q (%s); want 0 and the skip", code, r.out.String(), r.errOut.String())
	}
	if r.read(r.path("inbox", "grants-1")) == "" || r.read(r.path(spool.StatusName)) != "" {
		t.Error("the skipped run took the inbox's file or marked status.json")
	}
}

func TestARunWritesTheAppliedReportOnlyWhenItIsDue(t *testing.T) {
	for _, c := range []struct {
		name   string
		age    time.Duration
		rep    apply.Report
		rolled bool
		due    bool
	}{
		{"a report reportEvery old is due", reportEvery * time.Second, apply.Report{}, false, true},
		{"a younger report over a run that changed nothing is not", reportEvery*time.Second - time.Second, apply.Report{}, false, false},
		{"a run that refused a document makes it due", time.Second, apply.Report{Rejected: &report.Rejected{Hash: "sha256:" + strings.Repeat("ab", 32), Why: errors.New("no")}}, false, true},
		{"a run that reverted a document makes it due", time.Second, apply.Report{Refused: []string{"sha256:" + strings.Repeat("cd", 32)}}, false, true},
		{"a run that kept a record that it could not render makes it due", time.Second, apply.Report{Kept: 1, Pulled: hostspool.Pulled{Records: hostspool.Tally{hostspool.Failed: 1}}}, false, true},
		{"a rolled-back host writes none", time.Hour, apply.Report{}, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).withApplied()
			before, err := r.applied()
			must(t, err)
			if c.rolled {
				r.write(r.path("state", "rolled-back.json"), "{}")
			}
			r.pipe, r.now = &fakePipeline{r: r, rep: c.rep}, time.Unix(int64(before.TS), 0).Add(c.age) //nolint:gosec // G115: a test's ts
			if code := r.run("", "run"); code != 0 {
				t.Fatalf("run exited %d: %s", code, r.errOut.String())
			}
			after, err := r.applied()
			if err != nil || (after.Nonce != before.Nonce) != c.due {
				t.Errorf("the report has nonce %q after the run and %q before (%v); want a new one %v", after.Nonce, before.Nonce, err, c.due)
			}
		})
	}
}

func TestTheOneShotsAnswerWhatTheirRunDid(t *testing.T) {
	for _, c := range []struct {
		name   string
		pipe   fakePipeline
		verb   string
		answer string
		report bool
	}{
		{"confirm lists every document of the window", fakePipeline{confirm: apply.Confirmation{Documents: []string{"sha256:a", "sha256:b"}, Applied: "sha256:c"}},
			"confirm", `{"applied":"sha256:c","confirmed":["sha256:a","sha256:b"],"v":1}`, true},
		{"confirm lists what its run reverted first", fakePipeline{rep: apply.Report{Refused: []string{"sha256:a"}}},
			"confirm", `{"reverted":["sha256:a"],"v":1}`, true},
		{"revert lists what it undid", fakePipeline{reverted: []string{"sha256:a"}}, "revert", `{"reverted":["sha256:a"],"v":1}`, true},
		{"revert marks its change for the prologue, and lists what the prologue undid", fakePipeline{marked: []string{"sha256:a"}}, "revert",
			`{"reverted":["sha256:a"],"v":1}`, true},
		{"revert with nothing waiting says so", fakePipeline{}, "revert", `{"v":1}`, true},
		{"rollback marks the host, and writes no report", fakePipeline{}, "rollback", `{"rolled_back":true,"v":1}`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			before, err := r.applied()
			must(t, err)
			r.pipe, c.pipe.r = &c.pipe, r
			r.now = testNow.Add(time.Second)
			if code := r.run("", c.verb); code != 0 || r.out.String() != c.answer+"\n" {
				t.Errorf("%s exited %d printing %q (%s); want 0 and %s", c.verb, code, r.out.String(), r.errOut.String(), c.answer)
			}
			if after, err := r.applied(); err != nil || (after.Nonce != before.Nonce) != c.report {
				t.Errorf("the report has nonce %q after %s and %q before (%v); want a new one %v", after.Nonce, c.verb, before.Nonce, err, c.report)
			}
		})
	}
	r := newRig(t)
	r.pipe = &fakePipeline{r: r}
	if code := r.run("", "confirm"); code != exitFail || !strings.Contains(r.errOut.String(), "not enrolled") {
		t.Errorf("confirm on an unenrolled host exited %d with %q; want 1 and not enrolled", code, r.errOut.String())
	}
}

func TestARollbackAnswersRolledBackOnlyOnceItLanded(t *testing.T) {
	failed := errors.New("the sessions were not read")
	for _, c := range []struct {
		name   string
		rep    apply.Report
		code   int
		answer string
		warns  bool
	}{
		{"a rollback that landed before a later step failed", apply.Report{RolledBack: true}, 0, `{"rolled_back":true,"v":1}` + "\n", true},
		{"a rollback whose run failed before it landed", apply.Report{}, exitFail, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			r.pipe = &fakePipeline{r: r, rep: c.rep, err: failed}
			code := r.run("", "rollback")
			if code != c.code || r.out.String() != c.answer || !strings.Contains(r.errOut.String(), failed.Error()) ||
				strings.Contains(r.errOut.String(), "may still be running") != c.warns {
				t.Errorf("rollback exited %d printing %q (%s); want %d, %q, the failure, and a warning that sessions may still run: %v",
					code, r.out.String(), r.errOut.String(), c.code, c.answer, c.warns)
			}
		})
	}
}

func TestARolledBackStatusNamesTheDropInsUntilARunTookThemBack(t *testing.T) {
	const left = "sudoers drop-ins of Tilism Access's accounts may still be in place"
	for _, c := range []struct {
		name, mark string
		says       bool
	}{
		{"a done rollback whose takeaway has not worked", `{}`, true},
		{"a done rollback whose accounts a run took back", `{"access_taken":true}`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			r.pipe = &fakePipeline{r: r, rep: apply.Report{}}
			if code := r.run("", "rollback"); code != 0 {
				t.Fatalf("rollback exited %d (%s)", code, r.errOut.String())
			}
			r.write(r.path("state", "rolled-back.json"), c.mark)
			if code := r.run("", "status"); code != 0 || strings.Contains(r.errOut.String(), hostanswer.DangerNote+"this server's "+left) != c.says {
				t.Errorf("status exited %d with %q; want 0, and the drop-ins named: %v", code, r.errOut.String(), c.says)
			}
		})
	}
}

func TestARollbackWhoseReloadWaitsIsPendingAndFails(t *testing.T) {
	for _, c := range []struct {
		name, mark, named string
	}{
		{"a reload that has not landed", "", ""},
		{"a foreign file at the drop-in path", `{"pending":true,"foreign":"/etc/ssh/sshd_config.d/tlmaccess.conf"}`, "/etc/ssh/sshd_config.d/tlmaccess.conf"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			r.pipe = &fakePipeline{r: r, rep: apply.Report{RollBackPending: true}}
			if code := r.run("", "rollback"); code != exitFail || r.out.String() != `{"pending":true,"rolled_back":false,"v":1}`+"\n" {
				t.Errorf("rollback exited %d printing %q (%s); want 1 and the rollback pending", code, r.out.String(), r.errOut.String())
			}
			if c.mark != "" {
				r.write(r.path("state", "rolled-back.json"), c.mark)
			}
			if code := r.run("", "status"); code != 0 || !strings.Contains(r.errOut.String(), hostanswer.DangerNote+"this server's rollback is pending") ||
				!strings.Contains(r.errOut.String(), c.named) {
				t.Errorf("status exited %d with %q; want 0 and a danger line (%q) for the rollback pending, naming %q", code, r.errOut.String(), hostanswer.DangerNote, c.named)
			}
		})
	}
}
