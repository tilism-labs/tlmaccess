//go:build unix

package cmd

import (
	"bytes"
	"cmp"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/host/spool"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/wire"
	"github.com/tilism-labs/tlmaccess/internal/host/state"
	"github.com/tilism-labs/tlmaccess/internal/host/verify"
	"github.com/tilism-labs/tlmaccess/internal/hostanchor"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

var joinSID = bytes.Repeat([]byte{7}, wire.JoinSIDSize)

var joinFiles = [][2]string{
	{"inbox", spool.JoinHandleName}, {"inbox", spool.JoinAnswerName}, {"outbox", spool.JoinOfferName}, {"outbox", spool.JoinOutcomeName},
}

func (r *rig) pendingJoinOf() state.PendingJoin {
	a, err := hostanchor.Decode([]byte(anchor(r.t, testTenant)))
	must(r.t, err)
	policy := policydoc.Anchor{Keys: []string{keyLine(pubKey(r.t, "admin"))}, Threshold: 1, Version: 3, Hash: "sha256:" + strings.Repeat("a", 64)}
	return state.PendingJoin{Anchor: a, Policy: policy, Expires: r.now.Add(7 * 24 * time.Hour)}
}

func (r *rig) joining(p state.PendingJoin) *rig {
	t := r.t
	t.Helper()
	r.verifier = realVerifier(t)
	r.pipe = &fakePipeline{r: r}
	_, err := reportKey(r.paths.Etc, r.env("").Run)
	must(t, err)
	must(t, r.store().SetPendingJoin(t.Context(), p))
	sp := r.spool()
	defer sp.Close()
	must(t, sp.WriteJoinOffer(wire.JoinOffer{CoordinatorPin: testPin, CoordinatorURL: "https://coordinator.example.com", Offer: []byte(`{"v":1}`),
		SID: joinSID, YA: make([]byte, wire.JoinYSize)}))
	must(t, sp.WriteJoinOutcome(wire.JoinOutcome{SID: joinSID, TA: make([]byte, wire.JoinTagSize)}))
	handle, err := wire.EncodeJoinHandle(wire.JoinHandle{Expires: r.now.Unix(), Handle: "4F7K", SID: joinSID})
	must(t, err)
	r.write(r.path("inbox", spool.JoinHandleName), string(handle))
	return r
}

func (r *rig) store() *state.Store {
	s, err := state.Open(r.paths.State(), r.fake, r.verifier)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *rig) spool() *spool.Spool {
	l, err := r.env("").Layout()
	must(r.t, err)
	sp, err := spool.Open(r.paths.Base, l)
	if err != nil {
		r.t.Fatal(err)
	}
	return sp
}

func (r *rig) firstSignedBy(key string) *verify.Signed {
	t := r.t
	g := bundle.Grants{Tenant: testTenant, Server: testServer, Version: 1, Expires: 2_000_000_000, AdminKeys: bundle.NewList(keyLine(pubKey(t, key))),
		AdminThreshold: 1}
	_, raw, err := bundle.NewGrantsDraft(g)
	must(t, err)
	sig, err := sshsig.Sign(signer(t, key), bundle.NamespaceGrants, raw)
	must(t, err)
	return &verify.Signed{Raw: raw, Sigs: [][]byte{sig}}
}

func (r *rig) joinState() (pending, enrolled bool, files []string) {
	_, err := os.Stat(r.path("state", "join.json"))
	pending = err == nil
	_, err = os.Stat(r.path("state", "enrolment.json"))
	enrolled = err == nil
	for _, f := range joinFiles {
		if _, err := os.Stat(r.path(f[0], f[1])); err == nil {
			files = append(files, f[1])
		}
	}
	return pending, enrolled, files
}

func (r *rig) ended(sid []byte) *rig {
	b, err := wire.EncodeJoinAnswer(wire.JoinAnswer{Ended: true, SID: sid})
	must(r.t, err)
	r.write(r.path("inbox", spool.JoinAnswerName), string(b))
	return r
}

func (r *rig) besideEnrolment() *rig {
	r.verifier = realVerifier(r.t)
	p := r.pendingJoinOf()
	p.Anchor.AdminKeys, p.Policy.Keys = []ssh.PublicKey{pubKey(r.t, "other")}, []string{keyLine(pubKey(r.t, "other"))}
	return r.enrolled(testTenant).joining(p)
}

func TestARunAppliesNothingUnderAPendingJoinItRefuses(t *testing.T) {
	for _, c := range []struct {
		name         string
		setup        func(r *rig) *rig
		signer       string
		pendingStays bool
	}{
		{name: "an expired pending join", setup: func(r *rig) *rig {
			p := r.pendingJoinOf()
			p.Expires = r.now
			return r.joining(p)
		}},
		{name: "a time mark past the expiry with the clock before it", setup: func(r *rig) *rig {
			p := r.pendingJoinOf()
			r.joining(p)
			must(r.t, r.store().SetTimeMark(r.t.Context(), uint64(p.Expires.Unix()))) //nolint:gosec // G115: a test's time
			return r
		}},
		{name: "a pending join that sync reports cancelled", setup: func(r *rig) *rig { return r.joining(r.pendingJoinOf()).ended(joinSID) }},
		{name: "a cancel of another code", setup: func(r *rig) *rig {
			return r.joining(r.pendingJoinOf()).ended(bytes.Repeat([]byte{8}, wire.JoinSIDSize))
		}, signer: "other", pendingStays: true},
		{name: "an expired pending join with a staged first document", setup: func(r *rig) *rig {
			p := r.pendingJoinOf()
			p.Expires = r.now
			r.joining(p)
			s := r.firstSignedBy("admin")
			must(r.t, r.store().Stage(r.t.Context(), verify.Applying{Signed: *s, Doc: r.parsedBy("admin", *s), Generation: "apply-test"}))
			return r
		}, signer: "other", pendingStays: true},
		{name: "a pending join beside an enrolment", setup: (*rig).besideEnrolment, signer: "other"},
		{name: "a join's files beside an enrolment, with no pending join", setup: func(r *rig) *rig {
			r.besideEnrolment()
			must(r.t, r.store().DropPendingJoin(r.t.Context()))
			return r
		}, signer: "other"},
		{name: "a policy anchor that is not the anchor's", setup: func(r *rig) *rig {
			p := r.pendingJoinOf()
			p.Policy.Keys = []string{keyLine(pubKey(r.t, "other"))}
			return r.joining(p)
		}, pendingStays: true},
		{name: "a document under another anchor", setup: func(r *rig) *rig { return r.joining(r.pendingJoinOf()) }, signer: "other", pendingStays: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := c.setup(newRig(t))
			r.pipe.first = r.firstSignedBy(cmp.Or(c.signer, "admin"))
			r.run("", "run")
			if _, ok, err := r.store().Applied(t.Context()); err != nil || ok {
				t.Errorf("Applied after the run = %v, %v; want none", ok, err)
			}
			pending, _, files := r.joinState()
			if pending != c.pendingStays || (len(files) > 0) != c.pendingStays {
				t.Errorf("after the run, join.json there = %v and join files %v; want the pending join and its files there = %v (%s)",
					pending, files, c.pendingStays, r.errOut.String())
			}
		})
	}
}

func sameKey(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }

func TestAFirstDocumentUnderThePendingJoinEnrolsTheServer(t *testing.T) {
	rolledBack := func(r *rig) {
		r.verifier = realVerifier(r.t)
		r.enrolled(otherTenant)
		must(r.t, r.store().RollBack(r.t.Context()))
		r.mkdir(r.path("outbox", spool.RecordsDir), spool.OutboxMode)
		r.write(r.path("outbox", spool.RecordsDir, "2.json"), "a record copy of the old tenant")
	}
	for _, c := range []struct {
		name  string
		setup func(r *rig)
		cut   bool
	}{
		{"a host with no enrolment", func(*rig) {}, false},
		{"a host left with a no-coordinator marker", func(r *rig) {
			r.mkdir(r.path("etc"), 0o755)
			r.write(r.path("etc", "no-coordinator"), "")
		}, false},
		{"a rolled-back host with nothing applied, enrolled under another tenant", rolledBack, false},
		{"a rolled-back host whose first run was cut before it ended the rollback", rolledBack, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			c.setup(r)
			p := r.pendingJoinOf()
			r.joining(p)
			r.pipe.first = r.firstSignedBy("admin")
			if mark := r.path("state", "rolled-back.json"); c.cut {
				r.failRemove = mark
				if code := r.run("", "run"); code == 0 || !exists(mark) || exists(r.path("state", "enrolment.json")) {
					t.Fatalf("the cut run exited %d (%s), left the mark %v and the enrolment %v; want a failure with the mark and no enrolment",
						code, r.errOut.String(), exists(mark), exists(r.path("state", "enrolment.json")))
				}
				r.failRemove = ""
			}
			if code := r.run("", "run"); code != 0 {
				t.Fatalf("run exited %d: %s", code, r.errOut.String())
			}
			if r.pipe.verdict.Outcome != verify.Accepted {
				t.Fatalf("the first document's verdict = %+v; want accepted", r.pipe.verdict)
			}
			want := anchorFiles(t, anchor(t, testTenant))
			if got := [2]string{r.read(r.path("state", "enrolment.json")), r.read(r.path("etc", "sync.json"))}; got != want {
				t.Errorf("enrolment.json and sync.json = %q; want %q", got, want)
			}
			saved, ok, err := r.store().Follower().Load(t.Context())
			if err != nil || !ok || saved.Anchor.Hash != p.Policy.Hash || saved.Anchor.Version != p.Policy.Version {
				t.Errorf("the follower = %+v, %v, %v; want the pending join's policy anchor", saved.Anchor, ok, err)
			}
			if pending, _, files := r.joinState(); pending || len(files) > 0 {
				t.Errorf("after the commit, join.json there = %v and join files %v; want neither", pending, files)
			}
			if off, err := r.store().RolledBack(t.Context()); err != nil || off {
				t.Errorf("RolledBack after the commit = %v, %v; want false", off, err)
			}
			if exists(r.path("etc", "no-coordinator")) {
				t.Error("the commit left etc/no-coordinator, on which sync stops, though the join names a coordinator")
			}
			if copied, keys := r.read(r.path("outbox", spool.RecordsDir, "2.json")), r.keys().Keys; copied != "" || len(keys) > 0 {
				t.Errorf("after the commit, the old tenant's record copy is %q and %d delegate keys are held; want neither", copied, len(keys))
			}
		})
	}
}

func TestACommitThatACrashCutsFinishesOnTheNextRun(t *testing.T) {
	for _, c := range []struct {
		name                  string
		fault                 func(r *rig)
		pending, enrolled     bool
		followerAfterTheFault bool
	}{
		{"the follower's write", func(r *rig) { r.failWrite = r.path("state", "follower.json") }, true, false, false},
		{"the enrolment's write", func(r *rig) { r.failWrite = r.path("state", "enrolment.json") }, true, false, true},
		{"the pending join's removal", func(r *rig) { r.failRemove = r.path("state", "join.json") }, true, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			p := r.pendingJoinOf()
			r.joining(p)
			r.pipe.first = r.firstSignedBy("admin")
			c.fault(r)
			r.run("", "run")
			pending, enrolled, _ := r.joinState()
			_, anchored, err := r.store().Follower().Load(t.Context())
			must(t, err)
			if pending != c.pending || enrolled != c.enrolled || anchored != c.followerAfterTheFault {
				t.Fatalf("after the fault, join.json %v, enrolment.json %v, follower %v; want %v, %v, %v", pending, enrolled, anchored,
					c.pending, c.enrolled, c.followerAfterTheFault)
			}
			r.failWrite, r.failRemove, r.pipe.first, r.now = "", "", nil, p.Expires
			if code := r.run("", "run"); code != 0 {
				t.Fatalf("the next run exited %d: %s", code, r.errOut.String())
			}
			pending, enrolled, files := r.joinState()
			en, err := r.store().Enrolment(t.Context())
			if pending || !enrolled || len(files) > 0 || err != nil || en.Tenant != p.Anchor.Tenant || !slices.EqualFunc(en.AdminKeys, p.Anchor.AdminKeys, sameKey) {
				t.Errorf("after the next run, join.json %v, enrolment.json %v (%+v, %v), join files %v; want only the join's enrolment",
					pending, enrolled, en, err, files)
			}
			if saved, ok, err := r.store().Follower().Load(t.Context()); err != nil || !ok || saved.Anchor.Hash != p.Policy.Hash {
				t.Errorf("the follower after the next run = %+v, %v, %v; want the pending join's policy anchor", saved.Anchor, ok, err)
			}
		})
	}
}

func TestARunReadsItsPendingJoinAgainUnderThePipelinesLock(t *testing.T) {
	other, err := hostanchor.Decode([]byte(anchor(t, otherTenant)))
	must(t, err)
	enrolled := anchorFiles(t, anchor(t, otherTenant))
	for _, c := range []struct {
		name     string
		between  func(r *rig)
		crash    bool
		syncJSON string
	}{
		{"an enroll", func(r *rig) {
			sp := r.spool()
			defer sp.Close()
			must(r.t, sp.WriteSyncConfig(syncConfigOf(other)))
			must(r.t, r.store().SetEnrolment(r.t.Context(), state.EnrolmentOf(other)))
		}, false, enrolled[1]},
		{"a cancel, with a crash before the run's End", func(r *rig) { r.ended(joinSID) }, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.joining(r.pendingJoinOf())
			r.pipe.first, r.pipe.between, r.pipe.kill = r.firstSignedBy("admin"), func() { c.between(r) }, c.crash
			if c.crash {
				r.killedRun("run")
			} else {
				r.run("", "run")
			}
			if _, ok, err := r.store().Applied(t.Context()); err != nil || ok {
				t.Errorf("Applied after the run = %v, %v; want none", ok, err)
			}
			got, err := os.ReadFile(r.path("etc", "sync.json"))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
			if string(got) != c.syncJSON {
				t.Errorf("sync.json after the run = %q; want %q", got, c.syncJSON)
			}
			if pending, _, _ := r.joinState(); pending {
				t.Errorf("the pending join is there after the run; want it dropped (%s)", r.errOut.String())
			}
		})
	}
}

func TestAPendingJoinThatEndsTakesItsSyncConfig(t *testing.T) {
	r := newRig(t)
	p := r.pendingJoinOf()
	p.Expires = r.now
	r.joining(p)
	sp := r.spool()
	must(t, sp.WriteSyncConfig(syncConfigOf(p.Anchor)))
	sp.Close()
	r.run("", "run")
	if _, err := os.Stat(r.path("etc", "sync.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("sync.json after the join ended: %v; want none", err)
	}
}
