//go:build unix

package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/host/delegatekey"
	"github.com/tilism-labs/tlmaccess/internal/host/report"
	"github.com/tilism-labs/tlmaccess/internal/host/spool"
	"github.com/tilism-labs/tlmaccess/internal/host/state"
	"github.com/tilism-labs/tlmaccess/internal/hostanchor"
	"github.com/tilism-labs/tlmaccess/internal/tpmkey"
	"github.com/tilism-labs/tlmaccess/internal/tpmkey/tpmtest"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const (
	delegateKeysFile = "delegate-keys.json"
	followerFile     = "follower.json"
	policyMarkerFile = "policy-marker.json"
	signedFile       = "delegate-signed.json"
	markFile         = "mark.json"
)

func ecdsaLine(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return keyLine(pub)
}

func (r *rig) answered() (hostanchor.Enrolled, error) {
	return hostanchor.DecodeEnrolled(bytes.TrimSuffix(r.out.Bytes(), []byte("\n")))
}

func TestEnrollRecordsTheAnchorPointsSyncAndPrintsBothHostKeys(t *testing.T) {
	r := newRig(t)
	r.sudoUser, r.judged = "alice", EnrolFacts{RootLogin: hostanchor.RootAccount, InstallUser: "alice", KRLListing: true}
	if code := r.run(anchor(t, testTenant), "enroll"); code != 0 {
		t.Fatalf("enroll exited %d: %s", code, r.errOut.String())
	}
	got, err := r.answered()
	if err != nil {
		t.Fatalf("enroll printed %q: %v", r.out.String(), err)
	}
	key, err := loadReportKey(r.paths.Etc)
	if err != nil {
		t.Fatal(err)
	}
	if keyLine(got.HostPub) != keyLine(pubKey(t, "sshd")) || keyLine(got.ReportPub) != keyLine(key.PublicKey()) {
		t.Errorf("enroll printed host_pub %s and report_pub %s; want sshd's host key and the report key in etc", keyLine(got.HostPub), keyLine(got.ReportPub))
	}
	if r.judgedFor != "alice" || got.RootLogin != hostanchor.RootAccount || got.InstallUser != "alice" || !got.KRLListing {
		t.Errorf("enroll printed %+v after a judgement for %q; want the judgement of the host for the sudo user alice", got, r.judgedFor)
	}
	if !strings.Contains(r.read(r.path("etc", "sync.json")), `"tenant":"`+testTenant+`"`) || r.read(r.path("state", "enrolment.json")) == "" {
		t.Errorf("sync.json is %q and enrolment.json %q; want both written for the anchor", r.read(r.path("etc", "sync.json")), r.read(r.path("state", "enrolment.json")))
	}
	if rep, err := r.applied(); err != nil || rep.Host != testServer || rep.Hash != "" || rep.RolledBack {
		t.Errorf("the first applied report is %+v, %v; want one for %s with nothing applied, signed by the report key", rep, err, testServer)
	}
}

func newVersion(a *hostanchor.Anchor) { a.Version = 7 }

func TestEnrollRefusesBeforeItWritesAnything(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(r *rig)
		again bool
		stdin func(t *testing.T) string
		why   string
	}{
		{"a host that is enrolled already, without --again", func(r *rig) { r.enrolled(testTenant) }, false,
			func(t *testing.T) string { return anchor(t, otherTenant) }, "enrolled already"},
		{"--again with another tenant", func(r *rig) { r.enrolled(testTenant) }, true,
			func(t *testing.T) string { return anchor(t, otherTenant) }, "another tenant or server"},
		{"--again with another server", func(r *rig) { r.enrolled(testTenant) }, true,
			func(t *testing.T) string { return anchorWith(t, func(a *hostanchor.Anchor) { a.Server = "web2" }) }, "another tenant or server"},
		{"--again with another anchor on a host that has applied a document", func(r *rig) { r.withApplied() }, true,
			func(t *testing.T) string { return anchorWith(t, newVersion) }, "needs the recovery path"},
		{"--again with no coordinator on a host that has applied a document under one", func(r *rig) { r.withApplied() }, true,
			func(t *testing.T) string {
				return anchorWith(t, func(a *hostanchor.Anchor) { a.NoCoordinator, a.Coordinator = true, nil })
			}, "needs the recovery path"},
		{"--again with no coordinator under another tenant and the same admin keys", func(r *rig) { r.enrolled(testTenant) }, true,
			func(t *testing.T) string {
				return anchorWith(t, func(a *hostanchor.Anchor) { a.NoCoordinator, a.Coordinator, a.Tenant = true, nil, otherTenant })
			}, "another tenant or server"},
		{"an anchor whose coordinator is local.invalid", func(*rig) {}, false,
			func(t *testing.T) string {
				text := anchor(t, testTenant)
				url := regexp.MustCompile(`"coordinator_url":"[^"]*"`)
				if !url.MatchString(text) {
					t.Fatal("the test anchor names no coordinator_url")
				}
				return url.ReplaceAllString(text, `"coordinator_url":"`+svc.LocalURL+`"`)
			}, "local.invalid"},
		{"a first enrol of a host that has applied a document", func(r *rig) { _ = os.Remove(r.withApplied().path("state", "enrolment.json")) }, false,
			func(t *testing.T) string { return anchor(t, testTenant) }, "needs the recovery path"},
		{"the old tenant's reports that cannot be removed, which leave the host unenrolled and with no report key", func(r *rig) {
			_ = os.Remove(r.enrolled(otherTenant).path("state", "enrolment.json"))
			_ = os.Remove(r.paths.Etc + "/" + reportKeyName)
			r.mkdir(r.path("sync", spool.PostedLoginsName), 0o700)
		}, false, func(t *testing.T) string { return anchor(t, testTenant) }, spool.PostedLoginsName},
		{"a sync.json that cannot be written, which leaves the host unenrolled", func(r *rig) { r.mkdir(r.path("etc"), 0o700) }, false,
			func(t *testing.T) string { return anchor(t, testTenant) }, "spool directory not as installed"},
		{"a host rolled back after it applied a document", func(r *rig) { r.withApplied().write(r.path("state", "rolled-back.json"), "{}") }, true,
			func(t *testing.T) string { return anchor(t, testTenant) }, "rolled back after a grants document applied or was staged"},
		{"a host rolled back while a first document was staged", func(r *rig) { r.withStaged().write(r.path("state", "rolled-back.json"), "{}") }, false,
			func(t *testing.T) string { return anchor(t, otherTenant) }, "rolled back after a grants document applied or was staged"},
		{"a host whose sshd has no ed25519 host key", func(r *rig) { _ = os.Remove(r.hostPub) }, false,
			func(t *testing.T) string { return anchor(t, testTenant) }, "no ed25519 host key"},
		{"a host whose sshd host key file holds another type", func(r *rig) { r.write(r.hostPub, ecdsaLine(r.t)+"\n") }, false,
			func(t *testing.T) string { return anchor(t, testTenant) }, "no ed25519 host key"},
		{"an anchor that does not decode", func(*rig) {}, false, func(*testing.T) string { return `{"v":1}` }, "not an enrolment anchor"},
		{"a host that could not judge how root logs in", func(r *rig) { r.judgedErr = errors.New("sshd -T failed") }, false,
			func(t *testing.T) string { return anchor(t, testTenant) }, "sshd -T failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			c.setup(r)
			args := []string{"enroll"}
			if c.again {
				args = append(args, "--again")
			}
			before := [3]string{r.read(r.path("state", "enrolment.json")), r.read(r.path("etc", "sync.json")), r.read(r.paths.Etc + "/" + reportKeyName)}
			if code := r.run(c.stdin(t), args...); code != exitFail || !strings.Contains(r.errOut.String(), c.why) {
				t.Errorf("enroll exited %d with %q; want 1 and %q", code, r.errOut.String(), c.why)
			}
			after := [3]string{r.read(r.path("state", "enrolment.json")), r.read(r.path("etc", "sync.json")), r.read(r.paths.Etc + "/" + reportKeyName)}
			if before != after {
				t.Errorf("the refused enrol changed the enrolment, sync.json or the report key")
			}
		})
	}
}

func TestEnrollAgainTakesAnAnchorThatTakesEffect(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(r *rig)
		stdin func(t *testing.T) string
	}{
		{"the same enrolment with another coordinator on a host that has applied a document", func(r *rig) { r.withApplied() },
			func(t *testing.T) string { return anchorWith(t, otherCoordinator(t)) }},
		{"another anchor on a host with nothing applied", func(r *rig) { r.enrolled(testTenant) },
			func(t *testing.T) string { return anchorWith(t, newVersion) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			c.setup(r)
			stdin := c.stdin(t)
			code := r.run(stdin, "enroll", "--again")
			if _, err := r.answered(); code != 0 || err != nil {
				t.Fatalf("enroll --again exited %d printing %q: %s", code, r.out.String(), r.errOut.String())
			}
			if have := [2]string{r.read(r.path("state", "enrolment.json")), r.read(r.path("etc", "sync.json"))}; have != anchorFiles(t, stdin) {
				t.Errorf("enrolment.json and sync.json are %q; want both written for the anchor", have)
			}
		})
	}
}

func TestARolledBackHostWithNothingAppliedEnrolsAfresh(t *testing.T) {
	withdrawn := "sha256:" + strings.Repeat("ef", 32)
	for _, c := range []struct {
		name string
		cut  bool
	}{
		{"an enrol writes the enrolment and then ends the rollback", false},
		{"an enrol cut between the 2 writes leaves the host rolled back until enroll runs again", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			store, err := state.Open(r.paths.State(), r.fake, r.verifier)
			must(t, err)
			must(t, store.Withdraw(t.Context(), withdrawn))
			mark := r.path("state", "rolled-back.json")
			r.write(mark, "{}")
			stdin := anchor(t, otherTenant)
			if c.cut {
				r.failRemove = mark
				code := r.run(stdin, "enroll")
				if have := r.read(r.path("state", "enrolment.json")); code != exitFail || r.read(mark) == "" || have != anchorFiles(t, stdin)[0] {
					t.Fatalf("the cut enrol exited %d (%s), left the mark %q and the enrolment %q; want 1, the mark and the new enrolment",
						code, r.errOut.String(), r.read(mark), have)
				}
				r.failRemove = ""
			}
			if code := r.run(stdin, "enroll"); code != 0 {
				t.Fatalf("enroll exited %d: %s", code, r.errOut.String())
			}
			replaced, err := store.Replaced(t.Context())
			if have := r.read(r.path("state", "enrolment.json")); r.read(mark) != "" || have != anchorFiles(t, stdin)[0] || err != nil || !slices.Contains(replaced, withdrawn) {
				t.Errorf("mark %q, enrolment %q, replaced %v (%v); want no mark, the anchor's enrolment and %s still refused", r.read(mark), have, replaced, err, withdrawn)
			}
		})
	}
}

func TestEnrolForgetsWhatTheOldTenantWasNotSentOnlyWhenTheTenantChanges(t *testing.T) {
	staged := spool.PolicyPrefix + "00112233445566778899aabbccddeeff"
	for _, c := range []struct {
		name     string
		tenant   string
		args     []string
		unreadSC bool
		kept     bool
	}{
		{"--again with the same tenant keeps them", testTenant, []string{"enroll", "--again"}, false, true},
		{"--again over a sync.json that cannot be read keeps them", testTenant, []string{"enroll", "--again"}, true, true},
		{"a first enrol under another tenant forgets them", otherTenant, []string{"enroll"}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			if !c.kept {
				_ = os.Remove(r.path("state", "enrolment.json"))
			}
			if c.unreadSC {
				r.write(r.path("etc", "sync.json"), "not json")
			}
			r.mkdir(r.path("outbox", spool.LoginsDir), spool.OutboxMode)
			r.write(r.path("outbox", spool.LoginsDir, "4.json"), "a login report")
			r.write(r.path("sync", spool.PostedLoginsName), "3")
			r.mkdir(r.path("outbox", spool.RecordsDir), spool.OutboxMode)
			r.write(r.path("outbox", spool.RecordsDir, "2.json"), "a record copy")
			r.write(r.path("sync", spool.PostedRecordsName), "1")
			r.write(r.path("state", followerFile), "the policy record of the old tenant")
			r.write(r.path("state", policyMarkerFile), "the policy marker of the old tenant")
			r.write(r.path("state", signedFile), "the signed-request journal of the old tenant")
			before := report.Mark{Time: 1_900_000_200, LastVerifiedSync: 1_900_000_100, FirstSyncApply: 1_900_000_050}
			markBytes, err := report.EncodeMark(before)
			if err != nil {
				t.Fatal(err)
			}
			r.write(r.path("state", markFile), string(markBytes))
			oldLogins := report.LoginState{Cursor: report.Cursor{Inode: 1}, Seq: 5, LastTS: 1_900_000_100}
			loginBytes, err := report.EncodeLoginState(oldLogins)
			must(t, err)
			r.write(r.path("state", "logins.json"), string(loginBytes))
			r.write(r.path("outbox", spool.PolicyName), "the policy.json of the old tenant")
			r.write(r.path("inbox", staged), "a policy file that sync staged for the old tenant")
			if code := r.run(anchor(t, c.tenant), c.args...); code != 0 {
				t.Fatalf("%v exited %d: %s", c.args, code, r.errOut.String())
			}
			left := 0
			for _, p := range []string{r.path("outbox", spool.LoginsDir, "4.json"), r.path("sync", spool.PostedLoginsName),
				r.path("outbox", spool.RecordsDir, "2.json"), r.path("sync", spool.PostedRecordsName)} {
				if r.read(p) != "" {
					left++
				}
			}
			noted := strings.Contains(r.errOut.String(), "removed 2 login and claim reports and record copies")
			if want := map[bool]int{true: 4, false: 0}[c.kept]; left != want || noted == c.kept {
				t.Errorf("%d of the unposted files and cursors are there, and the removal noted: %v; want %d and %v", left, noted, want, !c.kept)
			}
			if !strings.Contains(r.read(r.path("etc", "sync.json")), `"tenant":"`+c.tenant+`"`) {
				t.Errorf("sync.json is %q, want tenant %s", r.read(r.path("etc", "sync.json")), c.tenant)
			}
			for _, p := range []string{r.path("state", followerFile), r.path("state", policyMarkerFile), r.path("state", signedFile),
				r.path("outbox", spool.PolicyName), r.path("inbox", staged)} {
				if kept := r.read(p) != ""; kept != c.kept {
					t.Errorf("the old tenant's %s is still there: %v; want %v", filepath.Base(p), kept, c.kept)
				}
			}
			want := before
			if !c.kept {
				want = report.Mark{Time: before.Time}
			}
			if got, err := report.DecodeMark([]byte(r.read(r.path("state", markFile)))); err != nil || got != want {
				t.Errorf("mark.json = %+v (%v); want %+v", got, err, want)
			}
			wantSeq := map[bool]uint64{true: oldLogins.Seq, false: 0}[c.kept]
			if got, err := report.DecodeLoginState([]byte(r.read(r.path("state", "logins.json")))); err != nil || got.Seq != wantSeq || (got.LastTS == 0) == c.kept {
				t.Errorf("logins.json = %+v (%v); want seq %d, and the old ts kept: %v", got, err, wantSeq, c.kept)
			}
		})
	}
}

func TestTheReportKeyIsRefusedWhenOthersMayReadIt(t *testing.T) {
	r := newRig(t).enrolled(testTenant)
	if err := os.Chmod(r.paths.Etc+"/"+reportKeyName, 0o644); err != nil { //nolint:gosec // G302: the mode under test is one that others may read
		t.Fatal(err)
	}
	if _, err := loadReportKey(r.paths.Etc); err == nil {
		t.Error("a report key that others may read was loaded")
	}
}

func (r *rig) keys() delegatekey.Set {
	r.t.Helper()
	raw := r.read(r.path("state", delegateKeysFile))
	if raw == "" {
		return delegatekey.Set{}
	}
	s, err := delegatekey.Decode([]byte(raw))
	must(r.t, err)
	return s
}

func (r *rig) setKeys(s delegatekey.Set) {
	r.t.Helper()
	b, err := delegatekey.Encode(s)
	must(r.t, err)
	r.write(r.path("state", delegateKeysFile), string(b))
}

func strangerKeys(t *testing.T) delegatekey.Set {
	t.Helper()
	s, _, _, err := delegatekey.Ensure(t.Context(), tpmtest.New(), delegatekey.Set{}, testNow)
	must(t, err)
	return s
}

func TestEnrollMakesTheDelegateKeyOnceAndPrintsWhatTheTPMHolds(t *testing.T) {
	enrolledWithRolledBackMark := func(r *rig) {
		r.enrolled(testTenant).write(r.path("state", "rolled-back.json"), "{}")
	}
	controlByteIssuer := func(r *rig) {
		r.tpm.EK = ekCertificate(r.t, "EK\aCA")
		if got, err := tpmkey.EKIssuer(r.tpm.EK); err != nil || hostanchor.ValidIssuer(got) {
			r.t.Fatalf("the fixture's issuer is %q, %v; want one that ValidIssuer refuses", got, err)
		}
	}
	for _, c := range []struct {
		name    string
		setup   func(r *rig)
		args    []string
		noKey   bool
		issuer  string
		reuses  bool
		creates int
		note    string
	}{
		{"a TPM with an EK certificate", func(*rig) {}, []string{"enroll"}, false, "CN=" + ekIssuer, false, 1, ""},
		{"a TPM with no EK certificate", func(r *rig) { r.tpm.EK = nil }, []string{"enroll"}, false, "", false, 1, "holds no endorsement key certificate"},
		{"no TPM at /dev/tpmrm0", func(r *rig) { r.tpm.createErr = tpmkey.ErrNoTPM }, []string{"enroll"}, true, "", false, 1, "gets no delegate key"},
		{"an issuer that the client would refuse", controlByteIssuer, []string{"enroll"}, false, "", false, 1, "will not delegate"},
		{"--again on a server that applied nothing", func(r *rig) { r.enrolled(testTenant) }, []string{"enroll", "--again"}, false, "CN=" + ekIssuer, true, 1, ""},
		{"--again with the anchor of the enrolment that a document applied under", func(r *rig) { r.withApplied() }, []string{"enroll", "--again"},
			false, "CN=" + ekIssuer, true, 1, ""},
		{"a rolled-back host that applied nothing and holds a key", enrolledWithRolledBackMark, []string{"enroll"}, false, "CN=" + ekIssuer, true, 1, ""},
		{"a rolled-back host that applied nothing and holds none", func(r *rig) {
			enrolledWithRolledBackMark(r)
			must(r.t, os.Remove(r.path("state", delegateKeysFile)))
		}, []string{"enroll"}, false, "CN=" + ekIssuer, false, 2, ""},
		{"a key that the chip refuses", func(r *rig) { r.enrolled(testTenant).setKeys(strangerKeys(r.t)) }, []string{"enroll", "--again"},
			false, "CN=" + ekIssuer, false, 2, "delegate_pub differs"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			c.setup(r)
			before := r.keys().Pending
			if code := r.run(anchor(t, testTenant), c.args...); code != 0 {
				t.Fatalf("%v exited %d: %s", c.args, code, r.errOut.String())
			}
			got, err := r.answered()
			if err != nil {
				t.Fatalf("enroll printed %q: %v", r.out.String(), err)
			}
			if !strings.Contains(r.errOut.String(), c.note) || r.tpm.creates != c.creates || got.EKIssuer != c.issuer {
				t.Errorf("enroll noted %q, the chip made %d keys, and ek_issuer is %q; want a note with %q, %d keys and %q",
					r.errOut.String(), r.tpm.creates, got.EKIssuer, c.note, c.creates, c.issuer)
			}
			held := r.keys()
			if c.noKey {
				if got.DelegatePub != nil || len(held.Keys) != 0 {
					t.Errorf("a host with no TPM printed a delegate_pub or kept keys: %v, %+v", got.DelegatePub, held)
				}
				return
			}
			if got.DelegatePub == nil || keyLine(got.DelegatePub) != held.Pending || len(held.Keys) != 1 || (held.Pending == before) != c.reuses {
				t.Errorf("enroll printed delegate_pub %v; the file holds %d keys with pending %q, and held %q before; want 1 key, which it prints, reused: %v",
					got.DelegatePub, len(held.Keys), held.Pending, before, c.reuses)
			}
		})
	}
}

func TestADelegateKeyThatEnrolMadeBeforeItsCommitPointIsTheOneThatTheNextEnrolPrints(t *testing.T) {
	r := newRig(t)
	r.failWrite = r.path("state", "enrolment.json")
	if code := r.run(anchor(t, testTenant), "enroll"); code != exitFail {
		t.Fatalf("enroll exited %d with its enrolment unwritable, want 1", code)
	}
	made := r.keys()
	if r.read(r.failWrite) != "" || len(made.Keys) != 1 || made.Pending == "" {
		t.Fatalf("the failed enrol left the enrolment %q and keys %+v; want no enrolment and 1 pending key", r.read(r.failWrite), made)
	}
	r.failWrite = ""
	if code := r.run(anchor(t, testTenant), "enroll", "--again"); code != 0 {
		t.Fatalf("the second enroll exited %d: %s", code, r.errOut.String())
	}
	if got, err := r.answered(); err != nil || keyLine(got.DelegatePub) != made.Pending || r.tpm.creates != 1 {
		t.Errorf("the second enroll printed %v (%v) after %d keys were made; want the key the first one made, %s", got.DelegatePub, err, r.tpm.creates, made.Pending)
	}
}

func TestEnrollStopsBeforeItsCommitPointWhenTheTPMFailsOrTheKeysCannotBeBelieved(t *testing.T) {
	unenrolled := func(r *rig) *rig {
		r.enrolled(testTenant)
		must(r.t, os.Remove(r.path("state", "enrolment.json")))
		return r
	}
	for _, c := range []struct {
		name  string
		setup func(r *rig)
		why   string
	}{
		{"a TPM that cannot make the key", func(r *rig) { r.tpm.createErr = errors.New("TPM_RC_FAILURE") }, "the TPM failed, and enrol needs it to make this server's delegate key"},
		{"a TPM that refuses to read its certificate", func(r *rig) { r.tpm.certErr = errors.New("TPM_RC_FAILURE") }, "enrol needs it to read the issuer"},
		{"a pending key that a chip mid-upgrade fails to load, which is no refusal", func(r *rig) {
			unenrolled(r).tpm.LoadErr = tpm2.TPMRCUpgrade
		}, "the TPM failed, and enrol needs it to make this server's delegate key"},
		{"a host that holds a key and has no TPM device", func(r *rig) { unenrolled(r).tpm.LoadErr = tpmkey.ErrNoTPM }, "delegate-keys.json and has no TPM at"},
		{"a key file that does not decode", func(r *rig) { unenrolled(r).write(r.path("state", delegateKeysFile), "{") }, "delegate-keys.json"},
		{"a blob that loads as another key than its entry names", func(r *rig) {
			own := unenrolled(r).keys()
			other := strangerKeys(r.t)
			own.Keys[0].Pub, own.Pending = other.Keys[0].Pub, other.Keys[0].Pub
			r.setKeys(own)
		}, "does not load as the key that the file says"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			c.setup(r)
			keys := r.read(r.path("state", delegateKeysFile))
			if code := r.run(anchor(t, testTenant), "enroll"); code != exitFail || !strings.Contains(r.errOut.String(), c.why) {
				t.Errorf("enroll exited %d with %q; want 1 and %q", code, r.errOut.String(), c.why)
			}
			if r.read(r.path("state", "enrolment.json")) != "" {
				t.Error("the host is enrolled")
			}
			if got := r.read(r.path("state", delegateKeysFile)); keys != "" && got != keys {
				t.Error("the stopped enrol changed the key file that it found")
			}
		})
	}
}

func TestAnEnrolWithNoCoordinatorThatStopsBeforeItsCommitPointLeavesTheOldSyncRunning(t *testing.T) {
	r := newRig(t)
	if code := r.run(anchor(t, testTenant), "enroll"); code != exitOK {
		t.Fatalf("enroll exited %d: %s", code, r.errOut.String())
	}
	sync := r.read(r.path("etc", "sync.json"))
	r.write(r.path("state", delegateKeysFile), "{")
	local := anchorWith(t, func(a *hostanchor.Anchor) { a.NoCoordinator, a.Coordinator = true, nil })
	if code := r.run(local, "enroll", "--again"); code != exitFail {
		t.Fatalf("enroll --again exited %d, want 1 for a key file that does not decode", code)
	}
	if got := r.read(r.path("etc", "sync.json")); got != sync || r.read(r.path("etc", "no-coordinator")) != "" || fileExists(r.path("etc", "no-coordinator")) {
		t.Errorf("the stopped enrol left sync.json %q and etc/no-coordinator; want the old sync.json and no marker", got)
	}
}

func TestAnEnrolWithACoordinatorThatStopsBeforeItsCommitPointKeepsALocalServersSyncStopped(t *testing.T) {
	r := newRig(t)
	local := anchorWith(t, func(a *hostanchor.Anchor) { a.NoCoordinator, a.Coordinator = true, nil })
	if code := r.run(local, "enroll"); code != exitOK {
		t.Fatalf("enroll with no coordinator exited %d: %s", code, r.errOut.String())
	}
	r.write(r.path("state", delegateKeysFile), "{")
	if code := r.run(anchor(t, testTenant), "enroll", "--again"); code != exitFail {
		t.Fatalf("enroll --again exited %d, want 1 for a key file that does not decode", code)
	}
	if !fileExists(r.path("etc", "no-coordinator")) {
		t.Error("the stopped enrol took etc/no-coordinator away while the enrolment with no coordinator stands")
	}
	must(t, os.Remove(r.path("state", delegateKeysFile)))
	if code := r.run(anchor(t, testTenant), "enroll", "--again"); code != exitOK {
		t.Fatalf("enroll --again exited %d: %s", code, r.errOut.String())
	}
	if fileExists(r.path("etc", "no-coordinator")) {
		t.Error("the committed enrol with a coordinator left etc/no-coordinator, on which sync stops")
	}
}

func TestARunOnAHostEnrolledWithACoordinatorClearsAStrayNoCoordinatorMarker(t *testing.T) {
	r := newRig(t).enrolled(testTenant)
	r.pipe = &fakePipeline{r: r}
	r.write(r.path("etc", "no-coordinator"), "")
	if code := r.run("", "run"); code != exitOK {
		t.Fatalf("run exited %d: %s", code, r.errOut.String())
	}
	if fileExists(r.path("etc", "no-coordinator")) {
		t.Error("the run left etc/no-coordinator on a host enrolled with a coordinator, so its sync stays stopped")
	}
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestATenantChangeDiscardsTheDelegateKeys(t *testing.T) {
	r := newRig(t).enrolled(testTenant)
	first, err := r.answered()
	must(t, err)
	oldBlob := r.keys().Keys[0].Blob
	must(t, os.Remove(r.path("state", "enrolment.json")))
	if code := r.run(anchor(t, otherTenant), "enroll"); code != 0 {
		t.Fatalf("enroll under another tenant exited %d: %s", code, r.errOut.String())
	}
	got, err := r.answered()
	held := r.keys()
	if err != nil || keyLine(got.DelegatePub) == keyLine(first.DelegatePub) || len(held.Keys) != 1 || held.Keys[0].Blob == oldBlob {
		t.Errorf("the new tenant's enrol printed %v (%v) and the file holds %d keys; want a key that differs from %s, with the old blob gone",
			got.DelegatePub, err, len(held.Keys), keyLine(first.DelegatePub))
	}
}

func TestAVerbThatChangesAccessRefusesToRunWithoutRoot(t *testing.T) {
	r := newRig(t)
	r.root = false
	for _, verb := range []string{"enroll", "pull", "receive", "run", "confirm", "revert", "rollback"} {
		if code := r.run(anchor(t, testTenant), verb); code != exitFail || !strings.Contains(r.errOut.String(), "only as root") {
			t.Errorf("%s without root exited %d with %q; want 1 and a refusal", verb, code, r.errOut.String())
		}
	}
	if r.read(r.path("state", "enrolment.json")) != "" {
		t.Error("enroll without root wrote the enrolment")
	}
}
