package publish

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tlmaccess/internal/client/gate"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/internal/signer/signertest"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
)

func withoutThePhonesReadKey(d *policydoc.Doc) { withoutTheReadKeyOf("phone")(d) }

func withoutTheReadKeyOf(device string) func(*policydoc.Doc) {
	return func(d *policydoc.Doc) {
		d.ReadKeys = policydoc.NewList(slices.DeleteFunc(readKeysSlice(*d), func(r policydoc.ReadKey) bool { return r.Device == device })...)
	}
}

func publishRecovery(t *testing.T, edits ...func(*policydoc.Doc)) (*appRecovery, string) {
	t.Helper()
	signertest.NeedVerifier(t)
	a := newAppRecovery(t, append([]func(*policydoc.Doc){withoutTheMac, withoutThePhonesReadKey}, edits...)...)
	a.lost = nil
	held := t.TempDir()
	a.app.set(t, signertest.StateEnv, held)
	return a, held
}

func sealedAs(reads []policydoc.ReadKey, seal string) []policydoc.ReadKey {
	for i := range reads {
		if reads[i].Device == "mac-2" {
			reads[i].SealKey = seal
		}
	}
	return reads
}

func (a *appRecovery) saidOnStderr() []string {
	return slices.DeleteFunc(strings.Split(a.out.String(), "\n"), func(l string) bool { return !strings.HasPrefix(l, "tlmaccess:") })
}

func (a *appRecovery) recoveryCalls(t *testing.T) int {
	t.Helper()
	calls := (&world{helper: a.app}).helperCalls(t)
	return len(slices.DeleteFunc(calls, func(c string) bool { return c != "sign-recovery-publish" }))
}

func TestTheAppsRecoveryPublishAddsOnlyTheDevicesKeysAndStopsUnlessTheServiceTookIt(t *testing.T) {
	t.Parallel()
	seal := sealKeyNamed(t, "mac-2")
	answersSeal := func(t *testing.T, a *appRecovery, _ string) { a.app.set(t, signertest.SealPubEnv, seal) }
	renewedWithSeal := func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
		got, want := a.head(t), before
		want.ReadKeys = policydoc.NewList(sealedAs(readKeysSlice(before), seal)...)
		if same, cmpErr := policy.Unchanged(want, got); err != nil || cmpErr != nil || !same || got.Version != before.Version+1 {
			t.Errorf("the renewal = %v, and the head is version %d with the read keys %+v, want version %d with mac-2's read key under seal_key %q, the helper's seal-pub answer, and nothing else changed",
				err, got.Version, readKeysSlice(got), before.Version+1, seal)
		}
	}
	readKeyAddedUnder := func(t *testing.T, a *appRecovery, before policydoc.Doc, device string) {
		t.Helper()
		got, want := a.head(t), before
		want.ReadKeys = policydoc.NewList(append(readKeysSlice(before), policydoc.ReadKey{Key: lineOf(signertest.OtherPublicKey()), Device: device, SealKey: seal})...)
		if same, err := policy.Unchanged(want, got); err != nil || !same || got.Version != before.Version+1 {
			t.Errorf("the head is version %d with the admin keys %v and the read keys %+v (%v), want version %d with only mac-2's read key added under device %q and seal_key %q",
				got.Version, adminLabels(got), readKeysSlice(got), err, before.Version+1, device, seal)
		}
	}
	noVerdict := func(t *testing.T, a *appRecovery, err error, want connect.Code) {
		t.Helper()
		if !errors.Is(err, errAppRecoverNoVerdict) || connect.CodeOf(err) != want || len(a.saidOnStderr()) != 0 {
			t.Errorf("the run = %v (code %v) and said %q on stderr, want the stop of a send with no verdict wrapping the %v answer, and no line beside it",
				err, connect.CodeOf(err), a.saidOnStderr(), want)
		}
	}
	tests := []struct {
		name    string
		edits   []func(*policydoc.Doc)
		prepare func(t *testing.T, a *appRecovery, held string)
		check   func(t *testing.T, a *appRecovery, before policydoc.Doc, err error)
	}{
		{name: "a policy.yaml with an agent of its own and a staged app key",
			prepare: func(t *testing.T, a *appRecovery, held string) {
				a.app.set(t, signertest.StateEnv, "")
				if err := a.run(t); !errors.Is(err, errAppRecoverNoRecoveryCall) {
					t.Fatalf("the first run = %v, want the stop of a helper with no sign-recovery-publish", err)
				}
				file := filepath.Join(a.paths.Owner, policyFile)
				data, err := os.ReadFile(file) //nolint:gosec // G304: a file of the test world
				if err != nil {
					t.Fatal(err)
				}
				if data, err = policy.AddAgent(data, "ci", newKeyLine(t), ""); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, data, 0o600); err != nil { //nolint:gosec // G703: a file of the test world
					t.Fatal(err)
				}
				a.app.set(t, signertest.StateEnv, held)
			},
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				got := a.head(t)
				want := policy.Device{
					Admin: policydoc.AdminKey{Key: lineOf(signertest.PublicKey()), Label: "mac-2", Kind: signer.StorageSE},
					Read:  policydoc.ReadKey{Key: lineOf(signertest.OtherPublicKey()), Device: "mac-2"},
				}.AddedTo(before)
				if same, cmpErr := policy.Unchanged(want, got); err != nil || cmpErr != nil || !same {
					t.Errorf("the run = %v, and the recovery publish holds the admin keys %v and %d agents, want the head with mac-2 and its read key only", err, adminLabels(got), got.Agents.Len())
				}
			}},
		{name: "a helper that answers seal-pub", prepare: answersSeal,
			check: func(t *testing.T, a *appRecovery, _ policydoc.Doc, err error) {
				i := slices.IndexFunc(readKeysSlice(a.head(t)), func(r policydoc.ReadKey) bool { return r.Device == "mac-2" })
				if err != nil || i < 0 || readKeysSlice(a.head(t))[i].SealKey != seal {
					t.Errorf("the run = %v, and mac-2's read key is at %d of %+v, want it with seal_key %q, the helper's seal-pub answer", err, i, readKeysSlice(a.head(t)), seal)
				}
			}},
		{name: "a head that holds the device already", edits: []func(*policydoc.Doc){withTheAppsKeys},
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				got := a.head(t)
				if same, cmpErr := policy.Unchanged(before, got); err != nil || cmpErr != nil || !same || got.Version != before.Version+1 {
					t.Errorf("the renewal stopped: %v, and the head is version %d (unchanged %v), want version %d unchanged", err, got.Version, same, before.Version+1)
				}
			}},
		{name: "a head that holds the device's keys with no seal key and a helper that answers seal-pub",
			edits: []func(*policydoc.Doc){withTheAppsKeys}, prepare: answersSeal, check: renewedWithSeal},
		{name: "a head that holds the device's admin key and not its read key",
			edits: []func(*policydoc.Doc){withTheAppsKeys, withoutTheReadKeyOf("mac-2")}, prepare: answersSeal,
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				if err != nil {
					t.Errorf("the run = %v, want the renewal to close the recovery", err)
				}
				readKeyAddedUnder(t, a, before, "mac-2")
			}},
		{name: "a head that relabelled the device's admin key and holds not its read key",
			edits: []func(*policydoc.Doc){withTheAppsKeys, withoutTheReadKeyOf("mac-2"), func(d *policydoc.Doc) {
				admins := adminKeys(*d)
				for i := range admins {
					if admins[i].Label == "mac-2" {
						admins[i].Label = "studio"
					}
				}
				d.AdminKeys = policydoc.NewList(admins...)
			}},
			prepare: answersSeal,
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, _ error) {
				readKeyAddedUnder(t, a, before, "studio")
			}},
		{name: "a helper whose seal-pub fails",
			prepare: func(t *testing.T, a *appRecovery, _ string) { a.app.set(t, signertest.SealPubEnv, "not a seal key") },
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				if n := a.recoveryCalls(t); !errors.Is(err, signer.ErrHelperOutput) || n != 0 || a.state(t).Recovery != nil || a.head(t).Version != before.Version {
					t.Errorf("the run = %v, and the helper was sent sign-recovery-publish %d times, want the seal-pub failure before anything is signed or recorded", err, n)
				}
			}},
		{name: "bad sign-recovery-publish framing",
			prepare: func(t *testing.T, a *appRecovery, _ string) {
				a.app.set(t, signertest.FaultEnv, signertest.FaultBadFraming)
			},
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				if n := a.recoveryCalls(t); !errors.Is(err, signer.ErrFramingRefused) || n != 1 || a.state(t).Recovery != nil || a.head(t).Version != before.Version {
					t.Errorf("the run = %v, and the helper was sent sign-recovery-publish %d times, want 1, with nothing recorded or published", err, n)
				}
			}},
		{name: "a helper that answers follow and not sign-recovery-publish",
			prepare: func(t *testing.T, a *appRecovery, _ string) { a.app.withoutBatches(t) },
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				if !errors.Is(err, errAppRecoverNoRecoveryCall) || !errors.Is(err, gate.ErrNoRecoveryCall) || a.state(t).Recovery != nil || a.head(t).Version != before.Version {
					t.Errorf("the run = %v with the record %+v, want the stop of a helper that can't take a recovery, with nothing recorded or published", err, a.state(t).Recovery)
				}
			}},
		{name: "an upload of the pair that fails with no verdict before the coordinator stored it",
			prepare: func(_ *testing.T, a *appRecovery, _ string) { a.old.co.downPublish.Store(true) },
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				r := a.state(t).Recovery
				if r == nil || r.Publish == nil {
					t.Fatalf("the state holds no recovery publish after the failed upload (%v)", err)
				}
				noVerdict(t, a, err, connect.CodeUnavailable)
				e, readErr := keys.RecoveryEntry(a.paths.Owner, r.Publish.Hash, keys.PolicyEntry)
				if readErr != nil || len(e.GetSigs()) != 2 {
					t.Errorf("the recorded policy has %d signatures (%v), want it signed by the recovery key and the helper", len(e.GetSigs()), readErr)
				}
				a.old.co.downPublish.Store(false)
				lost := func() error { return context.DeadlineExceeded }
				a.old.co.afterStore.Store(&lost)
				rerun := a.run(t)
				if s := a.state(t); rerun != nil || a.recoveryCalls(t) != 1 || !s.Recovery.Done || a.head(t).Version != before.Version+1 {
					t.Errorf("the rerun = %v with the record %+v and the head at version %d after %d sign-recovery-publish calls in all, want the close at version %d after 1 call",
						rerun, s.Recovery, a.head(t).Version, a.recoveryCalls(t), before.Version+1)
				}
			}},
		{name: "an upload with no verdict whose publish the follow after it finds expired ends with the send's answer",
			prepare: func(_ *testing.T, a *appRecovery, _ string) {
				expiresAtThePublish(a)
				a.old.co.downPublish.Store(true)
			},
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				if r := a.state(t).Recovery; !errors.Is(err, errAppRecoverNoVerdict) || stopOf(err) != stopService || (r != nil && r.Publish != nil) || a.recoveryCalls(t) != 1 || a.head(t).Version != before.Version {
					t.Errorf("the run = %v (stop %s) with the record %+v after %d sign-recovery-publish calls, want the send's answer with the dead publish let go of and nothing signed again",
						err, stopOf(err), r, a.recoveryCalls(t))
				}
			}},
		{name: "a rerun's resend with no verdict whose publish the follow after it finds expired signs no new one in the run",
			prepare: func(t *testing.T, a *appRecovery, _ string) {
				expiresAtThePublish(a)
				expire := a.old.co.onPublish.Swap(nil)
				a.old.co.downPublish.Store(true)
				if err := a.run(t); !errors.Is(err, errAppRecoverNoVerdict) {
					t.Fatalf("the first run = %v, want the stop of a send with no verdict", err)
				}
				a.old.co.onPublish.Store(expire)
			},
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				if r := a.state(t).Recovery; !errors.Is(err, errAppRecoverNoVerdict) || stopOf(err) != stopService || (r != nil && r.Publish != nil) || a.recoveryCalls(t) != 1 || a.head(t).Version != before.Version {
					t.Errorf("the rerun = %v (stop %s) with the record %+v after %d sign-recovery-publish calls in all, want the resend's answer with the dead publish let go of and nothing signed again",
						err, stopOf(err), r, a.recoveryCalls(t))
				}
			}},
		{name: "a helper that refuses the follow after the publish",
			prepare: func(t *testing.T, a *appRecovery, _ string) {
				a.app.set(t, signertest.FaultEnv, signertest.FaultFollowBare)
			},
			check: func(t *testing.T, a *appRecovery, _ policydoc.Doc, err error) {
				if r := a.state(t).Recovery; !errors.Is(err, signer.ErrFollowRefused) || r == nil || r.Publish == nil {
					t.Errorf("the run = %v with the record %+v, want the helper's refusal of the chain after the stored publish, with the publish kept", err, r)
				}
			}},
		{name: "an upload of the pair that times out after the coordinator stored it",
			prepare: func(_ *testing.T, a *appRecovery, _ string) {
				lost := func() error { return context.DeadlineExceeded }
				a.old.co.afterStore.Store(&lost)
			},
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				if s := a.state(t); err != nil || !s.Recovery.Done || a.head(t).Version != before.Version+1 {
					t.Errorf("the run = %v with the record %+v and the service's head at version %d, want the follow after the send to close the recovery at version %d",
						err, s.Recovery, a.head(t).Version, before.Version+1)
				}
			}},
		{name: "a save on this device that fails after the coordinator stored the pair",
			prepare: func(t *testing.T, a *appRecovery, _ string) {
				file := filepath.Join(a.paths.Owner, localstate.StateFile)
				broken := func() error {
					if err := os.Rename(file, file+".kept"); err != nil {
						return err
					}
					return os.Mkdir(file, 0o700)
				}
				a.old.co.afterStore.Store(&broken)
			},
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				if err == nil || errors.Is(err, errAppRecoverNoVerdict) || !strings.Contains(err.Error(), "could not record it") || a.head(t).Version != before.Version+1 {
					t.Errorf("the run = %v with the service's head at version %d, want the save's own stop after the pair was stored at version %d", err, a.head(t).Version, before.Version+1)
				}
			}},
		{name: "a head that holds the device's keys with the read key under another device",
			edits: []func(*policydoc.Doc){withTheAppsKeys, func(d *policydoc.Doc) {
				reads := readKeysSlice(*d)
				for i := range reads {
					if reads[i].Device == "mac-2" {
						reads[i].Device = "phone"
					}
				}
				d.ReadKeys = policydoc.NewList(reads...)
			}},
			prepare: answersSeal,
			check: func(t *testing.T, a *appRecovery, before policydoc.Doc, err error) {
				if err == nil || !strings.Contains(err.Error(), "takes no seal key from the helper") || a.recoveryCalls(t) != 0 || a.head(t).Version != before.Version {
					t.Errorf("the run = %v with the head at version %d, want the refusal of a seal key for phone's read key before anything is signed", err, a.head(t).Version)
				}
			}},
		{name: "a pair that the coordinator refuses",
			prepare: func(_ *testing.T, a *appRecovery, _ string) {
				a.old.co.refusal.Store(int32(ownerv1.Refusal_REFUSAL_CHAIN))
				a.old.co.refuse.Store(true)
			},
			check: func(t *testing.T, a *appRecovery, _ policydoc.Doc, err error) {
				var final *refusedForGood
				files, _ := os.ReadDir(filepath.Join(a.paths.Owner, localstate.RecoveryDir))
				if r := a.state(t).Recovery; !errors.As(err, &final) || r != nil || len(files) != 0 {
					t.Errorf("the run = %v with the record %+v and %d files in recovery/, so the record still holds the refused recovery publish, want the refusal and no record", err, r, len(files))
				}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, held := publishRecovery(t, tc.edits...)
			before := a.head(t)
			if tc.prepare != nil {
				tc.prepare(t, a, held)
			}
			tc.check(t, a, before, a.run(t))
		})
	}
}

func TestASendOfARecoveryPublishThatTheRunSentAlreadySendsNothing(t *testing.T) {
	t.Parallel()
	const hash = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	sent := resends{publishHashes: map[string]bool{hash: true}}
	if err := (Publisher{}).sendRecoveryPublish(t.Context(), appRecoverRun{}, &keys.State{}, keys.RecordedPublish{Hash: hash}, &sent); err != nil {
		t.Errorf("the second send of a recovery publish in a run = %v, want nil with nothing sent", err)
	}
}
