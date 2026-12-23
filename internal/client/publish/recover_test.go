package publish

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/join"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/localstore"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tlmaccess/internal/followerstore"
	"github.com/tilism-labs/tlmaccess/internal/hostcert"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

type recoveryWorld struct {
	old     *world
	admin   keys.Admin
	paths   localstate.Paths
	out     *bytes.Buffer
	account machine.ConfirmedAccount
}

func expiresUp(d *policydoc.Doc) { d.Expires++ }

// newRecovery makes the world with [sharedRounds] and raises its backup key file to [recoveryRounds] only after the first
// publishes, because opening a file of that many rounds takes about a second under the race detector.
func newRecovery(t *testing.T, edits ...func(*policydoc.Doc)) *recoveryWorld {
	t.Helper()
	old := publishedWorld(t, cheapOwnBackup)
	for _, edit := range edits {
		old.phonePublishes(t, edit)
	}
	old.raiseBackupRounds(t)
	return newDeviceOf(t, old)
}

func cheapOwnBackup(o *worldOptions) { o.ownBackup, o.backupRounds = true, sharedRounds }

func (w *world) raiseBackupRounds(t *testing.T) {
	t.Helper()
	if err := runKeygen(t.Context(), "-q", "-p", "-a", recoveryRounds, "-P", backupPassphrase, "-N", backupPassphrase, "-f", w.backupFile); err != nil {
		t.Fatal(err)
	}
}

func newDeviceOf(t *testing.T, old *world) *recoveryWorld {
	t.Helper()
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	r := &recoveryWorld{old: old, out: &bytes.Buffer{}, admin: keys.New(getenv), account: machine.ConfirmedAccount{
		Tenant: tenant, URL: old.co.service.URL(), Pin: old.co.service.Pin().String(),
	}}
	r.admin.Terminal, r.admin.In, r.admin.Out, r.admin.Err = true, strings.NewReader("y\n"), r.out, r.out
	r.admin.Stores = secretstoretest.New(t, "fake-store")
	var err error
	if r.paths, err = localstate.Resolve(getenv, "", ""); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *recoveryWorld) recoverWith(t *testing.T, edit func(*machine.SetupInput)) error {
	t.Helper()
	lock, err := localstate.LockMode(r.paths)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	in := machine.SetupInput{Lock: lock, Paths: r.paths, Recover: true, RecoverKey: r.old.backupFile, Confirmed: r.account}
	if edit != nil {
		edit(&in)
	}
	return Publisher{Admin: r.admin, Life: DefaultLife, Verifier: r.old.verifier, Methods: testRemover{}}.Recover(t.Context(), in)
}

func (r *recoveryWorld) recoverNow(t *testing.T) error { return r.recoverWith(t, nil) }

func (r *recoveryWorld) answer(lines ...string) {
	r.admin.In = strings.NewReader(strings.Join(append([]string{"y"}, lines...), "\n") + "\n")
}

func (r *recoveryWorld) recoverAll(t *testing.T) error {
	t.Helper()
	r.answer("y", "y", "y", "y", "y", "y")
	return r.recoverNow(t)
}

func (r *recoveryWorld) artifacts(t *testing.T) []string {
	t.Helper()
	var got []string
	for _, name := range []string{localstate.FollowerFile, "keys", keys.SealedReadKeyFile, policyFile, localstate.StateFile, localstore.Dir, hosts.File} {
		switch _, err := os.Stat(filepath.Join(r.paths.Owner, name)); {
		case err == nil:
			got = append(got, name)
		case !errors.Is(err, fs.ErrNotExist):
			t.Fatal(err)
		}
	}
	return got
}

func (r *recoveryWorld) state(t *testing.T) keys.State {
	t.Helper()
	s, err := keys.Load(r.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (r *recoveryWorld) mode(t *testing.T) machine.State {
	t.Helper()
	stored, err := machine.Read(r.paths.Mode)
	if err != nil {
		t.Fatal(err)
	}
	return stored[machine.Owner]
}

func (r *recoveryWorld) head(t *testing.T) policydoc.Doc {
	t.Helper()
	d, err := r.old.tryHeadDoc()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRecoverPublishesThePolicyWithoutTheLostKeyAndHoldsTheNewReadKey(t *testing.T) {
	t.Parallel()
	r := newRecovery(t, expiresUp, expiresUp)
	rendered, err := policy.Render(r.head(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.recoverAll(t); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	s := r.state(t)
	backup := s.Keys[0]
	if backup.Label != "backup-1" || backup.Kind != "recovery" || backup.Signer.Kind != signer.KindFile || backup.Signer.Path != filepath.Join(r.paths.Owner, "keys", "backup-1") {
		t.Errorf("the first key is %+v, want backup-1, a recovery key that is a file in the owner state directory", backup)
	}
	for _, k := range s.Keys[1:] {
		want := "device"
		if k.Label == "backup-2" {
			want = "recovery"
		}
		if k.Kind != want || k.Storage != "device" {
			t.Errorf("%s is held as %s/%s, want %s/device, a key that another device holds", k.Label, k.Kind, k.Storage, want)
		}
	}
	if s.NewAccount || !s.Published || s.ReadKeyStaged || s.ReadKey == "" || s.Head == nil || s.Head.Version != 4 || s.Tenant != tenant {
		t.Errorf("the state is %+v, want a published account at version 4 whose read key is held", s)
	}
	head := r.head(t)
	if got, want := labelsOf(head), []string{"backup-1", "backup-2", "mac"}; !slices.Equal(got, want) {
		t.Errorf("the head holds the admin keys %v, want %v", got, want)
	}
	if got, want := readKeysOf(head), []string{"backup-1:" + s.ReadKey}; !slices.Equal(got, want) {
		t.Errorf("the head holds the read keys %v, want only this device's, %v", got, want)
	}
	if n := len(r.old.co.requests); n != 2 {
		t.Fatalf("the coordination service took %d policies, want the account's first and this one", n)
	}
	last := r.old.co.requests[1].GetPolicy()
	if _, err := r.old.verifier.VerifyAll(t.Context(), []ssh.PublicKey{r.old.backupPub}, policydoc.Namespace, last.GetObject(), last.GetSigs(), 1); err != nil {
		t.Errorf("the policy is not signed by the backup key alone: %v", err)
	}
	if got, want := r.old.co.tokenKeys[len(r.old.co.tokenKeys)-1], ssh.FingerprintSHA256(r.old.backupPub); got != want {
		t.Errorf("the call token was signed by %s, want the backup key %s", got, want)
	}
	if got, err := os.ReadFile(filepath.Join(r.paths.Owner, policyFile)); err != nil || !bytes.Equal(got, rendered) {
		t.Errorf("policy.yaml is %q (%v), want the head that the recovery followed, rendered as %q", got, err, rendered)
	}
	if got := r.mode(t); got != machine.Done {
		t.Errorf("the owner mode is %q, want done", got)
	}
	for _, say := range []string{"This device is set up from your backup key", "Your other admin keys, mac, backup-2, stay"} {
		if !strings.Contains(r.out.String(), say) {
			t.Errorf("the output lacks %q:\n%s", say, r.out)
		}
	}
}

func (r *recoveryWorld) savedState(t *testing.T, edit func(*keys.State)) {
	t.Helper()
	s := keys.State{
		Keys:   []keys.Key{{Label: "backup-1", Pub: lineOf(r.old.backupPub)}},
		Tenant: r.account.Tenant, CoordinatorURL: r.account.URL, CoordinatorPin: r.account.Pin, NewAccount: true,
	}
	edit(&s)
	if err := os.MkdirAll(r.paths.Owner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keys.Save(r.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
}

func TestALocalBackupIsNotRestoredOverTheSameTenantAtAServiceAndWritesNoStore(t *testing.T) {
	t.Parallel()
	r := newRecovery(t)
	r.savedState(t, func(s *keys.State) {
		s.NewAccount, s.Published, s.Head = false, true, &keys.Head{Version: 1, Hash: "sha256:00", Threshold: 1}
	})
	raw, _, err := localstore.Export(t.Context(), t.TempDir(), r.account.Tenant, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	from := filepath.Join(t.TempDir(), "backup.json")
	if err := os.WriteFile(from, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r.answer()
	err = r.recoverWith(t, func(in *machine.SetupInput) { in.RecoverFrom = from })
	if err == nil || !strings.Contains(err.Error(), "already belongs to an account") {
		t.Fatalf("a local backup over a managed state = %v, want the refusal of another account", err)
	}
	if slices.Contains(r.artifacts(t), localstore.Dir) {
		t.Error("the refused recovery wrote the backup's store into the managed owner state")
	}
}

func TestRecoverRefusesWhatTheBackupKeyCannotCarryToAHead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		edits   []func(*policydoc.Doc)
		prepare func(t *testing.T, r *recoveryWorld)
		input   func(*machine.SetupInput)
		in      string
		offline bool
		is      error
		says    string
		left    []string
		mode    machine.State
		backup  string
	}{
		// A backup is read before the key is checked, so a crafted one must leave nothing behind to block the right one.
		{name: "a backup that the recovery key never signed", backup: `{"v":1,"tenant":"TENANT","store":{},"hosts":{}}`, is: localstore.ErrBackup, says: "recovery key"},
		{name: "the person does not confirm the account", in: "n\n", is: errRecoverNotConfirmed},
		{name: "a device with no terminal", offline: true, is: errRecoverNoTerminal},
		{name: "a device that belongs to another account", prepare: func(t *testing.T, r *recoveryWorld) {
			r.savedState(t, func(s *keys.State) { s.Tenant = "223e4567-e89b-42d3-a456-426614174000" })
		}, says: "already belongs to an account", left: []string{localstate.StateFile}},
		{name: "an owner setup of this account that stopped before its first publish", prepare: func(t *testing.T, r *recoveryWorld) {
			r.savedState(t, func(*keys.State) {})
		}, says: "Run tlmaccess init owner to finish it", left: []string{localstate.StateFile}},
		{name: "the service holds no list that the backup key signed", prepare: func(_ *testing.T, r *recoveryWorld) {
			delete(r.old.co.keyLists, sshsig.SecretID(r.old.backupPub))
		}, is: join.ErrNoKeyList, mode: machine.Started},
		{name: "the backup's list is for another tenant", input: func(in *machine.SetupInput) {
			in.Confirmed.Tenant = "223e4567-e89b-42d3-a456-426614174000"
		}, is: policydoc.ErrChain, mode: machine.Started},
		{name: "a head that dropped the backup key", edits: []func(*policydoc.Doc){expiresUp, func(d *policydoc.Doc) { withoutAdmin(d, "backup-1") }},
			is: errBackupRefused, says: `unauthenticated: "unauthenticated"`, mode: machine.Started},
		{name: "a follower record of another anchor", prepare: func(t *testing.T, r *recoveryWorld) {
			first, err := policydoc.ParseDraft(r.old.co.stored[1].GetObject())
			if err != nil {
				t.Fatal(err)
			}
			anchor := policydoc.Anchor{Threshold: 2, Version: 1, Hash: policydoc.Hash(r.old.co.stored[1].GetObject())}
			for _, k := range adminKeys(first.DraftDoc()) {
				anchor.Keys = append(anchor.Keys, k.Key)
			}
			if err := os.MkdirAll(r.paths.Owner, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := followerstore.New(filepath.Join(r.paths.Owner, localstate.FollowerFile)).WriteAnchor(t.Context(), anchor); err != nil {
				t.Fatal(err)
			}
		}, is: errRecordOfAnotherAnchor, left: []string{localstate.FollowerFile}, mode: machine.Started},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			edits := tc.edits
			if edits == nil {
				edits = []func(*policydoc.Doc){expiresUp}
			}
			r := newRecovery(t, edits...)
			if tc.prepare != nil {
				tc.prepare(t, r)
			}
			if tc.in != "" {
				r.admin.In = strings.NewReader(tc.in)
			}
			r.admin.Terminal = !tc.offline
			input := tc.input
			if tc.backup != "" {
				path := filepath.Join(t.TempDir(), "backup.json")
				if err := os.WriteFile(path, []byte(strings.ReplaceAll(tc.backup, "TENANT", r.account.Tenant)), 0o600); err != nil {
					t.Fatal(err)
				}
				input = func(in *machine.SetupInput) { in.RecoverFrom, in.Confirmed = path, machine.ConfirmedAccount{} }
			}
			err := r.recoverWith(t, input)
			if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("Recover = %v, want an error that is %v and says %q", err, tc.is, tc.says)
			}
			if got := r.artifacts(t); !slices.Equal(got, tc.left) {
				t.Errorf("the owner state directory holds %v, want %v", got, tc.left)
			}
			if got := r.mode(t); got != tc.mode {
				t.Errorf("the owner mode is %q, want %q", got, tc.mode)
			}
		})
	}
}

func TestAdminKeyOfFindsTheBackupInTheHeadAndRefusesAHeadThatLacksIt(t *testing.T) {
	t.Parallel()
	backup := p256Key(t)
	phone := policydoc.AdminKey{Key: lineOf(p256Key(t)), Label: "phone", Kind: "device"}
	spare := policydoc.AdminKey{Key: lineOf(backup), Label: "spare", Kind: "recovery"}
	if got, err := adminKeyOf(policydoc.Doc{Version: 3, AdminKeys: policydoc.NewList(phone, spare)}, backup); err != nil || got.Label != "spare" {
		t.Errorf("adminKeyOf a head that holds the backup = %+v, %v, want the key spare", got, err)
	}
	if _, err := adminKeyOf(policydoc.Doc{Version: 3, AdminKeys: policydoc.NewList(phone)}, backup); err == nil || !strings.Contains(err.Error(), "version 3") {
		t.Errorf("adminKeyOf a head that lacks the backup = %v, want a refusal that names version 3", err)
	}
}

func TestRecoverFromAnExpiredHeadSetsUpAndWaitsForTheRepublish(t *testing.T) {
	t.Parallel()
	r := newRecovery(t, expiresUp)
	r.admin.Now = func() time.Time { return time.Unix(r.head(t).Expires, 0).Add(24 * time.Hour) }
	r.old.co.now = r.admin.Now
	if err := r.recoverAll(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("Recover = %v, want the setup to wait", err)
	}
	if s := r.state(t); s.Head == nil || s.Head.Version != 2 || len(r.old.co.requests) != 1 || r.mode(t) != machine.Started {
		t.Errorf("the state's head is %+v with %d policies taken and the mode %q, want the expired policy, version 2, the first policy alone and started", s.Head, len(r.old.co.requests), r.mode(t))
	}
	for _, say := range []string{"The policy expired at", "Run tlmaccess publish --republish"} {
		if !strings.Contains(r.out.String(), say) {
			t.Errorf("the output lacks %q:\n%s", say, r.out)
		}
	}
}

func TestRecoverResumesAWalkThatANetworkErrorCut(t *testing.T) {
	t.Parallel()
	r := newRecovery(t, expiresUp, expiresUp, expiresUp, expiresUp)
	r.old.co.getPolicyFailsAt.Store(3)
	if err := r.recoverNow(t); err == nil || !strings.Contains(err.Error(), "version 3") {
		t.Fatalf("the cut walk gave %v, want an error that names version 3", err)
	}
	if got, want := r.artifacts(t), []string{localstate.FollowerFile}; !slices.Equal(got, want) || r.mode(t) != machine.Started {
		t.Fatalf("the cut walk left %v in mode %q, want only the follower's record, in mode started", got, r.mode(t))
	}
	if err := r.recoverAll(t); err != nil {
		t.Fatalf("the rerun: %v", err)
	}
	if s := r.state(t); s.Head == nil || s.Head.Version != 6 {
		t.Errorf("the rerun ended at %+v, want version 6, the publish after the 5 versions that it walked", s.Head)
	}
}

func TestARecoveryThatWasCutShortIsFinishedByARerun(t *testing.T) {
	t.Parallel()
	r := newRecovery(t, expiresUp)
	obstacle := filepath.Join(r.paths.Owner, policyFile)
	if err := os.MkdirAll(obstacle, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := r.recoverNow(t); err == nil {
		t.Fatal("Recover wrote policy.yaml over a directory")
	}
	if got, want := r.artifacts(t), []string{localstate.FollowerFile, "keys", keys.SealedReadKeyFile, policyFile}; !slices.Equal(got, want) || r.mode(t) != machine.Started {
		t.Fatalf("the failure left %v in mode %q, want everything but state.json, in mode started", got, r.mode(t))
	}
	sealed, err := os.ReadFile(filepath.Join(r.paths.Owner, keys.SealedReadKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(obstacle); err != nil {
		t.Fatal(err)
	}
	if err := r.recoverAll(t); err != nil {
		t.Fatalf("the rerun: %v", err)
	}
	if again, err := os.ReadFile(filepath.Join(r.paths.Owner, keys.SealedReadKeyFile)); err != nil || !bytes.Equal(again, sealed) {
		t.Errorf("the rerun replaced the sealed read key (%v)", err)
	}
	if s := r.state(t); s.ReadKeyStaged || s.Head == nil || s.Head.Version != 3 || r.mode(t) != machine.Done {
		t.Errorf("the rerun left %+v in mode %q, want a finished recovery at version 3, whose read key is held", s, r.mode(t))
	}
	if err := machine.SetState(r.paths.Mode, machine.Owner, machine.Started); err != nil {
		t.Fatal(err)
	}
	r.answer()
	r.out.Reset()
	if err := r.recoverNow(t); err != nil {
		t.Fatalf("the rerun over a finished state: %v", err)
	}
	if s := r.state(t); s.Head == nil || s.Head.Version != 3 || r.mode(t) != machine.Done || !strings.Contains(r.out.String(), "already set up") || len(r.old.co.requests) != 2 {
		t.Errorf("the rerun over a finished state left the head at %+v, mode %q and %d policies taken, and said %q, want version 3, done, 2 and \"already set up\"", s.Head, r.mode(t), len(r.old.co.requests), r.out)
	}
}

func candidates(d policydoc.Doc) []string {
	var out []string
	for _, k := range d.AdminKeys.All() {
		if k.Label != "backup-1" && len(deviceReadKeys(d, k.Label, "")) > 0 {
			out = append(out, k.Label)
		}
	}
	return out
}

func TestRecoverAsksWhichDeviceIsLostAndNeverGuesses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		answers []string
		is      error
		lostAt  int
	}{
		{"no to both devices", []string{"n", "n"}, errNoLostDevice, -1},
		{"no to the first and yes to the second", []string{"n", "y", "y", "y", "y"}, nil, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRecovery(t, func(d *policydoc.Doc) {
				d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), policydoc.ReadKey{Key: p384LineOf(t), Device: "mac"})...)
			})
			asked := candidates(r.head(t))
			if len(asked) != 2 {
				t.Fatalf("the head names %v as devices, want 2", asked)
			}
			r.answer(tc.answers...)
			err := r.recoverNow(t)
			if !errors.Is(err, tc.is) || (tc.is == nil && err != nil) {
				t.Fatalf("Recover = %v, want %v", err, tc.is)
			}
			if tc.is != nil {
				if len(r.old.co.requests) != 1 || len(r.old.co.posted) != 0 || r.mode(t) != machine.Started || !strings.Contains(err.Error(), "tlmaccess key revoke LABEL on a device that you still hold") {
					t.Errorf("the run took %d policies and %d records, left mode %q and said %q, want the first policy alone, no record, started and the advice", len(r.old.co.requests), len(r.old.co.posted), r.mode(t), err)
				}
				return
			}
			want := []string{"backup-1", "backup-2", asked[1-tc.lostAt]}
			slices.Sort(want)
			if got := labelsOf(r.head(t)); !slices.Equal(got, want) || len(r.old.co.posted) != 1 || r.mode(t) != machine.Done {
				t.Errorf("the head holds %v after %d records, in mode %q, want %v, 1 record and done", got, len(r.old.co.posted), r.mode(t), want)
			}
		})
	}
}

func staleReadKeys(d *policydoc.Doc) {
	var reads []policydoc.ReadKey
	for _, k := range d.ReadKeys.All() {
		k.Device = "backup-1"
		reads = append(reads, k)
	}
	d.ReadKeys = policydoc.NewList(reads...)
}

func TestASecondRecoveryFromTheSameBackupDropsTheOldReadKeyAndKeepsTheBackup(t *testing.T) {
	t.Parallel()
	r := newRecovery(t, staleReadKeys)
	if err := r.recoverAll(t); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	head := r.head(t)
	if got, want := labelsOf(head), []string{"backup-1", "backup-2", "mac", "phone"}; !slices.Equal(got, want) {
		t.Errorf("the head holds the admin keys %v, want every one of %v", got, want)
	}
	if got, want := readKeysOf(head), []string{"backup-1:" + r.state(t).ReadKey}; !slices.Equal(got, want) {
		t.Errorf("the head holds the read keys %v, want this device's alone, %v", got, want)
	}
	if len(r.old.co.posted) != 0 || len(r.old.co.requests) != 2 || r.mode(t) != machine.Done {
		t.Errorf("the run posted %d records and %d policies and left mode %q, want no record, the first policy and 1 more, and done", len(r.old.co.posted), len(r.old.co.requests), r.mode(t))
	}
}

func TestChooseLostTakesOnlyTheDevicesThatTheOwnerSaysAreLost(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		devices  []string
		stale    bool
		recorded []string
		answers  string
		lost     []string
		asked    int
		refused  bool
	}{
		{name: "a single device that the owner says is not lost", devices: []string{"mac"}, answers: "n\n", asked: 1, refused: true},
		{name: "a device that the owner says is not lost, and the stale read key of an earlier recovery", devices: []string{"mac"}, stale: true, answers: "n\ny\n", asked: 1, refused: true},
		{name: "a no to the first device and a yes to the second", devices: []string{"mac", "phone"}, answers: "n\ny\n", lost: []string{"phone"}, asked: 2},
		{name: "a head with only the backup's own read key", stale: true},
		{name: "a rerun whose lost device is recorded", devices: []string{"mac", "phone"}, recorded: []string{"phone"}, lost: []string{"phone"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc, backup := lostChoiceHead(t, tc.devices, tc.stale)
			var s keys.State
			for _, label := range tc.recorded {
				if err := s.RecordLost(policydoc.AdminKey{Key: adminKeyLine(t, doc, label), Label: label}); err != nil {
					t.Fatal(err)
				}
			}
			var asked bytes.Buffer
			p := Publisher{Admin: keys.Admin{In: bufio.NewReader(strings.NewReader(tc.answers)), Err: &asked}}
			lost, err := p.chooseLost(doc, backup, &s)
			var got []string
			for _, k := range lost {
				got = append(got, k.Label)
			}
			if !slices.Equal(got, tc.lost) {
				t.Errorf("chooseLost took %v as lost, want %v", got, tc.lost)
			}
			if n := strings.Count(asked.String(), "Is the device of the admin key"); n != tc.asked {
				t.Errorf("the owner was asked %d questions, in %q, want %d", n, asked.String(), tc.asked)
			}
			if !tc.refused {
				if err != nil {
					t.Errorf("chooseLost = %v, want no error", err)
				}
				return
			}
			if !errors.Is(err, errNoLostDevice) {
				t.Fatalf("chooseLost = %v, want %v", err, errNoLostDevice)
			}
			for _, say := range []string{`"mac" all remain`, "nothing was pinned, published or removed", "tlmaccess device add"} {
				if !strings.Contains(err.Error(), say) {
					t.Errorf("the refusal %q lacks %q", err, say)
				}
			}
			if len(s.RecoveryLost) != 0 || s.RecoveryChosen {
				t.Errorf("the state records %v as lost with the choice made: %v, want nothing recorded", s.RecoveryLost, s.RecoveryChosen)
			}
		})
	}
}

func lostChoiceHead(t *testing.T, devices []string, stale bool) (policydoc.Doc, policydoc.AdminKey) {
	t.Helper()
	backup := policydoc.AdminKey{Key: newKeyLine(t), Label: "backup-1", Kind: "software"}
	admins, reads := []policydoc.AdminKey{backup}, []policydoc.ReadKey{}
	for _, label := range devices {
		admins = append(admins, policydoc.AdminKey{Key: newKeyLine(t), Label: label, Kind: "software"})
		reads = append(reads, policydoc.ReadKey{Key: p384LineOf(t), Device: label})
	}
	if stale {
		reads = append(reads, policydoc.ReadKey{Key: p384LineOf(t), Device: backup.Label})
	}
	return policydoc.Doc{AdminKeys: policydoc.NewList(admins...), ReadKeys: policydoc.NewList(reads...)}, backup
}

func recoveredWithTheMacLeft(t *testing.T) (*recoveryWorld, string) {
	t.Helper()
	r := newRecovery(t, func(d *policydoc.Doc) {
		d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), policydoc.ReadKey{Key: p384LineOf(t), Device: "mac"})...)
	})
	phone := adminKeyLine(t, r.head(t), "phone")
	var first []string
	for _, label := range candidates(r.head(t)) {
		first = append(first, "n")
		if label == "phone" {
			first[len(first)-1] = "y"
		}
	}
	r.answer(append(first, "n", "y", "y", "y")...)
	if err := r.recoverNow(t); err != nil {
		t.Fatalf("the first run: %v", err)
	}
	if got, want := labelsOf(r.head(t)), []string{"backup-1", "backup-2", "mac"}; !slices.Equal(got, want) || len(candidates(r.head(t))) != 1 {
		t.Fatalf("the first run left the admin keys %v and the devices %v, want %v and the mac alone", got, candidates(r.head(t)), want)
	}
	if got := r.state(t).RecoveryLost; len(got) != 0 {
		t.Fatalf("the finished recovery still records %v as lost, want none", got)
	}
	return r, phone
}

func TestANewRecoveryAfterAFinishedOneTrustsNoAnswerItLeft(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		leave func(t *testing.T, r *recoveryWorld, s *keys.State) error
	}{
		{"a record of a lost key", func(t *testing.T, r *recoveryWorld, s *keys.State) error {
			return s.RecordLost(policydoc.AdminKey{Key: adminKeyLine(t, r.head(t), "mac"), Label: "mac"})
		}},
		{"a choice of sign-in methods", func(_ *testing.T, _ *recoveryWorld, s *keys.State) error {
			return s.RecordMethods([]keys.ShownMethod{shownOf(googleMethod())})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, _ := recoveredWithTheMacLeft(t)
			s := r.state(t)
			if err := tc.leave(t, r, &s); err != nil {
				t.Fatal(err)
			}
			if err := keys.Save(r.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			if err := machine.Write(r.paths.Mode, machine.Stored{}); err != nil {
				t.Fatal(err)
			}
			r.answer("n")
			r.out.Reset()
			if err := r.recoverNow(t); !errors.Is(err, errNoLostDevice) {
				t.Fatalf("the new recovery = %v, want %v", err, errNoLostDevice)
			}
			after := r.state(t)
			if !strings.Contains(r.out.String(), "Is the device of the admin key") || !slices.Contains(labelsOf(r.head(t)), "mac") || len(after.RecoveryLost) != 0 || after.RecordedMethods() != nil {
				t.Errorf("the new recovery left the admin keys %v, the record %v and the choice %+v, and asked:\n%s\nwant the mac asked about, kept, no record and no choice", labelsOf(r.head(t)), after.RecoveryLost, after.RecordedMethods(), r.out)
			}
		})
	}
}

func TestARerunAfterTheLostKeyWasRevokedRevokesNothingElse(t *testing.T) {
	t.Parallel()
	r, phone := recoveredWithTheMacLeft(t)
	r.stopBeforeDone(t, phone, "phone")
	records, policies := len(r.old.co.posted), len(r.old.co.requests)
	r.answer()
	r.out.Reset()
	if err := r.recoverNow(t); err != nil {
		t.Fatalf("the rerun: %v", err)
	}
	if strings.Contains(r.out.String(), "Is the device of the admin key") {
		t.Errorf("the rerun asked which device was lost, which its record answers:\n%s", r.out)
	}
	if got, want := labelsOf(r.head(t)), []string{"backup-1", "backup-2", "mac"}; !slices.Equal(got, want) || len(r.old.co.posted) != records || len(r.old.co.requests) != policies || r.mode(t) != machine.Done {
		t.Errorf("the rerun left the admin keys %v, %d records and %d policies, in mode %q, want %v, %d, %d and done", got, len(r.old.co.posted), len(r.old.co.requests), r.mode(t), want, records, policies)
	}
	if !strings.Contains(r.out.String(), "Your other admin keys, mac, backup-2, stay") {
		t.Errorf("the rerun did not tell the owner that the mac stays:\n%s", r.out)
	}
}

func adminKeyLine(t *testing.T, doc policydoc.Doc, label string) string {
	t.Helper()
	for _, k := range doc.AdminKeys.All() {
		if k.Label == label {
			return k.Key
		}
	}
	t.Fatalf("the head holds no admin key called %s", label)
	return ""
}

func (r *recoveryWorld) stopBeforeDone(t *testing.T, line, label string) {
	t.Helper()
	s := r.state(t)
	if err := s.RecordLost(policydoc.AdminKey{Key: line, Label: label}); err != nil {
		t.Fatal(err)
	}
	if err := keys.Save(r.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
	if err := machine.SetState(r.paths.Mode, machine.Owner, machine.Started); err != nil {
		t.Fatal(err)
	}
}

func TestARerunAfterAnExpiredHeadAndARepublishRevokesTheLostKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		answers []string
		is      error
	}{
		{"yes at the candidate", []string{"y", "y", "y", "y", "y"}, nil},
		{"Enter at the candidate", []string{""}, errNoLostDevice},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRecovery(t, expiresUp)
			asked := candidates(r.head(t))
			if len(asked) != 1 {
				t.Fatalf("the head names %v as devices, want 1", asked)
			}
			lapsed := time.Unix(r.head(t).Expires, 0).Add(24 * time.Hour)
			r.admin.Now = func() time.Time { return lapsed }
			r.old.co.now = r.admin.Now
			r.answer()
			if err := r.recoverNow(t); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the first run = %v, want the setup to wait", err)
			}
			r.admin.In = strings.NewReader("y\ny\ny\n")
			if err := (Publisher{Admin: r.admin, Life: DefaultLife, Republish: true, Verifier: r.old.verifier}).Publish(t.Context()); err != nil {
				t.Fatalf("the republish: %v", err)
			}
			if got := r.state(t); got.ReadKeyStaged || !slices.Contains(labelsOf(r.head(t)), asked[0]) {
				t.Fatalf("the republish left the read key staged (%v) and the admin keys %v, want the read key in the head and %s among the keys", got.ReadKeyStaged, labelsOf(r.head(t)), asked[0])
			}
			r.answer(tc.answers...)
			err := r.recoverNow(t)
			if !errors.Is(err, tc.is) || (tc.is == nil && err != nil) {
				t.Fatalf("the rerun = %v, want %v", err, tc.is)
			}
			wantMode, wantKept := machine.Done, false
			if tc.is != nil {
				wantMode, wantKept = machine.Started, true
			}
			if got := slices.Contains(labelsOf(r.head(t)), asked[0]); got != wantKept || r.mode(t) != wantMode {
				t.Errorf("the head still holds %s: %v, and the mode is %q, want %v and %q", asked[0], got, r.mode(t), wantKept, wantMode)
			}
		})
	}
}

func TestARefusedRevokeClearsTheChoiceAndTheRerunAsksAgain(t *testing.T) {
	t.Parallel()
	r := newRecovery(t, expiresUp)
	asked := candidates(r.head(t))
	if len(asked) != 1 {
		t.Fatalf("the head names %v as devices, want 1", asked)
	}
	r.answer("y", "n")
	err := r.recoverNow(t)
	if err == nil || !errors.Is(err, errRevokeNotConfirmed) {
		t.Fatalf("the first run = %v, want the refusal of the revoke", err)
	}
	if !strings.Contains(err.Error(), "asks again which device was lost") {
		t.Errorf("the refusal %q does not say that the rerun asks again", err)
	}
	if got := r.state(t).RecoveryLost; len(got) != 0 || !slices.Contains(labelsOf(r.head(t)), asked[0]) || r.mode(t) != machine.Started {
		t.Fatalf("the first run left the record %v, the admin keys %v and the mode %q, want no record, %s among the keys and started", got, labelsOf(r.head(t)), r.mode(t), asked[0])
	}
	r.answer("")
	r.out.Reset()
	if err := r.recoverNow(t); !errors.Is(err, errNoLostDevice) {
		t.Fatalf("the rerun = %v, want %v", err, errNoLostDevice)
	}
	if !strings.Contains(r.out.String(), "Is the device of the admin key") || !slices.Contains(labelsOf(r.head(t)), asked[0]) {
		t.Errorf("the rerun left the admin keys %v and said:\n%s\nwant the device asked about again and kept", labelsOf(r.head(t)), r.out)
	}
}

func TestARecoveryUnderAnotherStateDirectoryTouchesNothingOutsideIt(t *testing.T) {
	t.Parallel()
	r := newRecovery(t, expiresUp)
	decoy := r.paths.Owner
	if err := os.MkdirAll(decoy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(decoy, "decoy"), []byte("another account's state"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.paths.Owner = filepath.Join(t.TempDir(), "elsewhere")
	if err := r.recoverAll(t); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if s := r.state(t); s.Head == nil || s.Head.Version != 3 || r.mode(t) != machine.Done || slices.Contains(labelsOf(r.head(t)), "phone") {
		t.Errorf("the run left the state %+v in mode %q, want a published account at version 3 without phone, and done", s, r.mode(t))
	}
	entries, err := os.ReadDir(decoy)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "decoy" {
		t.Errorf("the default state directory holds %v, want only what was there before", entries)
	}
}

func (w *world) countAsks(t *testing.T) func() int {
	t.Helper()
	before := w.askpassAsked(t)
	return func() int { return w.askpassAsked(t) - before }
}

func TestARecoveryAsksForTheBackupPassphraseOncePerThingItSigns(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		edit    func(*policydoc.Doc)
		methods []*ownerv1.SignInMethod
		asked   int
	}{
		{"a lost device", expiresUp, nil, 4},
		{"no lost device", staleReadKeys, nil, 3},
		{"no lost device and a sign-in method dropped", staleReadKeys, []*ownerv1.SignInMethod{googleMethod()}, 4},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRecovery(t, tc.edit)
			r.old.co.serveMethods(tc.methods)
			asked := r.old.countAsks(t)
			if err := r.recoverAll(t); err != nil {
				t.Fatalf("Recover: %v", err)
			}
			if got := asked(); got != tc.asked {
				t.Errorf("the backup's passphrase was asked for %d times, want %d", got, tc.asked)
			}
			if left, _, _ := r.old.co.methodsNow(); len(left) != 0 || r.mode(t) != machine.Done {
				t.Errorf("the service lists %d methods with the mode %v, want none and a done mode", len(left), r.mode(t))
			}
		})
	}
}

func TestARecoveryIsDoneOnlyWhenTheServiceTookThePolicyThatLacksTheLostKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		edits   []func(*policydoc.Doc)
		prepare func(r *recoveryWorld)
		is      error
		heal    func(r *recoveryWorld)
	}{
		{name: "a service that is down for the policy", edits: []func(*policydoc.Doc){expiresUp},
			prepare: func(r *recoveryWorld) { r.old.co.downPublish.Store(true) },
			heal:    func(r *recoveryWorld) { r.old.co.downPublish.Store(false) }},
		{name: "a change that waits for a 2nd admin key", edits: []func(*policydoc.Doc){func(d *policydoc.Doc) { d.AdminThreshold = 2 }}, is: ErrChangeWaits},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRecovery(t, tc.edits...)
			if tc.prepare != nil {
				tc.prepare(r)
			}
			err := r.recoverAll(t)
			if err == nil || !AfterRecord(err) || (tc.is != nil && !errors.Is(err, tc.is)) {
				t.Fatalf("Recover = %v, want an error after the record that is %v", err, tc.is)
			}
			if s := r.state(t); s.Head == nil || s.Head.Version != 2 || !s.ReadKeyStaged || r.mode(t) != machine.Started || len(r.old.co.requests) != 1 {
				t.Fatalf("the run left the head at %+v, the read key staged = %v, mode %q and %d policies taken, want version 2, staged, started and the first policy alone", s.Head, s.ReadKeyStaged, r.mode(t), len(r.old.co.requests))
			}
			if !strings.Contains(r.out.String(), "Run tlmaccess init --recover again with the same flags") {
				t.Errorf("the owner was not told how to go on:\n%s", r.out)
			}
			var posted []string
			for _, e := range r.old.co.posted {
				posted = append(posted, bundle.RecordID(e.GetObject()))
			}
			if got := r.state(t).KeptIDs(); !slices.Equal(got, posted) {
				t.Errorf("the state keeps the IDs %v of the records, want the IDs %v of those that the service took", got, posted)
			}
			if tc.heal == nil {
				return
			}
			tc.heal(r)
			r.out.Reset()
			if err := r.recoverAll(t); err != nil {
				t.Fatalf("the rerun: %v", err)
			}
			if strings.Contains(r.out.String(), "Is the device of the admin key") {
				t.Errorf("the rerun asked which device was lost, which the record of the first run answers:\n%s", r.out)
			}
			if s := r.state(t); s.Head == nil || s.Head.Version != 3 || s.ReadKeyStaged || r.mode(t) != machine.Done || slices.Contains(labelsOf(r.head(t)), "phone") || len(s.RecoveryKept) != 0 {
				t.Errorf("the rerun left the head at %+v, mode %q, the kept IDs %v and the admin keys %v, want version 3 without phone, no kept ID, and done", s.Head, r.mode(t), s.RecoveryKept, labelsOf(r.head(t)))
			}
		})
	}
}

type hostRecovery struct {
	*recoveryWorld
	backup, tablet ssh.Signer
}

func newHostRecovery(t *testing.T, hostNames ...string) *hostRecovery {
	t.Helper()
	tablet, tabletLine := ed25519Signer(t)
	narrowing, sync := keyLineOf(t), p384LineOf(t)
	var pairs []policydoc.Entry[policydoc.Host]
	for _, name := range hostNames {
		pairs = append(pairs, policydoc.Entry[policydoc.Host]{Name: name})
	}
	r := newRecovery(t, func(d *policydoc.Doc) {
		d.Hosts = entries(t, pairs...)
		d.NarrowingKey, d.SyncKeys = narrowing, policydoc.NewList(sync)
		d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: tabletLine, Label: "tablet", Kind: "software"})...)
	})
	r.old.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	raw, err := os.ReadFile(r.old.backupFile)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := ssh.ParsePrivateKeyWithPassphrase(raw, []byte(backupPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	return &hostRecovery{recoveryWorld: r, backup: backup, tablet: tablet}
}

func (h *hostRecovery) serve(t *testing.T, name string, certBy, docBy ssh.Signer) {
	t.Helper()
	head := h.head(t)
	all, err := policy.HeadGrants(head)
	if err != nil || len(all) == 0 {
		t.Fatalf("HeadGrants = %d documents, %v, want 1 for each host", len(all), err)
	}
	i := slices.IndexFunc(all, func(g policy.HostGrants) bool { return g.Server == name })
	if i < 0 {
		t.Fatalf("the head compiles no grants document for %s", name)
	}
	g := all[i].Grants
	entry, _ := head.Hosts.Get(name)
	keyID, principals := hosts.CertNames(name, entry)
	now := h.admin.Now()
	hostKey, _ := ed25519Signer(t)
	cert := &ssh.Certificate{
		Key: hostKey.PublicKey(), CertType: ssh.HostCert, KeyId: keyID, ValidPrincipals: principals,
		ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Hour).Unix()), //nolint:gosec // G115: the clock is positive
	}
	if err := cert.SignCert(rand.Reader, certBy); err != nil {
		t.Fatal(err)
	}
	g.HostCert = lineOf(cert)
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(h.old.phone, bundle.NamespaceGrants, raw)
	if err != nil {
		t.Fatal(err)
	}
	report, _ := p384Signer(t)
	keyDoc, err := hostcert.NewKeyDoc(tenant, name, report.PublicKey(), now)
	if err != nil {
		t.Fatal(err)
	}
	docSig, err := sshsig.Sign(docBy, hostreport.NamespaceHostKey, keyDoc)
	if err != nil {
		t.Fatal(err)
	}
	h.old.co.mu.Lock()
	defer h.old.co.mu.Unlock()
	if h.old.co.chains == nil {
		h.old.co.chains = map[string][]*commonv1.Entry{}
	}
	if h.old.co.hostKeys == nil {
		h.old.co.hostKeys = map[string]*commonv1.Signed{}
	}
	if h.old.co.reportKeys == nil {
		h.old.co.reportKeys = map[string]ssh.Signer{}
	}
	h.old.co.chains[name] = []*commonv1.Entry{{Object: raw, Sigs: [][]byte{sig}}}
	h.old.co.hostKeys[name] = &commonv1.Signed{Payload: keyDoc, Sig: docSig}
	h.old.co.reportKeys[name] = report
}

func (r *recoveryWorld) pinned(t *testing.T) []string {
	t.Helper()
	store, err := hosts.Load(r.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	return slices.Sorted(maps.Keys(store))
}

func TestARecoveryPinsOnlyWhatTheKeysThatStayVouchFor(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		hosts    []string
		serve    func(t *testing.T, h *hostRecovery)
		pinned   []string
		unpinned map[string]error
		rerun    bool
	}{
		{name: "a certificate that only the lost key signed", hosts: []string{"web1", "web2"}, serve: func(t *testing.T, h *hostRecovery) {
			h.serve(t, "web1", h.old.phone, h.backup)
			h.serve(t, "web2", h.backup, h.backup)
		}, pinned: []string{"web2"}, unpinned: map[string]error{"web1": ErrCertTainted}},
		{name: "a key document that only a key that the lost key added signed", hosts: []string{"web1", "web2"}, serve: func(t *testing.T, h *hostRecovery) {
			h.serve(t, "web1", h.backup, h.tablet)
			h.serve(t, "web2", h.backup, h.backup)
		}, pinned: []string{"web2"}, unpinned: map[string]error{"web1": ErrKeyDocTainted}},
		{name: "a host with no grants document among 2 that have one", hosts: []string{"web1", "web2", "web3"}, serve: func(t *testing.T, h *hostRecovery) {
			h.serve(t, "web1", h.backup, h.backup)
			h.serve(t, "web3", h.backup, h.backup)
		}, pinned: []string{"web1", "web3"}, unpinned: map[string]error{"web2": ErrNoGrants}},
		{name: "a rerun that finds its own pins", hosts: []string{"web1", "web2"}, rerun: true, serve: func(t *testing.T, h *hostRecovery) {
			h.serve(t, "web1", h.backup, h.backup)
			h.serve(t, "web2", h.backup, h.backup)
		}, pinned: []string{"web1", "web2"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHostRecovery(t, tc.hosts...)
			tc.serve(t, h)
			if tc.rerun {
				h.old.co.downPublish.Store(true)
				if err := h.recoverAll(t); err == nil {
					t.Fatal("the first run ended with the service down for the policy")
				}
				h.old.co.downPublish.Store(false)
				h.out.Reset()
			}
			if err := h.recoverAll(t); err != nil {
				t.Fatalf("Recover: %v", err)
			}
			if got := h.pinned(t); !slices.Equal(got, tc.pinned) {
				t.Errorf("hosts.json holds %v, want %v", got, tc.pinned)
			}
			out := h.out.String()
			for host, why := range tc.unpinned {
				if !strings.Contains(out, "  "+host+": ") || !strings.Contains(out, why.Error()) {
					t.Errorf("the output does not list %s with %q:\n%s", host, why, out)
				}
			}
			if len(tc.unpinned) == 0 != !strings.Contains(out, "These servers are not pinned") || !strings.Contains(out, "tlmaccess host add NAME --fingerprint FP") == (len(tc.unpinned) > 0) {
				t.Errorf("the advice to pin by hand is there = %v, want it only for a host that is not pinned:\n%s", strings.Contains(out, "tlmaccess host add NAME --fingerprint FP"), out)
			}
			if h.mode(t) != machine.Done {
				t.Errorf("the owner mode is %q, want done, because an unpinned host is no failure", h.mode(t))
			}
			if got, want := labelsOf(h.head(t)), []string{"backup-1", "backup-2", "mac"}; !slices.Equal(got, want) {
				t.Errorf("the head holds the admin keys %v, want %v: the lost phone and the tablet that only its version added are gone", got, want)
			}
			lostLine := lineOf(h.old.phone.PublicKey())
			for server, g := range h.old.sent(t, 0) {
				for _, k := range g.AdminKeys.All() {
					if names.SameKey(k, lostLine) {
						t.Errorf("the grants document of %s still has the lost key as an admin key", server)
					}
				}
			}
			for _, pinnedHost := range tc.pinned {
				if _, sent := h.old.sent(t, 0)[pinnedHost]; !sent {
					t.Errorf("no grants document was sent for the pinned host %s", pinnedHost)
				}
			}
		})
	}
}

func TestARecoveryEndsByNamingEachServerWhoseKeyDocumentItDropsAndTheStepsOnce(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		hosts        []string
		serve        func(t *testing.T, h *hostRecovery)
		named        []string
		pinLine, add string
	}{
		{name: "2 servers whose document the recovery drops and 1 whose document stays", hosts: []string{"web1", "web2", "web3"}, serve: func(t *testing.T, h *hostRecovery) {
			h.serve(t, "web1", h.backup, h.old.phone)
			h.serve(t, "web2", h.backup, h.tablet)
			h.serve(t, "web3", h.backup, h.backup)
		}, named: []string{"web1", "web2"}, pinLine: "To pin web1 and web2, take these steps for each server:", add: "To add web1 and web2 again, so that they can report, go on for each of them:"},
		{name: "1 server whose document no admin key signed", hosts: []string{"web1"}, serve: func(t *testing.T, h *hostRecovery) {
			stranger, _ := ed25519Signer(t)
			h.serve(t, "web1", h.backup, stranger)
		}, named: []string{"web1"}, pinLine: "To pin web1, take these steps:", add: "To add web1 again, so that it can report, go on:"},
		{name: "3 servers", hosts: []string{"web1", "web2", "web3"}, serve: func(t *testing.T, h *hostRecovery) {
			h.serve(t, "web1", h.backup, h.old.phone)
			h.serve(t, "web2", h.backup, h.tablet)
			h.serve(t, "web3", h.backup, h.old.phone)
		}, named: []string{"web1", "web2", "web3"}, pinLine: "To pin web1, web2 and web3, take these steps for each server:", add: "To add web1, web2 and web3 again, so that they can report, go on for each of them:"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHostRecovery(t, tc.hosts...)
			tc.serve(t, h)
			if err := h.recoverAll(t); err != nil {
				t.Fatalf("Recover: %v", err)
			}
			out := h.out.String()
			if !strings.Contains(out, "Your account is recovered") {
				t.Fatalf("the run did not end in recovered:\n%s", out)
			}
			for _, host := range tc.hosts {
				want := btoi(slices.Contains(tc.named, host))
				if got := strings.Count(out, host+" keeps your access rules"); got != want {
					t.Errorf("the output names %s as one that can't report %d times, want %d:\n%s", host, got, want, out)
				}
			}
			for _, line := range []string{"ssh-keygen -lf", "tlmaccess host remove NAME", tc.pinLine, tc.add} {
				if got := strings.Count(out, line); got != 1 {
					t.Errorf("the output holds %q %d times, want 1:\n%s", line, got, out)
				}
			}
		})
	}
}

func TestAServerWhoseKeyDocumentCannotBeReadOrStoppedCountingIsNamedToBeAddedAgainAndOneWithNoneIsNot(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		fail func(co *coordinatorFake)
		want []keyDocHost
	}{
		{name: "the service is down for the read", fail: func(co *coordinatorFake) { co.down.Store(true) }, want: []keyDocHost{{name: "web1", unread: true}}},
		// A document that stopped counting still holds the server's grants, and GetHostKey answers not_found for it.
		{name: "the service holds no document that counts, and serves the server's grants", fail: func(co *coordinatorFake) {
			co.mu.Lock()
			defer co.mu.Unlock()
			co.hostKeys["web1"] = nil
		}, want: []keyDocHost{{name: "web1"}}},
		{name: "the service holds no document and no grants for the server, whose add did not finish", fail: func(co *coordinatorFake) {
			co.mu.Lock()
			defer co.mu.Unlock()
			co.hostKeys["web1"], co.chains["web1"] = nil, nil
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHostRecovery(t, "web1")
			h.serve(t, "web1", h.backup, h.backup)
			p, s := h.old.publisher(), h.old.state(t)
			service, err := s.Service()
			if err != nil {
				t.Fatal(err)
			}
			readKey, err := p.Admin.OpenReadKey(h.old.context(t), h.old.paths.Owner, s)
			if err != nil {
				t.Fatal(err)
			}
			c := pinCall{paths: h.old.paths, service: service, s: &s, read: readKey.Read, head: h.old.followed(t), verifier: h.old.verifier}
			tc.fail(h.old.co)
			got := p.hostsToAddAgain(t.Context(), c, []string{"web1"})
			if !slices.Equal(got, tc.want) {
				t.Fatalf("hostsToAddAgain = %v, want %v", got, tc.want)
			}
			var out bytes.Buffer
			tellUnpinned(&out, []string{"web1"}, got)
			unread := len(tc.want) > 0 && tc.want[0].unread
			if has := strings.Contains(out.String(), "Tilism Access couldn't read its record, so add it again to be sure that it can report"); has != unread {
				t.Errorf("the end says that Tilism Access could not read the record = %v, want %v:\n%s", has, unread, out.String())
			}
			if has := strings.Contains(out.String(), "tlmaccess host remove NAME"); has != (len(tc.want) > 0) {
				t.Errorf("the end names the step that adds the server again = %v, want %v:\n%s", has, len(tc.want) > 0, out.String())
			}
		})
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestARerunAfterTheHeadDroppedTheBackupKeyIsRefusedAsTheServiceRefusesTheKey(t *testing.T) {
	t.Parallel()
	r := newRecovery(t, expiresUp)
	r.old.co.downPublish.Store(true)
	if err := r.recoverAll(t); err == nil {
		t.Fatal("the first run ended with the service down for the policy")
	}
	r.old.phonePublishes(t, func(d *policydoc.Doc) { withoutAdmin(d, "backup-1") })
	r.answer("y", "y", "y")
	err := r.recoverNow(t)
	if !errors.Is(err, errBackupRefused) || len(r.old.co.posted) != 1 || r.mode(t) != machine.Started {
		t.Errorf("the rerun = %v with %d records posted in mode %q, want the refusal of the backup's token, only the first run's record and started", err, len(r.old.co.posted), r.mode(t))
	}
}
