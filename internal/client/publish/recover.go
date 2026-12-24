package publish

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/join"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/localstore"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/client/policyarchive"
	"github.com/tilism-labs/tlmaccess/internal/client/recovery"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

var errRecoverNoTerminal = errors.New("recovering asks you to confirm the account and to unlock your backup key, which needs a terminal. Run tlmaccess init --recover in one")

var errRecoverNotConfirmed = errors.New("not confirmed, so nothing was written. Run tlmaccess init --recover again with the account that you want to recover")

// errBackupRefused is the coordination service's refusal of the read token that the backup key signed. The service answers
// the same way to a dropped key, a wrong clock and a wrong account, so the message names the three and does not claim
// which it is.
var errBackupRefused = errors.New("the coordination service refused the read token of your backup key, and it answers the same way to a key that the account's head no longer holds, to a clock that is wrong, and to an account that is not the one you named. Check this device's clock and the 3 --confirm flags. If they are right, an owner may have revoked this backup key, and so may someone who holds an admin key of the account: ask an owner device that you still have whether it did, or recover with another backup key")

// errRecordOfAnotherAnchor is an earlier recovery's follower record that started from another key list. It is never
// replaced, because the record is the trust that this device holds.
var errRecordOfAnotherAnchor = errors.New("an earlier tlmaccess init --recover on this device started from another key list. Run it with another state directory (tlmaccess --state DIR)")

var errNoLostDevice = errors.New("you did not choose any of those devices as lost")

// Recover sets this device up as an owner of the account that the confirm flags name, from the backup key in FILE, and
// publishes the policy that drops the key of the lost device. Everything the coordination service says is held to what the
// backup key signed, and nothing is written before the account is confirmed and the key passes its check.
func (p Publisher) Recover(ctx context.Context, in machine.SetupInput) error {
	var backupStore []byte
	var shown localstore.Backup
	if in.RecoverFrom != "" {
		raw, b, err := localstore.OpenBackup(in.RecoverFrom)
		if err != nil {
			return err
		}
		backupStore, shown, in.Confirmed = raw, b, machine.ConfirmedAccount{Tenant: b.Tenant, URL: svc.LocalURL, Pin: svc.LocalPin}
	}
	acct, err := keys.LocalAccount(in.Confirmed.Tenant), error(nil)
	if backupStore == nil {
		acct, err = keys.AccountOf(in.Confirmed.Tenant, in.Confirmed.URL, in.Confirmed.Pin)
	}
	if err != nil {
		return fmt.Errorf("the account to recover: %w", err)
	}
	service, err := acct.Service()
	if err != nil {
		return fmt.Errorf("the account to recover: %w", err)
	}
	if !p.Admin.Terminal {
		return errRecoverNoTerminal
	}
	// The key revoke and the publish find the owner state through the Admin, whose bound program has no --state, so
	// they would act on the default directory while this run writes to in.Paths.Owner.
	p.Admin.State = in.Paths.Owner
	p.Admin = p.Admin.ShareTokens()
	// The confirmations here and those of a key revoke and a publish read 1 buffer, so that a piped answer is not swallowed by
	// the first of them.
	p.Admin.In = bufio.NewReader(p.Admin.In)
	a := p.Admin
	if backupStore != nil {
		sayBackup(a.Err, acct.Tenant, shown)
	} else {
		say(a.Err, "This recovers the account\n  tenant  %s\n  service %s\n  pin     %s\n", acct.Tenant, acct.URL, acct.Pin)
	}
	switch yes, err := a.Confirm(bufio.NewReader(a.In), "Is that your account?"); {
	case err != nil:
		return err
	case !yes:
		return errRecoverNotConfirmed
	}
	key, err := a.RecoveryKey(ctx, in.RecoverKey)
	if err != nil {
		return err
	}
	backup, err := names.KeyLine(key.Pub)
	if err != nil {
		return err
	}
	// The backup's store answers every call below that a service would, so it goes in place before the first, once the
	// recovery key is shown to have signed it.
	if backupStore != nil {
		// A backup is restored only onto a fresh directory or a recovery of its own account, never over another account,
		// which includes the same tenant at a service, before its store is written.
		if have, err := keys.Load(in.Paths.Owner); err != nil {
			return err
		} else if _, err := have.CheckRecoverable(acct, backup); err != nil {
			return err
		}
		if err := p.importBackup(ctx, in.Paths, backupStore, backup); err != nil {
			return err
		}
	}
	plan, err := p.recoverUnderLock(ctx, in, acct, service, key, backup)
	if err != nil {
		return err
	}
	// A key revoke and a publish take the mode and owner locks themselves, so this run lets the mode lock go; the mode stays
	// started until [Publisher.recovered] retakes it.
	_ = in.Lock.Release()
	if len(plan.lost) == 0 && plan.publish {
		if err := p.Publish(ctx); err != nil {
			return p.unfinished(err)
		}
	}
	// Each revoke reviews the versions of the devices that follow it as well, because its publish moves the anchor of the next
	// walk past them.
	for i, label := range plan.lost {
		if err := p.revokeKeyBefore(ctx, label, plan.lost[i+1:]); err != nil {
			if errors.Is(err, errRevokeNotConfirmed) {
				return p.askAgain(err)
			}
			return p.unfinished(err)
		}
	}
	return p.recovered(ctx, in, plan, key)
}

// askAgain ends a recovery whose owner refused the confirmation of a key revoke, and clears the recorded choice of the lost
// device in 1 state write so that the rerun asks again. A record that can't be cleared is told, because the rerun then holds to
// the choice.
func (p Publisher) askAgain(err error) error {
	clearErr := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		s.ClearRecoveryLost()
		return keys.Saved(p.Admin.Err, keys.Save(paths.Owner, *s))
	})
	if clearErr != nil {
		return fmt.Errorf("%w. The recovery is not finished, and the device that you chose as lost could not be forgotten, so the rerun of tlmaccess init --recover with the same flags holds to it: %w", err, clearErr)
	}
	return fmt.Errorf("%w. The recovery is not finished: run tlmaccess init --recover again with the same flags, which asks again which device was lost", err)
}

// sayBackup shows what a backup holds before the owner confirms it: its age and policy version, and every pin that the
// recovery will trust as the owner's own record, since a pin that someone changed in the file vouches for their machine.
func sayBackup(w io.Writer, tenant string, b localstore.Backup) {
	say(w, "This recovers the account %s, with no service, from your backup of %s, which holds version %d of your policy.\n",
		tenant, b.Exported.Format("2006-01-02 15:04 UTC"), b.Version)
	if len(b.Pins) == 0 {
		say(w, "It pins no server.\n")
	} else {
		say(w, "It pins %s. Check each fingerprint against the server's own (%s) if the file was ever out of your hands. A server added after the backup is pinned by hand.\n",
			strings.Join(b.Pins, ", "), hosts.KeyCommand)
	}
}

// importBackup puts the backup raw in place under paths once it holds a list of the owner's keys that recovery signed.
func (p Publisher) importBackup(ctx context.Context, paths localstate.Paths, raw []byte, recovery ssh.PublicKey) error {
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return err
	}
	if err := localstore.CheckBackup(ctx, raw, v, recovery); err != nil {
		return err
	}
	return localstore.Import(ctx, paths.Owner, raw)
}

// unfinished says that the recovery goes on with the same command, and returns err.
func (p Publisher) unfinished(err error) error {
	say(p.Admin.Out, "The recovery is not finished. Run tlmaccess init --recover again with the same flags to go on from here.\n")
	return err
}

type recoveryPlan struct {
	lost    []string
	publish bool
	// unpinned are the hosts of the head that the survey did not pin, and addAgain are those that the owner adds again, because
	// the recovery leaves their host key document with no admin key to vouch for it, or could not tell.
	unpinned []string
	addAgain []keyDocHost
}

func (p Publisher) recoverUnderLock(ctx context.Context, in machine.SetupInput, acct keys.Account, service *svc.Service, key keys.Key, backup ssh.PublicKey) (recoveryPlan, error) {
	lock, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		return recoveryPlan{}, err
	}
	defer func() { _ = lock.Release() }()
	have, err := keys.Load(in.Paths.Owner)
	if err != nil {
		return recoveryPlan{}, err
	}
	done, err := have.CheckRecoverable(acct, backup)
	if err != nil {
		return recoveryPlan{}, err
	}
	if err := forgetStaleRecord(p.Admin.Err, in.Paths, &have); err != nil {
		return recoveryPlan{}, err
	}
	// The mode is marked only now, so that a refusal above leaves the mode as it was.
	if err := machine.SetState(in.Paths.Mode, machine.Owner, machine.Started); err != nil {
		return recoveryPlan{}, err
	}
	if done {
		say(p.Admin.Out, "This device is already set up from this backup key, so this run goes on from there.\n")
	} else if err := p.setUpFromBackup(ctx, in.Paths, acct, service, key, backup); err != nil {
		return recoveryPlan{}, err
	}
	return p.surveyHead(ctx, in.Paths, backup)
}

// forgetStaleRecord clears the lost-key record and the choice of sign-in methods of have unless the owner mode is started,
// because only a recovery that is still running owns either. The clear is saved before the mode is marked started, so that no
// crash leaves a started mode with a stale record. have is cleared in place, so that a later save of it by the caller keeps the
// clear.
func forgetStaleRecord(w io.Writer, paths localstate.Paths, have *keys.State) error {
	if len(have.RecoveryLost) == 0 && have.RecordedMethods() == nil {
		return nil
	}
	stored, err := machine.Read(paths.Mode)
	if err != nil {
		return err
	}
	if stored[machine.Owner] == machine.Started {
		return nil
	}
	have.ClearRecoveryLost()
	have.LetGoMethods()
	return keys.Saved(w, keys.Save(paths.Owner, *have))
}

// setUpFromBackup is the first part of a recovery. The state is written in an order that a rerun repairs, and the mode is
// the caller's.
func (p Publisher) setUpFromBackup(ctx context.Context, paths localstate.Paths, acct keys.Account, service *svc.Service, key keys.Key, backup ssh.PublicKey) error {
	a := p.Admin
	tokens, err := a.BackupTokens(ctx, key)
	if err != nil {
		return err
	}
	head, err := p.walkFromBackup(ctx, paths, service, acct.Tenant, tokens, backup)
	if err != nil {
		return err
	}
	admin, err := adminKeyOf(head.Doc(), backup)
	if err != nil {
		return err
	}
	file, err := renderHeadPolicy(head)
	if err != nil {
		return err
	}
	s, err := a.RecoveredState(ctx, paths.Owner, key, admin, acct, head.Doc())
	if err != nil {
		return err
	}
	if err := p.saveRecovered(paths, head, file, s); err != nil {
		return err
	}
	say(a.Out, "This device is set up from your backup key %s.\n", admin.Label)
	return nil
}

// renderHeadPolicy is policy.yaml of head, rendered before anything of the state is written.
func renderHeadPolicy(head policydoc.Parsed) ([]byte, error) {
	file, err := policy.Render(head.Doc())
	if err != nil {
		return nil, fmt.Errorf("policy version %d can't be written as policy.yaml, so nothing more was written: %w", head.Doc().Version, err)
	}
	return file, nil
}

// writeHeadPolicy writes file, the policy.yaml of [renderHeadPolicy], to the owner state directory. It is written before
// the state that follows that head, so that a state without its policy.yaml never exists and a rerun repairs what a crash
// left.
func writeHeadPolicy(owner string, file []byte) error {
	return localstate.WriteFile(filepath.Join(owner, policy.FileName), file)
}

// saveRecovered writes s after the follower's record and any key file of s: first file, the policy.yaml of head
// ([renderHeadPolicy]), and last state.json, so that a state without its policy.yaml never exists and a rerun finds no state
// until both are written.
func (p Publisher) saveRecovered(paths localstate.Paths, head policydoc.Parsed, file []byte, s keys.State) error {
	if err := writeHeadPolicy(paths.Owner, file); err != nil {
		return err
	}
	if err := s.Follow(head.Doc(), head.Bytes()); err != nil {
		return err
	}
	return keys.Saved(p.Admin.Err, keys.Save(paths.Owner, s))
}

// surveyHead is the second part of a recovery, under the owner lock: it has the owner say which device was lost, pins the hosts of the head that the
// keys that stay vouch for, and signs and posts nothing. A head that has lapsed ends the run with [machine.ErrSetupWaiting] after the notice, and a
// head that dropped the backup is [errBackupRefused].
func (p Publisher) surveyHead(ctx context.Context, paths localstate.Paths, backup ssh.PublicKey) (recoveryPlan, error) {
	s, err := keys.Load(paths.Owner)
	if err != nil {
		return recoveryPlan{}, err
	}
	service, err := s.Service()
	if err != nil {
		return recoveryPlan{}, err
	}
	read, err := p.Admin.OpenReadKey(ctx, paths.Owner, s)
	if err != nil {
		return recoveryPlan{}, err
	}
	head, v, expired, err := p.followHead(ctx, paths, service, &s, read.Read)
	switch {
	case coordinator.Unauthenticated(err):
		return recoveryPlan{}, fmt.Errorf("%w: %w", errBackupRefused, err)
	case err != nil:
		return recoveryPlan{}, err
	case expired:
		say(p.Admin.Out, "The policy expired at %s. Run tlmaccess publish --republish to renew it, and then tlmaccess init --recover again with the same flags, which pins your servers and revokes the key of the device that you lost.\n", expiryOf(head.Doc()))
		return recoveryPlan{}, machine.ErrSetupWaiting
	}
	doc := head.Doc()
	admin, err := adminKeyOf(doc, backup)
	if err != nil {
		return recoveryPlan{}, err
	}
	stale := deviceReadKeys(doc, admin.Label, s.ReadKey)
	lost, err := p.chooseLost(doc, admin, &s)
	if err != nil {
		return recoveryPlan{}, err
	}
	distrust, _, err := p.distrustedKeys(ctx, paths, service, s, read, head, backup, lost)
	if err != nil {
		return recoveryPlan{}, err
	}
	pins := pinCall{paths: paths, service: service, s: &s, read: read.Read, head: head, verifier: v, distrust: distrust}
	unpinned, err := p.pinAndTell(ctx, pins)
	if err != nil {
		return recoveryPlan{}, err
	}
	// A device with no service is pinned from its backup, so its servers are pinned and may still report under a document
	// that only the lost device signed.
	candidates := unpinned
	if s.Local() {
		candidates = hostNames(head.Doc())
	}
	addAgain := p.hostsToAddAgain(ctx, pins, candidates)
	if err := s.MarkRemoving(stale...); err != nil {
		return recoveryPlan{}, err
	}
	if err := keys.Saved(p.Admin.Err, keys.Save(paths.Owner, s)); err != nil {
		return recoveryPlan{}, err
	}
	plan := recoveryPlan{publish: s.ReadKeyStaged || len(stale) > 0, unpinned: unpinned, addAgain: addAgain}
	for _, k := range lost {
		plan.lost = append(plan.lost, k.Label)
	}
	return plan, nil
}

// chooseLost are the admin keys of doc, of the [lostCandidates], that the owner says belong to a lost device, each asked with no
// as the default, because a wrong yes revokes a key that an owner device still uses. A no to every candidate is
// [errNoLostDevice]. The yes is recorded in s, which the caller saves before the revoke, and a rerun asks nothing.
func (p Publisher) chooseLost(doc policydoc.Doc, backup policydoc.AdminKey, s *keys.State) ([]policydoc.AdminKey, error) {
	if len(s.RecoveryLost) > 0 {
		return recordedLost(doc, *s), nil
	}
	asked := lostCandidates(doc, backup.Key, s.ReadKey)
	var lost []policydoc.AdminKey
	for _, k := range asked {
		yes, err := p.Admin.Confirm(bufio.NewReader(p.Admin.In), "Is the device of the admin key "+canon.Quote([]byte(k.Label))+" lost?")
		if err != nil {
			return nil, err
		}
		if yes {
			lost = append(lost, k)
		}
	}
	if len(lost) == 0 && len(asked) > 0 {
		return nil, noLostDevice(asked)
	}
	for _, k := range lost {
		if err := s.RecordLost(k); err != nil {
			return nil, err
		}
	}
	return lost, nil
}

// lostCandidates are the admin keys of doc, other than backup, that a read key of doc other than ownRead names as its device,
// because only a device with a read key can have been used to read. It is the 1 rule of both the terminal's questions and the
// app's `candidates`.
func lostCandidates(doc policydoc.Doc, backup, ownRead string) []policydoc.AdminKey {
	var out []policydoc.AdminKey
	for _, k := range doc.AdminKeys.All() {
		if !names.SameKey(k.Key, backup) && len(deviceReadKeys(doc, k.Label, ownRead)) > 0 {
			out = append(out, k)
		}
	}
	return out
}

func recordedLost(doc policydoc.Doc, s keys.State) []policydoc.AdminKey {
	var held []policydoc.AdminKey
	for _, k := range doc.AdminKeys.All() {
		if s.IsRecoveryLost(k.Key) {
			held = append(held, k)
		}
	}
	return held
}

func noLostDevice(kept []policydoc.AdminKey) error {
	labels := make([]string, len(kept))
	for i, k := range kept {
		labels[i] = canon.Quote([]byte(k.Label))
	}
	return fmt.Errorf("%w, so nothing was pinned, published or removed, and the admin keys %s all remain. If a device that you lost is not among them, run tlmaccess key revoke LABEL on a device that you still hold. Keeping every device is the job of tlmaccess device add, not of a recovery", errNoLostDevice, strings.Join(labels, ", "))
}

// distrustedKeys is the predicate for the keys that vouch for nothing in this recovery: each lost key and each admin key that
// only its versions added. It walks once, from the key list that the backup signed to head, fetching no version past head, and
// returns the history beside the predicate so that a later step reads the same walk.
func (p Publisher) distrustedKeys(ctx context.Context, paths localstate.Paths, service *svc.Service, s keys.State, read *keys.ReadKey, head policydoc.Parsed, backup ssh.PublicKey, lost []policydoc.AdminKey) (func(ssh.PublicKey) bool, recovery.History, error) {
	if len(lost) == 0 {
		return nil, recovery.History{}, nil
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return nil, recovery.History{}, err
	}
	lists, err := coordinator.ListKeyLists(ctx, service, s.Tenant, read.Read)
	if err != nil {
		return nil, recovery.History{}, fmt.Errorf("the key lists could not be read, so nothing was pinned or revoked: %w", err)
	}
	history, _, err := recovery.Walk(ctx, v, fetcher(service, s.Tenant, read.Read), lists, backup, s.Tenant, &head, p.Admin.Now())
	if err != nil {
		return nil, recovery.History{}, fmt.Errorf("what your lost device changed could not be read, so nothing was pinned or revoked: %w", err)
	}
	var lines []string
	for _, k := range lost {
		lines = append(lines, k.Key)
		for _, t := range history.Tainted(k.Key) {
			if t.Kind == recovery.Admin {
				lines = append(lines, t.Line)
			}
		}
	}
	distrust, err := distrusting(lines)
	return distrust, history, err
}

// distrusting is the [pinCall] predicate for the keys of lines, compared by [sshsig.SecretID]. A line that is no key is
// an error, never a key that nobody distrusts.
func distrusting(lines []string) (func(ssh.PublicKey) bool, error) {
	ids := make(map[string]bool, len(lines))
	for _, l := range lines {
		k, err := names.KeyLine(l)
		if err != nil {
			return nil, fmt.Errorf("a key of the policy does not read, so nothing was pinned or revoked: %w", err)
		}
		ids[sshsig.SecretID(k)] = true
	}
	return func(k ssh.PublicKey) bool { return ids[sshsig.SecretID(k)] }, nil
}

// pinHeadHosts is [Publisher.pinAndTell] for a caller that has no use for the names of the hosts that it did not pin.
func (p Publisher) pinHeadHosts(ctx context.Context, c pinCall) error {
	_, err := p.pinAndTell(ctx, c)
	return err
}

// pinAndTell pins each host of c's head, in name order, that [Publisher.pinFromCert] takes, tells the owner which it pinned,
// and returns the names of the others. A host that can't be pinned is no failure of the run and stops no other.
func (p Publisher) pinAndTell(ctx context.Context, c pinCall) ([]string, error) {
	type refusal struct {
		host string
		err  error
	}
	var pinned, already, unpinned []string
	var refused []refusal
	for h := range c.head.Doc().Hosts.All() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.name = h.Name
		switch _, err := p.pinFromCert(ctx, c); {
		case err == nil:
			pinned = append(pinned, h.Name)
		case errors.Is(err, ErrPinned):
			already = append(already, h.Name)
		default:
			refused = append(refused, refusal{h.Name, err})
			unpinned = append(unpinned, h.Name)
		}
	}
	out := p.Admin.Out
	if len(pinned) > 0 {
		say(out, "Pinned %s from the certificates that your policy holds for them.\n", strings.Join(pinned, ", "))
	}
	if len(already) > 0 {
		say(out, "This device pins %s already.\n", strings.Join(already, ", "))
	}
	if len(refused) > 0 {
		say(out, "These servers are not pinned:\n")
	}
	for _, r := range refused {
		say(out, "  %s: %s\n", r.host, strconv.Quote(r.err.Error()))
	}
	return unpinned, nil
}

// keyDocHost is a host that the end of a recovery tells the owner to add again. unread is set when its host key document could
// not be read, and clear when the document is known not to count.
type keyDocHost struct {
	name   string
	unread bool
}

// hostsToAddAgain are the hosts of candidates whose host key document the recovery leaves with a signer that is no admin key
// of the head it ends on, so that the coordinator refuses their reports until the owner adds them again. A host whose document
// can't be read is named with unread set. The service answers none for a document that stopped counting, and it serves grants
// only for a host whose document it stored (spec/proto.md, `GetHostKey` and `PublishGrants`), so none with grants is named and
// none without, a host whose add did not finish, is not.
func (p Publisher) hostsToAddAgain(ctx context.Context, c pinCall, candidates []string) []keyDocHost {
	var again []keyDocHost
	for _, name := range candidates {
		read := enrol.KeyDocRead{Service: c.service, Tenant: c.s.Tenant, Host: name, Read: c.read, Verifier: c.verifier, Head: c.head.Doc(), Kept: c.s.HostKeyDocs[name], Now: p.Admin.Now()}
		_, kept, err := enrol.ReadKeyDoc(ctx, read)
		if errors.Is(err, enrol.ErrNoKeyDoc) {
			switch _, err := p.ServedHeadGrants(ctx, c.paths, c.service, c.s, c.read, c.head.Doc(), name); {
			case err == nil:
				again = append(again, keyDocHost{name: name})
			case !errors.Is(err, ErrNoGrants):
				again = append(again, keyDocHost{name: name, unread: true})
			}
			continue
		}
		switch {
		case errors.Is(err, enrol.ErrKeyDocUnverified):
			again = append(again, keyDocHost{name: name})
		case err == nil && c.distrust != nil && checkKeyDocSigner(kept, c.distrust) != nil:
			again = append(again, keyDocHost{name: name})
		case err != nil:
			again = append(again, keyDocHost{name: name, unread: true})
		}
	}
	return again
}

// tellUnpinned ends a recovery with what the owner does about the servers that it did not pin and the servers to add again,
// once for all of them. It prints nothing when every server is pinned and none is to be added again.
func tellUnpinned(w io.Writer, unpinned []string, addAgain []keyDocHost) {
	var again []string
	for _, h := range addAgain {
		again = append(again, h.name)
		if h.unread {
			say(w, "%s keeps your access rules and still lets you log in, but Tilism Access couldn't read its record, so add it again to be sure that it can report.\n", h.name)
			continue
		}
		say(w, "%s keeps your access rules and still lets you log in, but it can't report to Tilism Access until it is added again.\n", h.name)
	}
	step, next, goOn := "  1. ", "  2. ", "take these steps"
	switch len(unpinned) {
	case 0:
	case 1:
		say(w, "To pin %s, take these steps:\n", unpinned[0])
	default:
		say(w, "To pin %s, take these steps for each server:\n", joinAnd(unpinned))
	}
	if len(unpinned) > 0 {
		say(w, "  1. Reach the server without tlmaccess: with its break-glass key if the account has one, otherwise at its console.\n")
		say(w, "  2. Read the fingerprint of its host key there with %s.\n", hosts.KeyCommand)
		say(w, "  3. Run tlmaccess host add NAME --fingerprint FP, which pins its ssh host key.\n")
		say(w, "  4. Run tlmaccess login.\n")
		step, next, goOn = "  5. ", "  6. ", "go on"
	}
	switch len(again) {
	case 0:
		return
	case 1:
		say(w, "To add %s again, so that it can report, %s:\n", again[0], goOn)
	default:
		say(w, "To add %s again, so that they can report, %s for each of them:\n", joinAnd(again), goOn)
	}
	// A server that has applied a grants document refuses to enrol again (access#339), and uninstall.sh keeps /etc/tlmaccess
	// and /var/lib/tlmaccess, so a reinstall alone leaves it refusing. The first step names what has to go. The rollback is done
	// at the server, so host remove skips it with --force: a server ahead of the backup refuses one from this device.
	say(w, "%sRun tlmaccess host remove NAME --force. A reinstall keeps the server's enrolment, so clear it at the server as root: note the accounts under \"created\" in /var/lib/tlmaccess/state/accounts.json, run tlmaccess-apply rollback and then uninstall.sh, and delete /etc/tlmaccess, /var/lib/tlmaccess and each account you noted, with its home.\n", step)
	say(w, "%sInstall Tilism Access on the server again with tlmaccess host add NAME --target USER@HOST over ssh.\n", next)
}

// recovered ends a recovery in which every owed step returned nil: it retakes the locks, drops the sign-in methods that the owner picks ([Publisher.dropMethods]) and marks
// the mode done. The choice of methods is let go of before the mode is marked done, so no done mode keeps a choice that a later recovery would go on from with no question.
// The record of lost keys ends after the mode, so a mode that is not done never lacks it.
func (p Publisher) recovered(ctx context.Context, in machine.SetupInput, plan recoveryPlan, recoveryKey keys.Key) error {
	ml, err := localstate.LockMode(in.Paths)
	if err != nil {
		return err
	}
	defer func() { _ = ml.Release() }()
	ol, err := ml.LockOwner(in.Paths)
	if err != nil {
		return err
	}
	defer func() { _ = ol.Release() }()
	s, err := keys.Load(in.Paths.Owner)
	if err != nil {
		return err
	}
	head, err := p.StateHead(ctx, in.Paths, s)
	if err != nil {
		return err
	}
	// Sign-in methods are kept by the service, so an account with no service has none to drop.
	if !s.Local() {
		if err := p.terminalDropMethods(ctx, in.Paths, &s, recoveryKey); err != nil {
			return p.unfinished(err)
		}
	}
	s.LetGoMethods()
	if err := keys.Saved(p.Admin.Err, keys.Save(in.Paths.Owner, s)); err != nil {
		return err
	}
	if err := machine.SetState(in.Paths.Mode, machine.Owner, machine.Done); err != nil {
		return err
	}
	s.ClearRecoveryLost()
	s.ClearRecoveryKept()
	if err := keys.Saved(p.Admin.Err, keys.Save(in.Paths.Owner, s)); err != nil {
		return err
	}
	out := p.Admin.Out
	say(out, "Your account is recovered on this device.\n")
	var stays []string
	for _, k := range head.Doc().AdminKeys.All() {
		if k.Label != s.Keys[0].Label {
			stays = append(stays, k.Label)
		}
	}
	if len(stays) > 0 {
		say(out, "Your other admin keys, %s, stay. Run tlmaccess key revoke LABEL for each device that you lost.\n", strings.Join(stays, ", "))
	}
	if s.Keys[0].Signer.Kind == signer.KindFile {
		say(out, "The recovery key signed this device's first policy, so its file need not stay here now:\n")
		for _, notice := range keys.FirstPublishNotices(s) {
			say(out, "%s\n", notice)
		}
	}
	tellUnpinned(out, plan.unpinned, plan.addAgain)
	return nil
}

// walkFromBackup walks from the backup key's own key list to the head, and refuses a key list of another tenant than tenant
// before the record is written. The same read key serves the whole walk, so that a security key is touched once.
func (p Publisher) walkFromBackup(ctx context.Context, paths localstate.Paths, service *svc.Service, tenant string, tokens *keys.ReadKey, backup ssh.PublicKey) (policydoc.Parsed, error) {
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return policydoc.Parsed{}, err
	}
	fetch := fetcher(service, tenant, tokens.Read)
	lists, err := coordinator.ListKeyLists(ctx, service, tenant, tokens.Read)
	switch {
	case coordinator.Unauthenticated(err):
		return policydoc.Parsed{}, fmt.Errorf("%w: %w", errBackupRefused, err)
	case err != nil:
		return policydoc.Parsed{}, fmt.Errorf("the coordination service could not be asked for your key lists: %w", err)
	}
	anchor, err := join.AnchorFromKeyList(ctx, v, lists, backup, tenant, fetch)
	if err != nil {
		return policydoc.Parsed{}, err
	}
	store := policyarchive.New(paths.Owner)
	if err := anchorRecord(ctx, store, anchor); err != nil {
		return policydoc.Parsed{}, err
	}
	head, _, err := followRecord(ctx, v, fetch, store, p.Admin.Now())
	return head, err
}

// anchorRecord makes the follower's record start from anchor, and keeps a record that holds this same anchor so that a
// cut-short walk resumes. Any other record is [errRecordOfAnotherAnchor], so a run never writes over a walk.
func anchorRecord(ctx context.Context, store *policyarchive.Store, anchor policydoc.Anchor) error {
	switch saved, ok, err := store.Load(ctx); {
	case err != nil:
		return err
	case !ok:
		return store.WriteAnchor(ctx, anchor)
	case !sameAnchor(saved.Anchor, anchor):
		return errRecordOfAnotherAnchor
	}
	return nil
}

func sameAnchor(a, b policydoc.Anchor) bool {
	return a.Version == b.Version && a.Hash == b.Hash && a.Threshold == b.Threshold && slices.Equal(a.Keys, b.Keys)
}

// adminKeyOf is the admin key object of doc that holds backup, or a refusal that names the version of doc. A head that no longer
// holds the backup was signed by keys that removed it, so the account no longer trusts this key.
func adminKeyOf(doc policydoc.Doc, backup ssh.PublicKey) (policydoc.AdminKey, error) {
	id := sshsig.SecretID(backup)
	for _, k := range doc.AdminKeys.All() {
		if pub, err := names.KeyLine(k.Key); err == nil && sshsig.SecretID(pub) == id {
			return k, nil
		}
	}
	return policydoc.AdminKey{}, fmt.Errorf("this backup key is no admin key of your published policy, version %d, so the account does not trust it any more and nothing was written past the record of the walk. Ask an owner device that you still have to add a new key", doc.Version)
}
