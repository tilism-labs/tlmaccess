package publish

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/client/recovery"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// AfterRecordError is the error of a step of a revoke command that ran after its record was posted, so that the command
// says that the record is posted and never that nothing was done.
type AfterRecordError struct{ Err error }

func (e AfterRecordError) Error() string { return e.Err.Error() }
func (e AfterRecordError) Unwrap() error { return e.Err }

func AfterRecord(err error) bool {
	var a AfterRecordError
	return errors.As(err, &a)
}

// ErrMarkNotSaved is wrapped by the error of a key revoke whose record is posted and whose mark could not be saved. Nothing
// is marked then, so a publish would still hold the key; the step that goes on is `tlmaccess key revoke` again.
var ErrMarkNotSaved = errors.New("the owner state could not be saved")

// ErrHeadHoldsKey is wrapped by the error of a key revoke whose publish returned nil while the head still holds the key.
// The step that goes on is `tlmaccess publish`, because the revoke again would ask the owner again, cost a touch and post a
// second record.
var ErrHeadHoldsKey = errors.New("the head still holds the key")

// errRevokeNotConfirmed is the owner's no to the key revoke's own confirmation, before anything is signed, posted or saved.
// `init --recover` tells it from the other ends of a revoke, because it is the only one that the owner chose.
var errRevokeNotConfirmed = errors.New("not confirmed, so nothing was revoked")

// errAppHoldsKeys refuses the terminal's key revoke on a device whose keys the tlmaccess app holds, before any question, touch
// or signature, because the app's helper refuses to sign a record that revokes an admin key.
var errAppHoldsKeys = errors.New("This Mac's keys are in the Tilism Access app. Use Remove… on the device's row.") //nolint:staticcheck // ST1005: the message is whole sentences, which end with a full stop

const readsUntilHead = "The lost device's read key keeps reading every document and posting agent records until the head holds the policy without it.\n"

// RevokeKey is `tlmaccess key revoke LABEL`: it drops the admin key called label, and its device's read key, from the policy.
// Every refusal, a failed review included, comes before the record is signed, posted or saved and changes nothing, and every
// error after the post is an [AfterRecord] one. It is done only when the stored head lacks the key, else the error wraps
// [ErrHeadHoldsKey].
func (p Publisher) RevokeKey(ctx context.Context, label string) error {
	return p.revokeKeyBefore(ctx, label, nil)
}

// revokeKeyBefore is [Publisher.RevokeKey] of label, with a review that also covers the versions of the admin keys called
// next, which a recovery revokes after it. A later revoke can't find those keys, because this publish moves its walk's anchor
// past their versions.
func (p Publisher) revokeKeyBefore(ctx context.Context, label string, next []string) error {
	if err := p.needTerminal("key revoke shows you what it drops and asks you to confirm it", "tlmaccess key revoke "+canon.ShellWord(label)); err != nil {
		return err
	}
	// The question here and the publish's own share 1 reader, so that the buffer of the first does not swallow the answer to
	// the second when the input is not a terminal.
	p.Admin.In = bufio.NewReader(p.Admin.In)
	var earlier bool
	var revoked dropped
	var owner localstate.Paths
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		owner = paths
		if s.AppHoldsKeys() {
			return errAppHoldsKeys
		}
		if !s.Published || s.Head == nil {
			return errors.New("this account has no published policy yet, so there is no admin key to revoke. Run tlmaccess publish first")
		}
		r, err := p.openRevocation(ctx, paths, s, "")
		if err != nil {
			return err
		}
		if revoked, err = r.revokeKey(ctx, label, next); err != nil {
			return err
		}
		// An error of this lookup leaves the answer unknown, which is read as a pair that waits, the cautious one.
		var existsErr error
		if earlier, existsErr = localstate.PendingPublishExists(paths.Owner); existsErr != nil {
			earlier = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	err = p.publishWithout(ctx, owner, revoked.chosen)
	if err == nil {
		return p.doneIfHeadLacks(ctx, revoked.key, label)
	}
	switch {
	case earlier:
		say(p.Admin.Out, "%sA policy that you signed before the key was revoked is kept and still holds the key. The next step is %s, and then tlmaccess publish again for the policy without the key.\n", readsUntilHead, SavedPairNext)
	case errors.Is(err, ErrChangeWaits):
		say(p.Admin.Out, "%s", readsUntilHead)
	default:
		say(p.Admin.Out, "%sThe key stays marked and never signs again on this device, so tlmaccess publish goes on from here.\n", readsUntilHead)
	}
	return AfterRecordError{Err: err}
}

// doneIfHeadLacks is done only when the head that this device stored lacks the admin key revoked. A head that holds it is
// [ErrHeadHoldsKey] and an unreadable head is an error too; both are [AfterRecord] ones and the key stays marked.
func (p Publisher) doneIfHeadLacks(ctx context.Context, revoked, label string) error {
	quoted := canon.Quote([]byte(label))
	head, err := p.storedHead(ctx)
	if err != nil {
		say(p.Admin.Out, "%s", readsUntilHead)
		return AfterRecordError{Err: fmt.Errorf("the publish ended, but the head could not be read to see that it lacks the key %s: %w", quoted, err)}
	}
	for _, k := range head.Doc().AdminKeys.All() {
		if names.SameKey(k.Key, revoked) {
			say(p.Admin.Out, "%s", readsUntilHead)
			return AfterRecordError{Err: fmt.Errorf("%w: the head is version %d, a policy that was signed before the key was revoked, so the policy without the key %s is not published", ErrHeadHoldsKey, head.Doc().Version, quoted)}
		}
	}
	say(p.Admin.Out, "Published the policy without the key %s and the read key of its device. Hosts stop trusting the key when they apply it, and tlmaccess status shows the hosts that have.\n", quoted)
	return nil
}

// storedHead is the head that this device stored, read under the owner lock.
func (p Publisher) storedHead(ctx context.Context) (head policydoc.Parsed, err error) {
	err = p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) (err error) {
		head, err = p.StateHead(ctx, paths, *s)
		return err
	})
	return head, err
}

// revokeKey signs, posts and writes nothing before the owner's yes, and a refusal or a failed post leaves the owner state
// as it was. An error after the post is an [AfterRecord] one.
func (r revocation) revokeKey(ctx context.Context, label string, next []string) (dropped, error) {
	doc := r.head.Doc()
	key, err := r.keyToRevoke(label)
	if err != nil {
		return dropped{}, err
	}
	reads := r.readKeysOf(label)
	// The marks are in memory first, so that the record is not signed by a key that it revokes and the threshold shown is
	// the one of the keys that stay. They are saved only after the post.
	if err := r.s.MarkRemoving(append([]string{key.Key}, reads...)...); err != nil {
		return dropped{}, err
	}
	chosen, kept, err := r.reviewLost(ctx, append([]policydoc.AdminKey{key}, adminKeysCalled(doc, next)...), r.askDefaultYes)
	if err != nil {
		return dropped{}, err
	}
	everyAgent := r.p.noService()
	if everyAgent {
		chosen = withEveryAgent(chosen, doc)
	}
	if err := markChosen(r.s, chosen); err != nil {
		return dropped{}, err
	}
	drop := dropped{key: key.Key, chosen: chosen}
	edit, err := r.editOfFile(chosen)
	if err != nil {
		return dropped{}, err
	}
	require := nextThreshold(*r.s, doc)
	b := besideOf(edit.before, edit.after, chosen, edit.otherKey, kept)
	b.everyAgent = everyAgent && len(ofKind(chosen, recovery.Agent)) > 0
	if err := r.confirmDrop(label, len(reads), b, doc.AdminThreshold, cmp.Or(require, doc.AdminThreshold)); err != nil {
		return dropped{}, err
	}
	rev := ownerRevocation(doc.Tenant, revokedLines(key.Key, chosen), r.p.Admin.Now())
	rec, err := r.signed(ctx, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, r.signAsOwner(ctx, nil))
	if err != nil {
		return dropped{}, err
	}
	if err := r.post(ctx, rec); err != nil {
		// The key is not marked and nothing is published, but the record is held, so the error says that the next publish
		// posts it with every key that the review chose.
		var unsent *notSent
		if errors.As(err, &unsent) {
			err = fmt.Errorf("the record could not be sent to the coordination service, so nothing is revoked yet and the key is not marked. "+
				"The record stays held on this device, and the next tlmaccess publish posts it and tlmaccess host push sends it to your servers. "+
				"Once it is posted, the held record revokes every key that you chose in the review, and answering no to one of them on the next run does not take that back. "+
				"Run the command again once the service is back: %w", unsent.err)
		}
		return dropped{}, err
	}
	quoted := canon.Quote([]byte(label))
	if everyAgent {
		say(r.p.Admin.Out, "Recorded the revocation of the key %s on this device. Your servers apply it once the policy without the key reaches them.\n", quoted)
	} else {
		say(r.p.Admin.Out, "Posted the revocation of the key %s to the coordination service. Hosts apply it once the policy without the key reaches them.\n", quoted)
	}
	r.s.Require = require
	r.s.KeepTerminalRecord(bundle.RecordID(rec.entry.GetObject()))
	if err := keys.Saved(r.p.Admin.Err, keys.Save(r.owner, *r.s)); err != nil {
		return dropped{}, AfterRecordError{Err: fmt.Errorf("%w, so the key %s is not marked and the policy without it was not published: %w", ErrMarkNotSaved, quoted, err)}
	}
	return drop, nil
}

type dropped struct {
	key    string
	chosen []recovery.Key
}

// agentsOfAnotherKey is the agents that policy.yaml holds under their name with another key than the head's, which stay in
// the file as the owner's own. The file is read before anything is signed, and a file that can't be read refuses the drops.
func (r revocation) agentsOfAnotherKey(agents []recovery.Key) ([]recovery.Key, error) {
	if len(agents) == 0 {
		return nil, nil
	}
	data, err := r.readPolicyFile()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	}
	_, other, err := splitAgents(data, agents)
	return other, err
}

func (r revocation) readPolicyFile() ([]byte, error) {
	file := filepath.Join(r.owner, policy.FileName)
	data, err := policy.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("%s could not be read, so nothing was revoked: %w", file, err)
	}
	return data, nil
}

type fileEdit struct {
	otherKey      []recovery.Key
	before, after policydoc.Entries[policydoc.Delegation]
}

// editOfFile reads policy.yaml only when the review chose an agent, and a file that can't be read, or that the edit leaves
// unreadable, refuses the revoke before anything is signed.
func (r revocation) editOfFile(chosen []recovery.Key) (fileEdit, error) {
	agents := ofKind(chosen, recovery.Agent)
	if len(agents) == 0 {
		return fileEdit{}, nil
	}
	data, err := r.readPolicyFile()
	if err != nil {
		return fileEdit{}, err
	}
	_, other, err := splitAgents(data, agents)
	if err != nil {
		return fileEdit{}, err
	}
	edited, err := fileWithout(data, chosen)
	if err != nil {
		return fileEdit{}, fmt.Errorf("policy.yaml without the dropped agents could not be written, so nothing was revoked: %w", err)
	}
	before, err := delegationsOf(data)
	if err != nil {
		return fileEdit{}, err
	}
	after, err := delegationsOf(edited)
	if err != nil {
		return fileEdit{}, fmt.Errorf("policy.yaml without the dropped agents does not read, so nothing was revoked: %w", err)
	}
	return fileEdit{otherKey: other, before: before, after: after}, nil
}

func delegationsOf(data []byte) (policydoc.Entries[policydoc.Delegation], error) {
	f, found := policy.Decode(data)
	if len(found) > 0 {
		return policydoc.Entries[policydoc.Delegation]{}, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	return f.Delegations, nil
}

// splitAgents splits agents by policy.yaml: take are the names whose entry has the revoked key, the only ones that
// [policy.RemoveAgents] may take out, and other are those whose name has another key.
func splitAgents(data []byte, agents []recovery.Key) (take []string, other []recovery.Key, err error) {
	f, found := policy.Decode(data)
	if len(found) > 0 {
		return nil, nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	for _, k := range agents {
		held, ok := f.Agents.Get(k.Name)
		switch {
		case !ok:
		case names.SameKey(held.Key, k.Line):
			take = append(take, k.Name)
		default:
			other = append(other, k)
		}
	}
	return take, other, nil
}

func (r revocation) confirmDrop(label string, reads int, b beside, from, to uint64) error {
	out := r.p.Admin.Out
	for _, line := range dropLines(label, reads, b) {
		say(out, "%s\n", line)
	}
	if from == to {
		say(out, "The admin threshold stays at %d.\n", to)
	} else {
		say(out, "The admin threshold goes from %d to %d, because a policy may not need every one of its keys.\n", from, to)
	}
	yes, err := r.p.Admin.Confirm(bufio.NewReader(r.p.Admin.In), "Revoke this key and publish the policy without it?")
	switch {
	case err != nil:
		return err
	case !yes:
		return errRevokeNotConfirmed
	}
	return nil
}

// beside is what a revoke's drops change beyond the admin key and its device's read keys. The owner's yes covers every
// change, and no description may leave one out, so each has a line in [dropLines].
type beside struct {
	chosen      []recovery.Key
	otherKey    []recovery.Key
	kept        []recovery.Key
	delegations []string
	// everyAgent is a drop of every agent because the owner runs no service ([withEveryAgent]).
	everyAgent bool
}

func dropLines(label string, reads int, b beside) []string {
	lines := []string{fmt.Sprintf("This removes the key %s from your account.", canon.Quote([]byte(label)))}
	if reads > 0 {
		lines = append(lines, "That device is also signed out of your account once the removal is published.")
	}
	for _, k := range b.chosen {
		if slices.Contains(b.otherKey, k) {
			lines = append(lines, fmt.Sprintf("It also revokes the %s. policy.yaml has an agent of that name with another key, so that agent stays, and the next publish keeps it.", k))
			continue
		}
		lines = append(lines, fmt.Sprintf("It also drops the %s.", k))
	}
	for _, id := range b.delegations {
		lines = append(lines, delegationDropLine(id))
	}
	if b.everyAgent {
		lines = append(lines, "Your account runs with no service, so the keys of your agents were on that device too, and every agent goes with it. Run tlmaccess agent add for each one that you still want.")
	}
	for _, k := range b.kept {
		lines = append(lines, fmt.Sprintf("The %s stays, because it is a recovery key of the head and no record may revoke it.", k))
	}
	return lines
}

// withEveryAgent is chosen with each agent of doc that it lacks. An owner with no service runs its agents on its 1 device,
// so the keys that each agent logs in and signs its own certificates with leave with a lost device.
func withEveryAgent(chosen []recovery.Key, doc policydoc.Doc) []recovery.Key {
	for a := range doc.Agents.All() {
		if !slices.ContainsFunc(chosen, func(k recovery.Key) bool { return k.Kind == recovery.Agent && k.Name == a.Name }) {
			chosen = append(chosen, recovery.Key{Kind: recovery.Agent, Line: a.Value.Key, Name: a.Name})
		}
	}
	return chosen
}

// delegationDropLine says that the delegation called id leaves with its keys, because the agents that its scope named leave.
// It is the 1 wording of that drop, for [dropLines] and for the edit of `agent revoke`.
func delegationDropLine(id string) string {
	return fmt.Sprintf("It also drops the delegation %s and its keys, because every agent that its scope names is dropped, and a scope with no agent would let in every agent.", canon.Quote([]byte(id)))
}

func besideOf(before, after policydoc.Entries[policydoc.Delegation], chosen, otherKey, kept []recovery.Key) beside {
	b := beside{chosen: chosen, otherKey: otherKey, kept: kept}
	for d := range before.All() {
		if _, stays := after.Get(d.Name); !stays {
			b.delegations = append(b.delegations, d.Name)
		}
	}
	return b
}

func keptRecoveryKeys(history recovery.History, lost []policydoc.AdminKey) []recovery.Key {
	var kept []recovery.Key
	for _, l := range lost {
		for _, k := range history.Kept(l.Key) {
			isLost := slices.ContainsFunc(lost, func(o policydoc.AdminKey) bool { return names.SameKey(o.Key, k.Line) })
			listed := slices.ContainsFunc(kept, func(o recovery.Key) bool { return names.SameKey(o.Line, k.Line) })
			if !isLost && !listed {
				kept = append(kept, k)
			}
		}
	}
	return kept
}

// revokedLines names no read key of chosen, because a read key signs no owner record and the policy without it is what drops
// it.
func revokedLines(key string, chosen []recovery.Key) []string {
	lines := []string{key}
	for _, k := range chosen {
		if k.Kind != recovery.Read {
			lines = append(lines, k.Line)
		}
	}
	return lines
}

func ownerRevocation(tenant string, lines []string, now time.Time) bundle.Revocation {
	targets := make([]bundle.Target, len(lines))
	for i, line := range lines {
		targets[i] = bundle.Target{Key: line}
	}
	return bundle.Revocation{Tenant: tenant, Role: "owner", Scope: "tenant", TS: uint64(now.Unix()), Add: bundle.NewList(targets...)} //nolint:gosec // G115: the clock is after 1970
}

// keyToRevoke is the head's admin key that label names, or a refusal: a label that is no admin key of the head, the head's
// only admin key not already being revoked, a head needing more admin keys to sign than would be left, or the last recovery
// key that stays, whose removal only a recovery key signs. Keys that a revoke in flight marks do not count as left. The head's
// labels decide.
func (r revocation) keyToRevoke(label string) (policydoc.AdminKey, error) {
	doc := r.head.Doc()
	quoted := canon.Quote([]byte(label))
	var found policydoc.AdminKey
	for _, k := range doc.AdminKeys.All() {
		if k.Label == label {
			found = k
		}
	}
	left := adminsStaying(doc, *r.s, found.Key)
	switch {
	case found.Key == "":
		return policydoc.AdminKey{}, fmt.Errorf("your published policy has no admin key called %s, so nothing was revoked. An agent is revoked with tlmaccess agent revoke, and a key that waits for your next publish is in no policy yet", quoted)
	case left == 0:
		return policydoc.AdminKey{}, fmt.Errorf("%s is the only admin key of the policy that is not being revoked, so nothing was revoked: a policy needs 1 admin key", quoted)
	case doc.AdminThreshold > uint64(left): //nolint:gosec // G115: left is a count of at most 16 keys
		return policydoc.AdminKey{}, fmt.Errorf("a change of your keys needs %d of your admin keys, and %d would be left without %s and the keys that are being revoked already, so nothing was revoked. A lost key can't sign its own removal, and no command can repair that", doc.AdminThreshold, left, quoted)
	}
	if err := signableWithout(doc, *r.s, found.Key, quoted); err != nil {
		return policydoc.AdminKey{}, err
	}
	return found, nil
}

// signableWithout refuses the revoke of skip when the admin keys of head that stay could not sign the policy without it
// even if all signed: a revoke of the last recovery key that stays, which only a recovery key can sign.
// [revocation.keyToRevoke] asks it before the review, and the app's drops once every lost key is marked. The review never
// offers a recovery key of the head, so its drops leave the answer as it was.
func signableWithout(head policydoc.Doc, s keys.State, skip, quoted string) error {
	next := head
	next.AdminKeys = policydoc.NewList(stayingAdmins(head, s, skip)...)
	err := policydoc.Shortfall(head, next, policydoc.NamespaceKeys(next))
	var short *policydoc.ShortError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &short) && short.Count == 2:
		return fmt.Errorf("a change of your recovery keys needs a recovery key of your policy to sign it, and none would be left without %s and the other keys that are being revoked, so nothing was revoked. A lost recovery key can't sign its own removal, and an owner who loses every recovery key sets up a new account", quoted)
	}
	return fmt.Errorf("the admin keys that would be left without %s could not sign the policy without it, so nothing was revoked: %w", quoted, err)
}

func stayingAdmins(doc policydoc.Doc, s keys.State, skip string) []policydoc.AdminKey {
	var left []policydoc.AdminKey
	for _, k := range doc.AdminKeys.All() {
		if k.Key != skip && !s.IsRemoving(k.Key) {
			left = append(left, k)
		}
	}
	return left
}

func adminsStaying(doc policydoc.Doc, s keys.State, skip string) int {
	return len(stayingAdmins(doc, s, skip))
}

// reviewLost returns the keys that only the lost keys' versions added and that the owner chose to drop, and the recovery keys it keeps. Nothing is posted, marked or
// edited here, so an error is a refusal before anything is done, and a missing key list of the signing key is refused because the service may be withholding it.
func (r revocation) reviewLost(ctx context.Context, lost []policydoc.AdminKey, ask recovery.Ask) (chosen, kept []recovery.Key, err error) {
	held, err := r.signingKey()
	if err != nil {
		return nil, nil, err
	}
	lists, err := coordinator.ListKeyLists(ctx, r.service, r.s.Tenant, r.read.Read)
	if err != nil {
		return nil, nil, fmt.Errorf("the key lists could not be read, so nothing was revoked: %w", err)
	}
	history, _, err := recovery.Walk(ctx, r.verifier, fetcher(r.service, r.s.Tenant, r.read.Read), lists, held, r.s.Tenant, &r.head, r.p.Admin.Now())
	switch {
	case errors.Is(err, recovery.ErrNoKeyList):
		return nil, nil, fmt.Errorf("the coordination service gave no key list that the key %s signed, and every admin key signs its list when the first policy is published, so the service may be withholding it. What the lost key changed can't be reviewed without it, so nothing was revoked", canon.Quote([]byte(r.s.SignerLabel())))
	case err != nil:
		return nil, nil, fmt.Errorf("what the lost key changed could not be reviewed, so nothing was revoked: %w", err)
	}
	perDevice, _, err := r.reviewDevices(history, lost, ask)
	if err != nil {
		return nil, nil, err
	}
	return slices.Concat(perDevice...), keptRecoveryKeys(history, lost), nil
}

// reviewDevices reviews the versions of each admin key of lost over 1 walk, with every lost device's keys marked in a copy of
// r.s before the first question, so that no review offers a key of a device being revoked. It returns each review's choices and
// the marked copy, and leaves r.s as it was.
func (r revocation) reviewDevices(history recovery.History, lost []policydoc.AdminKey, ask recovery.Ask) ([][]recovery.Key, keys.State, error) {
	head := r.head.Doc()
	marked := *r.s
	marked.Removing = slices.Clone(r.s.Removing)
	r.s = &marked
	spare := []string{marked.ReadKey}
	for _, k := range lost {
		lines := append([]string{k.Key}, deviceReadKeys(head, k.Label, marked.ReadKey)...)
		if err := marked.MarkRemoving(lines...); err != nil {
			return nil, keys.State{}, err
		}
		spare = append(spare, lines...)
	}
	chosen := make([][]recovery.Key, len(lost))
	for i, k := range lost {
		picked, err := r.reviewHistory(history, k.Key, spare, ask)
		if err != nil {
			return nil, keys.State{}, err
		}
		for _, key := range picked {
			spare = append(spare, key.Line)
		}
		if err := markChosen(&marked, picked); err != nil {
			return nil, keys.State{}, err
		}
		chosen[i] = picked
	}
	return chosen, marked, nil
}

// markChosen marks only the admin keys and read keys of chosen, because the marks hold no others, so a break-glass key and an
// agent leave by the policy's file instead.
func markChosen(s *keys.State, chosen []recovery.Key) error {
	for _, k := range chosen {
		if k.Kind != recovery.Admin && k.Kind != recovery.Read {
			continue
		}
		if err := s.MarkRemoving(k.Line); err != nil {
			return err
		}
	}
	return nil
}

func ofKind(chosen []recovery.Key, kind recovery.Kind) []recovery.Key {
	var out []recovery.Key
	for _, k := range chosen {
		if k.Kind == kind {
			out = append(out, k)
		}
	}
	return out
}

func linesOf(keys []recovery.Key) []string {
	lines := make([]string, len(keys))
	for i, k := range keys {
		lines[i] = k.Line
	}
	return lines
}

// adminKeysCalled are the admin keys of doc that labels name, in the order of labels. A label that doc gives no admin key names
// none, because its revoke landed already.
func adminKeysCalled(doc policydoc.Doc, labels []string) []policydoc.AdminKey {
	var out []policydoc.AdminKey
	for _, label := range labels {
		for _, k := range doc.AdminKeys.All() {
			if k.Label == label {
				out = append(out, k)
			}
		}
	}
	return out
}

// reviewHistory counts the room for admin keys over the keys that r.s marks, so that the answers keep the admin keys that a
// change needs whatever else is revoked with the lost key.
func (r revocation) reviewHistory(history recovery.History, lost string, spare []string, ask recovery.Ask) ([]recovery.Key, error) {
	limits := recovery.Limits{Spare: spare, AdminRoom: adminsStaying(r.head.Doc(), *r.s, "") - int(r.head.Doc().AdminThreshold)} //nolint:gosec // G115: a threshold is at most 15
	return recovery.Review(r.p.Admin.Out, ask, lost, history, limits)
}

// signingKey is the public key of the key that signs for this device, which the marks in memory keep from being the key that
// is revoked ([keys.State.SignerLabel]).
func (r revocation) signingKey() (ssh.PublicKey, error) {
	label := r.s.SignerLabel()
	for _, k := range r.s.Keys {
		if label != "" && k.Label == label {
			return names.KeyLine(k.Pub)
		}
	}
	return nil, errors.New("no admin key of this device can sign, so nothing was revoked")
}

// askDefaultYes reads 1 answer where only y, yes, n, no, an empty answer and the end of input count, the empty ones as yes.
// Any other answer is a refusal, because nothing has been done yet and a guess would drop a key.
func (r revocation) askDefaultYes(question string) (bool, error) {
	say(r.p.Admin.Err, "%s [Y/n] ", question)
	line, err := bufio.NewReader(r.p.Admin.In).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	switch answer := strings.ToLower(strings.TrimSpace(line)); answer {
	case "", "y", "yes":
		return true, nil
	case "n", "no":
		return false, nil
	default:
		return false, fmt.Errorf("%s is not an answer: say y, n or nothing, so nothing was revoked", canon.Quote([]byte(answer)))
	}
}

// publishWithout takes the chosen agents and break-glass keys out of policy.yaml first, and [Publisher.withPolicyEdit]
// restores the file when the publish does not happen.
func (p Publisher) publishWithout(ctx context.Context, paths localstate.Paths, chosen []recovery.Key) error {
	if len(ofKind(chosen, recovery.Agent)) == 0 && len(ofKind(chosen, recovery.BreakGlass)) == 0 {
		return p.Publish(ctx)
	}
	remove := func(file []byte) ([]byte, error) { return fileWithout(file, chosen) }
	words := editWords{lead: "the key is revoked", kept: "is left without the agents and break-glass keys", change: "Their removal", restored: func([]byte) string {
		return ". The record revokes their keys, and they stay in the file until tlmaccess agent revoke takes each agent out and you take each break-glass key out of break_glass"
	}}
	return p.withPolicyEdit(ctx, paths, remove, p.Publish, words)
}

// fileWithout drops only an agent that the file holds with the key the review found, since the owner's own agent of that name
// was never asked about. A delegation whose scope empties leaves with it, as in the drops' policy.
func fileWithout(data []byte, chosen []recovery.Key) ([]byte, error) {
	take, _, err := splitAgents(data, ofKind(chosen, recovery.Agent))
	if err != nil {
		return nil, err
	}
	next, err := policy.RemoveAgents(data, take)
	if err != nil {
		return nil, err
	}
	return policy.RemoveBreakGlass(next, linesOf(ofKind(chosen, recovery.BreakGlass)))
}

// readKeysOf are the lines of the head's read keys that go with the admin key called label: the read key of its device, unless
// it is this device's own, whose device moves to another key instead ([policy.NextSources]).
func (r revocation) readKeysOf(label string) []string {
	return deviceReadKeys(r.head.Doc(), label, r.s.ReadKey)
}

// deviceReadKeys are the lines of the read keys of doc whose device is label, except the key line own. It is the 1 owner of
// which read keys go with a device, for a key revoke and for a recovery.
func deviceReadKeys(doc policydoc.Doc, label, own string) []string {
	var lines []string
	for _, k := range doc.ReadKeys.All() {
		if k.Device == label && !names.SameKey(k.Key, own) {
			lines = append(lines, k.Key)
		}
	}
	return lines
}

// nextThreshold is the value for [keys.State.Require] once the admin keys that s marks have left the policy. A threshold
// that would equal the number of keys left, with 2 or more, is lowered by 1, because a removal is never refused for it
// ([keys.CheckAllKeys]).
func nextThreshold(s keys.State, head policydoc.Doc) uint64 {
	left := 0
	for _, k := range s.Keys {
		if k.Staged {
			left++
		}
	}
	for _, k := range head.AdminKeys.All() {
		if !s.IsRemoving(k.Key) {
			left++
		}
	}
	asked := cmp.Or(s.Require, head.AdminThreshold)
	target := min(asked, uint64(left))               //nolint:gosec // G115: left is at most the 16 keys of a policy
	if keys.CheckAllKeys(int(target), left) != nil { //nolint:gosec // G115: a threshold is at most 15
		target--
	}
	if target == asked {
		return s.Require
	}
	return target
}
