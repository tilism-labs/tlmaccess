package publish

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/held"
	"github.com/tilism-labs/tlmaccess/internal/client/kept"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// errCapRefused is the coordination service's REFUSAL_CAP for a record: a limit that it keeps for the record is full, in
// entries that the count of entries in force can't see. The refusal does not say which limit.
var errCapRefused = errors.New("the coordination service refused the record for its cap")

const maxRequestPages = 20

// ErrSkippedUntilQuorum is an owner record that the coordination service stored, whose entry hosts skip until more
// admin keys have signed it. It is no failure, and it is not done.
var ErrSkippedUntilQuorum = errors.New("publish: the record is stored, and hosts skip its entry until a quorum signs it")

// ErrPairWaits is wrapped by the error of a command that edits policy.yaml and publishes when its publish fails and a signed
// pair is kept. policy.yaml then stays as edited, and the next step is tlmaccess publish, never the command again.
var ErrPairWaits = errors.New("the signed policy may be saved as a signed pair")

// SavedPairNext is the next step that the owner is told of a signed pair that a publish left kept. It is the 1 text of
// every message that follows a failed agent revoke.
const SavedPairNext = "tlmaccess publish, which sends the saved pair, or says how to drop it with tlmaccess change cancel when it can't be sent"

// revocation is 1 run of a revoke command. An offline run has no service and no read key, and its head is the one that this
// device stored.
type revocation struct {
	p        Publisher
	owner    string
	service  *svc.Service
	s        *keys.State
	read     *keys.ReadKey
	head     policydoc.Parsed
	verifier sigdoc.Verifier
	offline  bool
}

// openRevocation follows the head and refuses one that has lapsed, because a record is judged against a head that the
// coordination service and the hosts still accept. It never uses the held copy that a renewal follows.
func (p Publisher) openRevocation(ctx context.Context, paths localstate.Paths, s *keys.State, hint string) (revocation, error) {
	service, err := s.Service()
	if err != nil {
		return revocation{}, err
	}
	read, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return revocation{}, err
	}
	head, v, expired, err := p.followHead(ctx, paths, service, s, read.Read)
	if err != nil {
		if hint != "" {
			err = fmt.Errorf("%w. %s", err, hint)
		}
		return revocation{}, err
	}
	if expired {
		return revocation{}, errRevocationExpired(head.Doc())
	}
	return revocation{p: p, owner: paths.Owner, service: service, s: s, read: read, head: head, verifier: v}, nil
}

// revocationOn is [Publisher.openRevocation] for a run that has followed the head already, and refuses a lapsed head as
// openRevocation does. It follows nothing, so a publish from another device after the run's follow can't change which key it
// revokes.
func (p Publisher) revocationOn(ctx context.Context, paths localstate.Paths, s *keys.State, head policydoc.Parsed, expired bool) (revocation, error) {
	if expired {
		return revocation{}, errRevocationExpired(head.Doc())
	}
	service, err := s.Service()
	if err != nil {
		return revocation{}, err
	}
	read, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return revocation{}, err
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return revocation{}, err
	}
	return revocation{p: p, owner: paths.Owner, service: service, s: s, read: read, head: head, verifier: v}, nil
}

func errRevocationExpired(doc policydoc.Doc) error {
	return fmt.Errorf("your published policy expired at %s, so nothing was revoked. %s", expiryOf(doc), republishAdvice)
}

// openStoredRevocation is [Publisher.openRevocation] for a run that asks the coordination service nothing and opens no read
// key, so a locked key and a service that is down both leave it able to sign. A stored head that has lapsed is refused.
func (p Publisher) openStoredRevocation(ctx context.Context, paths localstate.Paths, s *keys.State) (revocation, error) {
	head, err := p.StateHead(ctx, paths, *s)
	if errors.Is(err, policydoc.ErrExpired) {
		err = fmt.Errorf("%w. %s", err, republishAdvice)
	}
	if err != nil {
		return revocation{}, fmt.Errorf("this device can't sign a revocation without the coordination service, so nothing was revoked: %w", err)
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return revocation{}, err
	}
	return revocation{p: p, owner: paths.Owner, s: s, head: head, verifier: v, offline: true}, nil
}

// ErrRecordHeld is a revocation that this device signed and holds, and that the coordination service has no verdict on.
// `tlmaccess host push` sends the record to the servers, and the next publish posts it. It is no failure and it is not done,
// so the command ends in exit 3.
var ErrRecordHeld = errors.New("publish: the revocation is held on this device")

type heldRecord struct {
	name, kind, tail string
	version          uint64
	cause            error
}

func (h *heldRecord) Error() string {
	text := fmt.Sprintf("Signed the revocation of the agent %s as %s under policy v%d. It is held on this device and the coordination service doesn't have it yet", canon.Quote([]byte(h.name)), h.kind, h.version)
	if h.cause != nil {
		text += fmt.Sprintf(" (%v)", h.cause)
	}
	return text + ". tlmaccess host push delivers it to your servers now, and tlmaccess publish sends it to the coordination service once it is back, then takes the agent out of the policy. " + h.tail
}

func (h *heldRecord) Is(target error) bool { return target == ErrRecordHeld }

type notSent struct{ err error }

func (n *notSent) Error() string {
	return "the record is held on this device for tlmaccess host push and the next tlmaccess publish, and could not be sent to the coordination service: " + n.err.Error()
}

func (n *notSent) Unwrap() error { return n.err }

func (n *notSent) Is(target error) bool { return target == ErrRecordHeld }

func offlineHint(name string) string {
	return fmt.Sprintf("With the coordination service down, tlmaccess agent revoke %s --offline signs it on this device, and tlmaccess host push delivers it.", canon.Quote([]byte(name)))
}

// RevokeAgent is `tlmaccess agent revoke NAME`: it posts an agent record signed by the read key, or an owner record for 1
// touch when the agent role's room can't take it, then takes the agent out of policy.yaml and publishes. A failed publish
// restores the file, but the revocation stands. A post with no verdict leaves the record held, only takes the agent out of
// policy.yaml, and returns [ErrRecordHeld].
func (p Publisher) RevokeAgent(ctx context.Context, name string) error {
	return p.revokeAndDrop(ctx, name, func(ctx context.Context, paths localstate.Paths, s *keys.State) (revocation, error) {
		return p.openRevocation(ctx, paths, s, offlineHint(name))
	})
}

// RevokeAgentOffline is `tlmaccess agent revoke NAME --offline`: it signs 1 owner record under the head that this device
// stored, with no call to the coordination service and no read key, and holds it. It never publishes, so once it signed
// it ends in [ErrRecordHeld] after taking the agent out of policy.yaml.
func (p Publisher) RevokeAgentOffline(ctx context.Context, name string) error {
	return p.revokeAndDrop(ctx, name, p.openStoredRevocation)
}

// revokeAndDrop runs the revocation that open makes of name under the owner lock, then the wrapper half. A held record
// skips the publish, because the service that it needs may be the one that is down.
func (p Publisher) revokeAndDrop(ctx context.Context, name string, open func(context.Context, localstate.Paths, *keys.State) (revocation, error)) error {
	var paths localstate.Paths
	var local bool
	err := p.Admin.LockedState(func(ps localstate.Paths, s *keys.State) error {
		paths = ps
		r, err := open(ctx, ps, s)
		if err != nil {
			return err
		}
		local = r.service.Local()
		return r.revokeAgent(ctx, name)
	})
	var h *heldRecord
	switch {
	case errors.As(err, &h):
		h.tail = p.takeAgentOut(paths, name)
		return h
	case err != nil:
		return err
	}
	if err := p.dropAgentAndPublish(ctx, paths, name); err != nil || !local {
		return err
	}
	return p.doneIfHeadLacksAgent(ctx, name)
}

// ErrHeadHoldsAgent is wrapped by the error of an agent revoke on an account with no service whose publish returned nil
// while the head still names the agent, as after a kept pair was sent or when policy.yaml already lacked the agent. The
// step that goes on is `tlmaccess publish`.
var ErrHeadHoldsAgent = errors.New("the head still names the agent")

// doneIfHeadLacksAgent is done only when the head that this device stored no longer names the agent. With no service only
// such a head ends the agent's access: its record names the agent's keys, and a copy of its ca_key signs under any key ID.
func (p Publisher) doneIfHeadLacksAgent(ctx context.Context, name string) error {
	quoted := canon.Quote([]byte(name))
	head, err := p.storedHead(ctx)
	if err != nil {
		return AfterRecordError{Err: fmt.Errorf("the publish ended, but the head could not be read to see that it lacks the agent %s: %w", quoted, err)}
	}
	doc := head.Doc()
	_, agent := doc.Agents.Get(name)
	_, delegation := doc.Delegations.Get(name)
	if agent || delegation {
		return AfterRecordError{Err: fmt.Errorf("%w: the head is version %d, which still names the agent %s, so its CA key still logs in to the servers that run it", ErrHeadHoldsAgent, doc.Version, quoted)}
	}
	return nil
}

// revokeAgent signs and sends the record that revokes name. Offline it signs the owner record only, because the read key is
// not opened and the room of the agent role can't be counted.
func (r revocation) revokeAgent(ctx context.Context, name string) error {
	now := r.p.Admin.Now()
	rev, err := agentRevocation(r.head.Doc(), name, now)
	if err != nil {
		return err
	}
	why, local := r.whyOffline(), r.service.Local()
	// With no service the servers take the record in the push that also brings the policy without the agent, and they
	// judge an agent record, which may name only an agent of the policy, by that policy.
	if local {
		why = "Your servers get this record with the policy that no longer names the agent, so it can't go as an agent record."
	}
	if !r.offline && !local {
		// The count's pass feeds the kept set after the record is sent, because the feed checks the signatures of every listed
		// record, and a revocation does not wait for that.
		seen := newTenantPass(r.owner)
		defer r.keepSeen(ctx, seen)
		var done bool
		if why, done, err = r.tryAgentRecord(ctx, name, rev, now, seen); done || err != nil {
			return err
		}
	}
	say(r.p.Admin.Out, "%s The same entries go as an owner record, which has no cap and takes 1 touch.\n", why)
	rev.Role = "owner"
	rec, err := r.signed(ctx, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, r.signAsOwner(ctx, nil))
	if err != nil {
		return err
	}
	return r.send(ctx, rec, name, "an owner record")
}

// tryAgentRecord signs and sends the agent record of rev unless [revocation.whyOwnerRecord] gives a reason to send it as an
// owner record, and returns that reason. A cap refusal is a reason too, because a cap never blocks a revocation.
func (r revocation) tryAgentRecord(ctx context.Context, name string, rev bundle.Revocation, now time.Time, seen *tenantPass) (why string, done bool, err error) {
	rec, err := r.signed(ctx, bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent, rev, r.read.SignAgentRecord)
	if err != nil {
		return "", false, err
	}
	if why, err = r.whyOwnerRecord(ctx, rec.parsed, now, seen); err != nil || why != "" {
		return why, false, err
	}
	if err := r.send(ctx, rec, name, "an agent record"); !errors.Is(err, errCapRefused) {
		return "", true, err
	}
	return "The coordination service refused the agent record for its cap. " + capLimits(rec.entry, r.head.Doc().AdminThreshold), false, nil
}

// send has rec posted, or held when the run is offline. A record that is held is the [*heldRecord] that the caller
// finishes.
func (r revocation) send(ctx context.Context, rec record, name, kind string) error {
	h := &heldRecord{name: name, kind: kind, version: r.head.Doc().Version}
	if r.offline {
		if err := r.hold(rec); err != nil {
			return err
		}
		return h
	}
	var unsent *notSent
	switch err := r.post(ctx, rec); {
	case errors.As(err, &unsent):
		h.cause = unsent.err
		return h
	case err != nil:
		return err
	}
	r.sayPosted(name)
	return nil
}

// keepRecord keeps rec for `tlmaccess host push` ([held.KeepRecord]), and says whether it is held, which a keep whose prune
// failed after the write is. err may be set for a record that is held.
func (r revocation) keepRecord(rec record) (kept bool, err error) {
	err = held.KeepRecord(r.owner, rec.entry)
	var pruned *held.PruneError
	return err == nil || errors.As(err, &pruned), err
}

// hold keeps rec, which is all that an offline revocation does with it. A record that can't be kept is signed and nowhere, so
// nothing is revoked.
func (r revocation) hold(rec record) error {
	kept, err := r.keepRecord(rec)
	switch {
	case !kept:
		return fmt.Errorf("the record could not be kept on this device, so nothing was revoked: %w", err)
	case err != nil:
		sayKeepFailed(r.p.Admin.Err, "this record", err)
	}
	return nil
}

func (r revocation) sayPosted(name string) {
	if r.service.Local() {
		say(r.p.Admin.Out, "Revoked the agent %s on this device, which sends the revocation to your servers once the policy is published.\n", canon.Quote([]byte(name)))
		return
	}
	say(r.p.Admin.Out, "Posted the revocation of the agent %s to the coordination service, which gives it to hosts when they sync.\n", canon.Quote([]byte(name)))
}

// whyOffline is the reason that an offline run signs an owner record, and "" for an online run, and a run asks it before
// [revocation.whyOwnerRecord]. The agent role's room can't be counted without the service, and a cap never blocks a
// revocation.
func (r revocation) whyOffline() string {
	if !r.offline {
		return ""
	}
	return "The coordination service is not asked with --offline, so the agent role's room can't be counted, and hosts might refuse an agent record."
}

// whyOwnerRecord is the reason that the revocation goes as an owner record without an agent record being tried, and ""
// when one is to be tried. A cap never blocks a revocation, so a full agent role and a count that can't be made give the
// same cue; only the owner's interrupt is an error.
func (r revocation) whyOwnerRecord(ctx context.Context, rec bundle.Parsed, now time.Time, seen *tenantPass) (string, error) {
	full, err := r.agentRoleFull(ctx, rec, now, seen)
	switch {
	case ctx.Err() != nil:
		return "", ctx.Err()
	case err != nil:
		return fmt.Sprintf("The agent role's room could not be counted (%v), so hosts might refuse an agent record.", err), nil
	case full:
		return fmt.Sprintf("The agent role is at its cap of %d entries on a server, so hosts would refuse an agent record.", agentCap), nil
	}
	return "", nil
}

// agentRevocation builds the agent record that revokes name from doc alone, so it names no key that is no agent's, and a name that doc does not hold
// is refused before anything is signed. Its ID entries end [policydoc.UnprovenCertEnd] after now, which no login certificate outlives, and no
// earlier.
func agentRevocation(doc policydoc.Doc, name string, now time.Time) (bundle.Revocation, error) {
	agent, ok := doc.Agents.Get(name)
	if !ok {
		return bundle.Revocation{}, fmt.Errorf("the published policy has no agent %s, so nothing was revoked", canon.Quote([]byte(name)))
	}
	add := []bundle.Target{{Key: agent.Key}}
	for _, ca := range agentCAs(doc) {
		add = append(add, bundle.Target{CA: ca, ID: name, NotAfter: now.Unix() + policydoc.UnprovenCertEnd})
	}
	return bundle.Revocation{Tenant: doc.Tenant, Role: "agent", Scope: "tenant", TS: uint64(now.Unix()), Add: bundle.NewList(add...)}, nil //nolint:gosec // G115: the clock is after 1970
}

// agentCAs are the key lines of the CAs that sign an agent's certificates: the routine CA, and each key of a delegation that
// signs certificates.
func agentCAs(doc policydoc.Doc) []string {
	var cas []string
	if doc.RoutineCA != "" {
		cas = append(cas, doc.RoutineCA)
	}
	for d := range doc.Delegations.All() {
		if !canon.ListHas(d.Value.Scope.Kinds, "cert") {
			continue
		}
		for _, k := range d.Value.Keys.All() {
			cas = append(cas, k)
		}
	}
	return cas
}

// record is a revocation record that is signed, read back through the dual verifier and judged by the head's role rules as
// the coordination service judges it, so that what is sent is what a host reads.
type record struct {
	entry  *commonv1.Entry
	parsed bundle.Parsed
	// kept is the record as admission keeps it; its Refused says an owner record has fewer signatures than its entries need,
	// which hosts keep and skip.
	kept bundle.Record
}

// signed has sign sign rev as a record of kind in namespace and reads it back, and a record that
// [policydoc.CheckTenantRecord] refuses, which includes one of 1 server's scope, is never sent. Each caller posts the record,
// or none of it, before it signs another, so the room of this device's own posts is asked of this 1 record.
func (r revocation) signed(ctx context.Context, kind bundle.Kind, namespace string, rev bundle.Revocation, sign func(msg []byte) ([]byte, error)) (record, error) {
	msg, err := recordBytes(kind, rev)
	if err != nil {
		return record{}, err
	}
	r.p.postsFull(r.owner, []kept.Post{{Scope: rev.Scope, Size: len(msg)}})
	return r.signedUnder(ctx, kind, namespace, rev, sign, policydoc.CheckTenantRecord)
}

func recordBytes(kind bundle.Kind, rev bundle.Revocation) ([]byte, error) {
	_, msg, err := bundle.NewRevocationDraft(kind, rev)
	if err != nil {
		return nil, fmt.Errorf("the record can't be made, so nothing was revoked: %w", err)
	}
	return msg, nil
}

// signedUnder is [revocation.signed] with check as the verdict and without asking the room of this device's own posts,
// which a caller that signs a batch asks once of the whole batch. The drops' records take [policydoc.CheckPolicyRecord],
// because a carried record can be of 1 server's scope.
func (r revocation) signedUnder(ctx context.Context, kind bundle.Kind, namespace string, rev bundle.Revocation, sign func(msg []byte) ([]byte, error), check func(policydoc.Doc, bundle.Parsed) (bundle.Record, error)) (record, error) {
	msg, err := recordBytes(kind, rev)
	if err != nil {
		return record{}, err
	}
	sig, err := sign(msg)
	if err != nil {
		return record{}, err
	}
	signers, _ := policydoc.RecordKeys(r.head.Doc(), namespace)
	verified, err := r.verifier.VerifyAll(ctx, signers, namespace, msg, [][]byte{sig}, 1)
	if err != nil {
		return record{}, fmt.Errorf("the signed record does not verify, so nothing was revoked: %w", err)
	}
	parsed, err := bundle.Parse(verified)
	if err != nil {
		return record{}, err
	}
	kept, err := check(r.head.Doc(), parsed)
	if err != nil {
		return record{}, fmt.Errorf("the record is one that its role may not send, so nothing was revoked: %w", err)
	}
	return record{entry: &commonv1.Entry{Object: msg, Sigs: [][]byte{sig}}, parsed: parsed, kept: kept}, nil
}

// signAsOwner signs a record of the owner namespace through the gate. named are the canonical bytes of the records that msg
// retires, which [gate.Gate.SignRecord] has the owner see. A caller that leaves named out of a record that holds a retire
// gets [gate.ErrUseSignRecord] and nothing is signed.
func (r revocation) signAsOwner(ctx context.Context, named [][]byte) func(msg []byte) ([]byte, error) {
	return func(msg []byte) ([]byte, error) {
		g, err := r.p.Admin.SigningGate(ctx, *r.s)
		if err != nil {
			return nil, err
		}
		if len(named) > 0 {
			say(r.p.Admin.Err, "%s\n", g.Asking("the revocation"))
			return g.SignRecord(msg, named, r.p.confirmRetire)
		}
		if err := g.Register(bundle.NamespaceRevokeOwner, msg); err != nil {
			return nil, err
		}
		say(r.p.Admin.Err, "%s\n", g.Asking("the revocation"))
		return sshsig.Sign(g, bundle.NamespaceRevokeOwner, msg)
	}
}

// post sends rec under a call token of the read key and refuses any verdict but stored or duplicate; a cap refusal wraps
// [errCapRefused]. The record is kept for `tlmaccess host push` first, so a service that is down still leaves it on this device,
// and a failed keep never stops the post. A post that gets no verdict is a [*notSent] when the record is held.
func (r revocation) post(ctx context.Context, rec record) error {
	kept, err := r.keepRecord(rec)
	if err != nil {
		sayKeepFailed(r.p.Admin.Err, "this record", err)
	}
	verdicts, err := r.p.postEntries(ctx, r.service, r.s.Tenant, r.read.Call, r.owner, []*commonv1.Entry{rec.entry})
	switch {
	case err != nil && kept:
		return &notSent{err}
	case err != nil:
		return fmt.Errorf("the record is not held on this device and could not be sent, so nothing is revoked yet: %w", err)
	case !verdicts[0].refused:
		return nil
	case verdicts[0].refusal == ownerv1.Refusal_REFUSAL_CAP:
		return &recordRefused{why: verdicts[0].refusal, msg: fmt.Sprintf("%v, so nothing is revoked by it. %s", errCapRefused, capLimits(rec.entry, r.head.Doc().AdminThreshold))}
	}
	return &recordRefused{why: verdicts[0].refusal, msg: fmt.Sprintf("the coordination service refused the record (%s), so nothing is revoked", verdicts[0].refusal)}
}

// recordRefused is the coordination service's refusal of 1 record that [revocation.post] sent, so a caller that goes on
// past a refusal tells it from a post that got no verdict. A cap refusal unwraps to [errCapRefused].
type recordRefused struct {
	why ownerv1.Refusal
	msg string
}

func (e *recordRefused) Error() string { return e.msg }

func (e *recordRefused) Unwrap() error {
	if e.why == ownerv1.Refusal_REFUSAL_CAP {
		return errCapRefused
	}
	return nil
}

// dropAgentAndPublish takes the agent out of policy.yaml, with what [policy.RemoveAgent] takes beside it, and publishes, through
// [Publisher.withPolicyEdit]. A publish that kept a change that waits for more admin keys is never reported as published.
func (p Publisher) dropAgentAndPublish(ctx context.Context, paths localstate.Paths, name string) error {
	remove, words := p.agentRemoval(paths, name, "the agent is revoked")
	return p.withPolicyEdit(ctx, paths, remove, p.Publish, words)
}

// takeAgentOut is the edit half of [Publisher.dropAgentAndPublish] for a held revocation, which publishes nothing. It
// leaves policy.yaml without the agent whatever happens after, and returns the sentence that is true of the file.
func (p Publisher) takeAgentOut(paths localstate.Paths, name string) string {
	remove, words := p.agentRemoval(paths, name, "the revocation is held")
	file := filepath.Join(paths.Owner, policy.FileName)
	switch _, err := p.editPolicyFile(paths, remove, words); {
	case errors.Is(err, errNothingToEdit):
		return "policy.yaml needs no change."
	case err != nil:
		return fmt.Sprintf("%v. Take the agent out of %s by hand before the next tlmaccess publish, with its grants and each scope.agents entry that names it, and delete a delegation whose scope.agents that empties, because a scope with no agent lets in every agent.", err, file)
	}
	// A kept change that waits is sent by the next publish, so the removal goes in the one after it. A file that can't be told
	// to have one is treated as one that has.
	if waits, err := localstate.PendingPublishExists(paths.Owner); waits || err != nil {
		return "policy.yaml is left without the agent, and the removal goes in the publish after the change that waits completes or is cancelled."
	}
	return "policy.yaml is left without the agent."
}

// agentRemoval says what the edit takes out of policy.yaml beside the agent before any publish shows its diff, because a
// scope entry or a delegation that leaves is access the owner did not name.
func (p Publisher) agentRemoval(paths localstate.Paths, name, lead string) (edit func(old []byte) ([]byte, error), words editWords) {
	file := filepath.Join(paths.Owner, policy.FileName)
	remove := func(old []byte) ([]byte, error) {
		next, err := policy.RemoveAgent(old, name)
		if errors.Is(err, policy.ErrNoSuchAgent) {
			say(p.Admin.Out, "%s has no agent %s, so it needs no change. Run tlmaccess publish to publish it as it is.\n", file, canon.Quote([]byte(name)))
			return nil, errNothingToEdit
		}
		if err != nil {
			return nil, err
		}
		before, err := delegationsOf(old)
		if err != nil {
			return nil, err
		}
		after, err := delegationsOf(next)
		if err != nil {
			return nil, fmt.Errorf("policy.yaml without the agent does not read: %w", err)
		}
		if lines := agentDropLines(name, before, after); len(lines) > 0 {
			say(p.Admin.Out, "The edit that takes the agent out of %s takes its grants with it.\n", file)
			for _, line := range lines {
				say(p.Admin.Out, "%s\n", line)
			}
		}
		return next, nil
	}
	return remove, editWords{lead: lead, kept: "is left without it", change: "The removal"}
}

func agentDropLines(name string, before, after policydoc.Entries[policydoc.Delegation]) []string {
	var lines []string
	for d := range before.All() {
		if _, stays := after.Get(d.Name); stays && canon.ListHas(d.Value.Scope.Agents, name) {
			lines = append(lines, fmt.Sprintf("It also takes the agent out of the scope.agents of the delegation %s, which names other agents and stays.", canon.Quote([]byte(d.Name))))
		}
	}
	for _, id := range besideOf(before, after, nil, nil, nil).delegations {
		lines = append(lines, delegationDropLine(id))
	}
	return lines
}

// errNothingToEdit is what an edit of [Publisher.withPolicyEdit] returns when policy.yaml needs no change and the owner was
// told so, which ends the wrapper with no publish and no error.
var errNothingToEdit = errors.New("publish: policy.yaml needs no edit")

// errPolicyOut is what a publish function of [Publisher.withPolicyEdit] wraps when the coordination service holds the
// policy that the edit is part of, so the file stays: it is the source of the published head.
var errPolicyOut = errors.New("the coordination service holds the policy")

type editWords struct {
	lead, kept, change, afterPair, next string
	restored                            func(old []byte) string
}

// editPolicyFile replaces policy.yaml with what edit makes of it and returns the file as it was. A file that edit leaves as it
// is gives [errNothingToEdit].
func (p Publisher) editPolicyFile(paths localstate.Paths, edit func(old []byte) ([]byte, error), w editWords) (old []byte, err error) {
	file := filepath.Join(paths.Owner, policy.FileName)
	old, err = policy.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("%s, and %s could not be read: %w", w.lead, file, err)
	}
	next, err := edit(old)
	switch {
	case errors.Is(err, errNothingToEdit):
		return old, err
	case err != nil:
		return nil, fmt.Errorf("%s, and %s was left as it is: %w", w.lead, file, err)
	}
	return old, localstate.WriteFile(file, next)
}

// withPolicyEdit replaces policy.yaml with what edit makes of it, runs publish, and restores the file when the publish does
// not happen. The edit stays when a signed pair is kept, a change waits ([ErrChangeWaits]) or the error wraps [errPolicyOut],
// and a file that can't be told to have a change or a pair counts as one that has. edit returning [errNothingToEdit] ends it
// with nil.
func (p Publisher) withPolicyEdit(ctx context.Context, paths localstate.Paths, edit func(old []byte) ([]byte, error), publish func(context.Context) error, w editWords) error {
	file := filepath.Join(paths.Owner, policy.FileName)
	old, err := p.editPolicyFile(paths, edit, w)
	if errors.Is(err, errNothingToEdit) {
		return nil
	}
	if err != nil {
		return err
	}
	// A change that was kept before this publish is not the edit's.
	earlier, earlierErr := localstate.PendingPublishExists(paths.Owner)
	err = publish(ctx)
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrChangeWaits) && (earlier || earlierErr != nil):
		return fmt.Errorf("%s, and %s %s. %s goes in the next publish after the change completes or is cancelled: %w", w.lead, file, w.kept, w.change, err)
	case errors.Is(err, ErrChangeWaits):
		return fmt.Errorf("%s, and %s %s. %s is in the change that waits, which is sent when the other keys have signed it: %w", w.lead, file, w.kept, w.change, err)
	case errors.Is(err, errPolicyOut):
		return fmt.Errorf("%s, and the policy is published, so %s %s: %w", w.lead, file, w.kept, err)
	}
	waits, statErr := localstate.PendingPublishExists(paths.Owner)
	if waits || statErr != nil {
		return errors.Join(fmt.Errorf("%s, and %s %s, because %w in %s. The next step is %s%s: %w", w.lead, file, w.kept, ErrPairWaits, filepath.Join(paths.Owner, localstate.PendingPublishFile), cmp.Or(w.next, SavedPairNext), w.afterPair, err), statErr)
	}
	msg := fmt.Sprintf("%s, and %s is restored because the policy was not published", w.lead, file)
	if w.restored != nil {
		msg += w.restored(old)
	}
	return errors.Join(fmt.Errorf("%s: %w", msg, err), localstate.WriteFile(file, old))
}

const quorumSkipNote = "The record for serial %d is %s, and hosts skip its entries under the admin keys until %d admin keys have signed it. Co-signing a record is not built yet, so a certificate of that serial that an admin key signed is not revoked. Run tlmaccess agent revoke NAME to take the agent's key away, which covers the certificates of that key at once.\n"

const certWrittenNote = "The posted record has an entry for serial %d under each of the %d CAs of the policy that can sign a certificate.\n"

// RevokeCert is `tlmaccess cert revoke SERIAL`: it posts 1 owner record with a serial entry under each CA that
// [revocation.certTargets] gives, signed by 1 admin key through the gate. An entry that needs more admin keys than the record
// has is reported as skipped, with [ErrSkippedUntilQuorum], never as done. A held record ends in [ErrRecordHeld].
func (p Publisher) RevokeCert(ctx context.Context, serial uint64) error {
	return p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		r, err := p.openRevocation(ctx, paths, s, "")
		if err != nil {
			return err
		}
		now := p.Admin.Now()
		targets, err := r.certTargets(ctx, serial, now)
		if err != nil {
			return err
		}
		doc := r.head.Doc()
		rev := bundle.Revocation{Tenant: doc.Tenant, Role: "owner", Scope: "tenant", TS: uint64(now.Unix()), Add: bundle.NewList(targets...)} //nolint:gosec // G115: the clock is after 1970
		rec, err := r.signed(ctx, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, r.signAsOwner(ctx, nil))
		if err != nil {
			return err
		}
		if err := r.post(ctx, rec); err != nil {
			// A held record reaches hosts by push, which skip its entry as they would a stored one, so the owner hears that too.
			if errors.Is(err, ErrRecordHeld) && rec.kept.Refused() {
				say(p.Admin.Out, quorumSkipNote, serial, "held on this device", doc.AdminThreshold)
			}
			return err
		}
		say(p.Admin.Out, certWrittenNote, serial, len(targets))
		if rec.kept.Refused() {
			say(p.Admin.Out, quorumSkipNote, serial, "stored", doc.AdminThreshold)
			return ErrSkippedUntilQuorum
		}
		say(p.Admin.Out, "When the certificate is an agent's, run tlmaccess agent revoke NAME as well, which takes that agent's key away and covers every certificate of it.\n")
		return nil
	})
}

// certTargets gives 1 serial entry under each CA of the head that can sign a login certificate, so a service that leaves a
// certificate out of its list leaves no CA without an entry. Each ends no earlier than now plus [policydoc.UnprovenCertEnd],
// since an entry that ends before its certificate lets it log in again.
func (r revocation) certTargets(ctx context.Context, serial uint64, now time.Time) ([]bundle.Target, error) {
	doc := r.head.Doc()
	cas := append(agentCAs(doc), adminLines(doc)...)
	ends, err := r.signersOfSerial(ctx, serial, cas)
	if err != nil {
		return nil, err
	}
	floor := now.Unix() + policydoc.UnprovenCertEnd
	notAfter := make(map[string]int64, len(cas))
	for _, line := range cas {
		notAfter[line] = floor
		if ends[line] > uint64(floor) { //nolint:gosec // G115: the clock is after 1970
			notAfter[line] = notAfterOf(ends[line])
		}
	}
	targets := make([]bundle.Target, 0, len(notAfter))
	for _, line := range slices.Sorted(maps.Keys(notAfter)) {
		targets = append(targets, bundle.Target{CA: line, Serial: serial, NotAfter: notAfter[line]})
	}
	return targets, nil
}

// signersOfSerial gives, for each CA of cas that signed a stored certificate of serial, the latest valid_before of those
// certificates. It reads at most [maxRequestPages] pages, since an entry's end only lengthens with what the list shows.
func (r revocation) signersOfSerial(ctx context.Context, serial uint64, cas []string) (map[string]uint64, error) {
	ends := map[string]uint64{}
	var after *string
	for page := 0; page < maxRequestPages; page++ {
		resp, err := coordinator.ListApprovedRequests(ctx, r.service, r.s.Tenant, r.read.Read, after)
		if err != nil {
			return nil, fmt.Errorf("the approved requests could not be listed, so nothing was revoked: %w", err)
		}
		for _, req := range resp.AccessRequests() {
			if line, validBefore, ok := signerOf(req.GetCert(), serial, cas); ok {
				ends[line] = max(ends[line], validBefore)
			}
		}
		if resp.Next == nil {
			break
		}
		after = resp.Next
	}
	return ends, nil
}

// notAfterOf gives 0 for a certificate with no end, or one past what a not_after can hold, which stays until an owner
// retires its record, so that the entry never ends before its certificate does.
func notAfterOf(validBefore uint64) int64 {
	if validBefore > canon.MaxSafeInt {
		return 0
	}
	return int64(validBefore)
}

// signerOf gives the line, of cas, of the CA that signed the certificate of serial, and the end of its validity. A CA that
// is none of cas, and a signature that does not verify, give false, so the coordination service cannot name a CA that did
// not sign.
func signerOf(raw []byte, serial uint64, cas []string) (line string, validBefore uint64, ok bool) {
	pub, err := ssh.ParsePublicKey(raw)
	cert, isCert := pub.(*ssh.Certificate)
	if err != nil || !isCert || cert.Serial != serial || cert.SignatureKey == nil || cert.Signature == nil {
		return "", 0, false
	}
	for _, line := range cas {
		if ca, err := names.KeyLine(line); err == nil && bytes.Equal(ca.Marshal(), cert.SignatureKey.Marshal()) {
			return line, cert.ValidBefore, signatureHolds(cert)
		}
	}
	return "", 0, false
}

// signatureHolds reports whether the signing key of cert made its signature. It judges cert at its own start, since an
// expired certificate is still the one that the entry names.
func signatureHolds(cert *ssh.Certificate) bool {
	checker := ssh.CertChecker{
		SupportedCriticalOptions: slices.Collect(maps.Keys(cert.CriticalOptions)),
		IsUserAuthority:          func(ssh.PublicKey) bool { return true },
		Clock:                    func() time.Time { return time.Unix(int64(min(cert.ValidAfter, math.MaxInt64)), 0) },
	}
	principal := ""
	if len(cert.ValidPrincipals) > 0 {
		principal = cert.ValidPrincipals[0]
	}
	return checker.CheckCert(principal, cert) == nil
}

func adminLines(doc policydoc.Doc) []string {
	var lines []string
	for _, k := range doc.AdminKeys.All() {
		lines = append(lines, k.Key)
	}
	return lines
}
