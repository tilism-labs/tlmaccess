// Package verify decides what apply does with an object that arrived in its inbox: accept it, drop it as stale, defer
// it, or refuse it. It writes nothing and imports no network package, and nothing is parsed before a signature covers
// it.
package verify

import (
	"context"
	"errors"
	"fmt"
	"iter"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

type Outcome int

const (
	// Accepted means that every check passed. Apply acts on the object.
	Accepted Outcome = iota + 1
	// Replay is a grants document that is the applied one, byte for byte. It verified, and there is nothing to apply.
	Replay
	// Stale is dropped with no refusal record: a grants document at or below the applied version or one that
	// replaced.json lists, or a record that the host already holds in a copy that is no worse.
	Stale
	// Deferred waits for a document that has not applied yet: a grants document whose signer or `previous` is not yet
	// known to the applied state, or a record when no grants document has applied. It is neither applied nor recorded
	// as refused, and sync fetches it again.
	Deferred
	// Refused is recorded, with the reason, and counted.
	Refused
)

func (o Outcome) String() string {
	switch o {
	case Accepted:
		return "accepted"
	case Replay:
		return "replay"
	case Stale:
		return "stale"
	case Deferred:
		return "deferred"
	case Refused:
		return "refused"
	}
	return fmt.Sprintf("outcome(%d)", int(o))
}

// Verdict is an outcome and the error that gave it. Reason is nil for Accepted, Replay and a record that is Stale because
// the host holds a copy that is no worse; otherwise it wraps the deciding sentinel of pkg/bundle or pkg/sshsig, whose
// text holds no key or signature.
type Verdict struct {
	Outcome Outcome
	Reason  error
}

// GrantsVerdict is the verdict on a grants document. Doc is the verified document when the outcome is Accepted, and Step
// is what apply does besides applying it ([bundle.Step.Replaces]).
type GrantsVerdict struct {
	Verdict
	Doc  bundle.Parsed
	Step bundle.Step
}

type Signed struct {
	Raw  []byte
	Sigs [][]byte
}

// RecordVerdict is the verdict on a revocation record, and says whether apply keeps it, since the records digest counts
// every record that the host keeps, whatever its verdict, and none that it never stored.
type RecordVerdict struct {
	Verdict
	// Kept is set when apply stores this copy of the record in place of any copy it holds, with [bundle.Stored.Refused] set
	// when the outcome is Refused. It is set for an Accepted record, a Refused one whose signatures verified and that is for
	// this host, and a record that verified and did not parse, which the host keeps as inert.
	Kept bool
	// Namespace and Signers are the namespace that the signatures verified in and the distinct keys of the role that
	// signed. They are set only when Kept is.
	Namespace string
	Signers   []ssh.PublicKey
	// Basis is the basis of a refusal that a later document can change ([Readmissible]) under the applied document
	// ([bundle.Bases]). It is set only when Kept is and the record is refused so.
	Basis string
	// Record is the record to keep when the outcome is Accepted. An owner record whose signatures do not support all of
	// its entries is Accepted with [bundle.Record.Refused] set.
	Record bundle.Record
	exempt bool
}

// Waits reports whether the kept record can revoke what the live generation does not, so that it waits for a render while a
// full revoked set holds renders off. A Refused record and an exempt copy that replaces a quarantined record do not wait.
func (v RecordVerdict) Waits() bool { return v.Outcome != Refused && !v.exempt }

// Enrolment is what the host recorded when it enrolled, which verifies its first document.
type Enrolment struct {
	Tenant, Server string
	AdminKeys      []ssh.PublicKey
	Threshold      int
	// BreakGlass and RecoveryKeys are the keys of the head that the host enrolled at, which the first document names,
	// as [bundle.CheckFirst] holds it to.
	BreakGlass, RecoveryKeys []ssh.PublicKey
	// Version is the version of the head that the host enrolled at, which the first document may not be below. It is
	// 0 for no floor.
	Version uint64
	// NoCoordinator is an enrolment whose anchor said it has no coordinator: no sync.json, and documents arrive only by push. A
	// re-enrolment of an applied host compares it with the rest, so it can't be switched without enrolling afresh.
	NoCoordinator bool
}

// State is the applied state that verification reads. An implementation reads from disk on every call and trusts nothing it
// has not checked: AppliedCurrent re-checks the recorded hash and re-verifies the signatures before it parses, so that a
// swapped file is an error.
type State interface {
	// AppliedCurrent is the grants document that the host runs, as the [bundle.Current] that the next chain check reads.
	// ok is false for a host that has applied none, whose first document is held to its [Enrolment] instead.
	AppliedCurrent(ctx context.Context) (cur bundle.Current, ok bool, err error)
	// Enrolment is read only when no document has applied.
	Enrolment(ctx context.Context) (Enrolment, error)
	// ThresholdFloor is the admin threshold of the last document that applied forward, which a revert or a new enrolment does
	// not lower, and 0 for a host that has none.
	ThresholdFloor(ctx context.Context) (int, error)
	Replaced(ctx context.Context) ([]string, error)
	// Records are the revocation records that the host holds. The sequence must give the same records each time it is
	// ranged over, because 1 admission reads it up to 6 times.
	Records(ctx context.Context) iter.Seq2[bundle.Stored, error]
}

// Checker verifies objects against a state with a verifier that has both this module's check and ssh-keygen's.
type Checker struct {
	verifier sigdoc.Verifier
	state    State
	live     LiveSet
}

// New makes a Checker. live is the host's live generation, whose revoked set judges a copy that replaces a quarantined
// record, and nil for a checker that admits no record.
func New(verifier sigdoc.Verifier, state State, live LiveSet) *Checker {
	return &Checker{verifier: verifier, state: state, live: live}
}

var errNoLiveSet = errors.New("verify: the checker holds no live generation")

// liveRead is the revoked set of the live generation as 1 admission reads it: only when a verdict asks, and streamed so
// that it holds only the things asked about.
type liveRead struct {
	live LiveSet
	done bool
	err  error
}

func (l *liveRead) read(q bundle.SetQuery) bundle.SetIndex {
	l.done = true
	if l.live == nil {
		l.err = errNoLiveSet
		return bundle.SetIndex{}
	}
	var set bundle.SetIndex
	set, l.err = bundle.IndexSet(l.live.LiveRevoked(), q)
	return set
}

// covering is the part of the set that q asks about. A set that cannot be read covers nothing, so a copy that replaces
// a quarantined record is then judged as any record that arrives.
func (l *liveRead) covering(q bundle.SetQuery) bundle.SetIndex { return l.read(q) }

func (l *liveRead) reads() bool {
	if !l.done {
		l.read(bundle.SetQuery{})
	}
	return l.err == nil
}

// ErrNoApplied is a record or a proof that arrived on a host that has applied no grants document, so there are no keys
// to check it under.
var ErrNoApplied = errors.New("verify: the host has applied no grants document")

func candidates(g bundle.Grants, namespaces ...string) []sigdoc.Candidate {
	out := make([]sigdoc.Candidate, 0, len(namespaces))
	for _, ns := range namespaces {
		keys, _ := bundle.NamespaceKeys(g, ns)
		out = append(out, sigdoc.Candidate{Namespace: ns, Keys: keys})
	}
	return out
}

// verifyAny is [sigdoc.VerifyAny] with the checker's verifier. The quorum is the chain check's, which knows the threshold.
func (c *Checker) verifyAny(ctx context.Context, raw []byte, sigs [][]byte, cands []sigdoc.Candidate) (sshsig.Verified, error) {
	return sigdoc.VerifyAny(ctx, c.verifier, raw, sigs, cands)
}

// judge maps the error that a check gave to a verdict. A check that did not run to a verdict, such as one with a missing
// ssh-keygen, is an error and no verdict, so a caller never records it as a refusal or an acceptance.
func judge(err error) (Verdict, error) {
	switch {
	case errors.Is(err, sshsig.ErrCannotVerify):
		return Verdict{}, err
	case errors.Is(err, bundle.ErrStale), errors.Is(err, bundle.ErrReplaced):
		// A replaced document is one that an owner document took the place of, or that a revert undid, and apply recorded
		// it then. Sync sending it again is nothing new.
		return Verdict{Stale, err}, nil
	case errors.Is(err, sshsig.ErrUntrustedKey), errors.Is(err, bundle.ErrChain):
		return Verdict{Deferred, err}, nil
	}
	return Verdict{Refused, err}, nil
}

// judgeRecord is [judge] for a record, which is never deferred for its signer or its chain: a record that a key outside
// the role's set signed is refused and counted.
func judgeRecord(err error) (Verdict, error) {
	v, err := judge(err)
	if v.Outcome == Deferred {
		v.Outcome = Refused
	}
	return v, err
}

// oversize is the refusal of a payload that is over its cap, which is checked before the verifier hashes it.
func oversize(n, limit int) Verdict {
	return Verdict{Refused, fmt.Errorf("%w: %d bytes, over the %d that the object may have", bundle.ErrLimit, n, limit)}
}
