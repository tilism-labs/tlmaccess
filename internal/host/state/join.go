package state

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/host/verify"
	"github.com/tilism-labs/tlmaccess/internal/hostanchor"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

const joinName = "join.json"

// PendingJoin is what a server keeps once root took an answer to its join: the answer's anchor and policy anchor, and
// Expires, 7 days after it sent Ta, past which it drops the join. It holds no PAKE key or value.
type PendingJoin struct {
	Anchor  hostanchor.Anchor
	Policy  policydoc.Anchor
	Expires time.Time
}

type joinFile struct {
	Anchor  string `bundle:"anchor"`
	Expires int64  `bundle:"expires"`
	Policy  string `bundle:"policy"`
	V       uint64 `bundle:"v"`
}

var joinLimits = canon.Limits{MaxBytes: (hostanchor.MaxSize+hostanchor.MaxPolicyAnchor+4)/3*4 + 1<<10, MaxDepth: 1, MaxKey: 8,
	MaxString: (hostanchor.MaxSize + 2) / 3 * 4, MaxEntries: 4, MaxValues: 5, MaxHeld: 512 << 10}

func encodeJoin(p PendingJoin) ([]byte, error) {
	anchor, err := hostanchor.Encode(p.Anchor)
	if err != nil {
		return nil, err
	}
	policy, err := hostanchor.EncodePolicyAnchor(p.Policy)
	if err != nil {
		return nil, err
	}
	enc := base64.StdEncoding.EncodeToString
	b, err := canon.Encode(&joinFile{Anchor: enc(anchor), Expires: p.Expires.Unix(), Policy: enc(policy), V: 1})
	if err != nil {
		return nil, err
	}
	if _, err := decodeJoin(b); err != nil {
		return nil, err
	}
	return b, nil
}

func decodeJoin(b []byte) (PendingJoin, error) {
	var f joinFile
	if _, err := canon.Decode(b, joinLimits, &f); err != nil {
		return PendingJoin{}, err
	}
	switch {
	case f.V != 1:
		return PendingJoin{}, errors.New("v is not 1")
	case f.Expires <= 0:
		return PendingJoin{}, errors.New("expires is not after the epoch")
	}
	dec := base64.StdEncoding.Strict().DecodeString
	raw, err := dec(f.Anchor)
	if err != nil {
		return PendingJoin{}, fmt.Errorf("anchor: %w", err)
	}
	anchor, err := hostanchor.Decode(raw)
	if err != nil {
		return PendingJoin{}, err
	}
	if raw, err = dec(f.Policy); err != nil {
		return PendingJoin{}, fmt.Errorf("policy: %w", err)
	}
	policy, err := hostanchor.DecodePolicyAnchor(raw)
	if err != nil {
		return PendingJoin{}, err
	}
	return PendingJoin{Anchor: anchor, Policy: policy, Expires: time.Unix(f.Expires, 0)}, nil
}

func (s *Store) PendingJoin(ctx context.Context) (PendingJoin, bool, error) {
	return read(ctx, s, joinName, decodeJoin)
}

// SetPendingJoin replaces join.json with p durably, so a server that returns from it holds p across a crash before Ta goes
// out.
func (s *Store) SetPendingJoin(ctx context.Context, p PendingJoin) error {
	b, err := encodeJoin(p)
	return s.put(ctx, joinName, b, err)
}

func (s *Store) DropPendingJoin(ctx context.Context) error { return s.remove(ctx, joinName) }

// ErrJoinExpired is a pending join at or past its Expires, under which nothing verifies.
var ErrJoinExpired = errors.New("state: the pending join has expired, so no grants document verifies under it")

// EnrolmentOf is what state/enrolment.json records of a: the part that verifies the first document. Enrol and a pending join
// both make their enrolment here, so that a joined host verifies its first document as an enrolled one does.
func EnrolmentOf(a hostanchor.Anchor) verify.Enrolment {
	return verify.Enrolment{Tenant: a.Tenant, Server: a.Server, AdminKeys: a.AdminKeys, Threshold: a.Threshold,
		BreakGlass: a.BreakGlass, RecoveryKeys: a.RecoveryKeys, Version: a.Version, NoCoordinator: a.NoCoordinator}
}

func (p PendingJoin) Expired(now time.Time) bool { return !now.Before(p.Expires) }

// Enrolment is the enrolment that p is until its first grants document applies, while p has not expired at now
// ([ErrJoinExpired]) and its policy anchor has the anchor's admin keys and threshold. Both are checked again because the
// policy follower is anchored from p.Policy.
func (p PendingJoin) Enrolment(now time.Time) (verify.Enrolment, error) {
	if p.Expired(now) {
		return verify.Enrolment{}, ErrJoinExpired
	}
	if err := (hostanchor.Answer{Anchor: p.Anchor, Policy: p.Policy}).CheckPolicyKeys(); err != nil {
		return verify.Enrolment{}, fmt.Errorf("state: the pending join's policy anchor: %w", err)
	}
	return EnrolmentOf(p.Anchor), nil
}

// EnrolByPendingJoin makes [Store.Enrolment], on a host with no enrolment.json, answer the pending join's enrolment for as
// long as this store is open. Only apply's run asks for it, so every other verb still refuses a host that only waits for a
// join. Each call reads join.json again, so a replaced or dropped join is never answered.
func (s *Store) EnrolByPendingJoin() { s.joins = true }

// joinEnrolment answers [Store.Enrolment] on a host with no enrolment.json after [Store.EnrolByPendingJoin]. A host that
// has applied or staged a document under the pending join reads as enrolled whatever the time, since such a join is
// never dropped.
func (s *Store) joinEnrolment(ctx context.Context) (verify.Enrolment, error) {
	p, ok, err := s.PendingJoin(ctx)
	switch {
	case err != nil:
		return verify.Enrolment{}, err
	case !ok:
		return verify.Enrolment{}, ErrNotEnrolled
	}
	switch held, err := s.AppliedOrStaged(ctx); {
	case err != nil:
		return verify.Enrolment{}, err
	case held:
		return EnrolmentOf(p.Anchor), nil
	}
	mark, err := s.TimeMark(ctx)
	if err != nil {
		return verify.Enrolment{}, err
	}
	return p.Enrolment(time.Unix(int64(mark), 0)) //nolint:gosec // G115: the mark is at most 2^53-1
}
