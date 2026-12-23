package enrol

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
)

// MaxReportAge is how old the signed ts of an applied-state report may be, by this device's clock, before the host counts
// as not reporting: 2 sync intervals of 60 s and 15 s of slack.
const MaxReportAge = 135 * time.Second

// ErrNoFreshReport is every refusal of [ReadApplied] and [AppliedUnder]. The cause is wrapped beside it, so that a caller tests for this and
// shows the cause.
var ErrNoFreshReport = errors.New("enrol: the host has no fresh applied-state report that verifies under its key document")

// ErrNoReport is a coordination service, or for an account with no service this device, that holds no applied-state report for the host. A caller shows it as a host that
// never reported, and never reads it as a clean report.
var ErrNoReport = errors.New("enrol: the coordination service holds no applied-state report for the host")

// ErrStale is a report whose ts is more than [MaxReportAge] before the clock that [Fresh] is given, and ErrFuture one whose ts
// is more than [hostreport.ClockWindow] after it.
var (
	ErrStale  = errors.New("enrol: the applied-state report is too old")
	ErrFuture = errors.New("enrol: the applied-state report is dated ahead of this device's clock")
)

var ErrReportHost = errors.New("enrol: the host report is for another host")

// plainError is an error whose text is the words that an owner reads, and that matches kind. The sentinel's own text
// carries the package prefix, so it is never printed.
type plainError struct {
	text string
	kind error
}

func (e *plainError) Error() string { return e.text }
func (e *plainError) Unwrap() error { return e.kind }

// ReadReport returns the applied-state report that the service holds for r.Host, verified under the key of its key document
// from [ReadKeyDoc] and no other, and the key-document record to keep, with no bound on its age. A service that holds no
// report is [ErrNoReport], and a failed call is a [CallError]. Every other failure is a report not to trust, and no failure
// returns a record.
func ReadReport(ctx context.Context, r KeyDocRead) (hostreport.AppliedReport, *hosts.KeptKeyDoc, error) {
	doc, kept, err := ReadKeyDoc(ctx, r)
	if err != nil {
		return hostreport.AppliedReport{}, nil, err
	}
	report, err := ReportUnder(ctx, r, doc)
	if err != nil {
		return hostreport.AppliedReport{}, nil, err
	}
	return report, kept, nil
}

// Fresh holds a report that [ReadReport] returned to its age by the clock now: [ErrStale] when its ts is more than
// [MaxReportAge] before now, and [ErrFuture] when it is more than [hostreport.ClockWindow] after it. The coordinator's
// received_at is never read, because it is the coordinator's word.
func Fresh(report hostreport.AppliedReport, now time.Time) error {
	at := time.Unix(int64(report.TS), 0).UTC() //nolint:gosec // G115: the decoder holds ts to 2^53-1
	switch {
	case now.Sub(at) > MaxReportAge:
		return &plainError{fmt.Sprintf("the applied-state report of %s is from %s, which is more than %s before this device's clock", report.Host, at.Format(time.RFC3339), MaxReportAge), ErrStale}
	case at.Sub(now) > hostreport.ClockWindow:
		return &plainError{fmt.Sprintf("the applied-state report of %s is from %s, which is more than %s after this device's clock", report.Host, at.Format(time.RFC3339), hostreport.ClockWindow), ErrFuture}
	}
	return nil
}

// ReadApplied is [ReadReport] held to [Fresh] by r.Now. Every failure, including a failed call and a service that holds no
// report or no key document, wraps [ErrNoFreshReport] beside its cause and returns no record.
func ReadApplied(ctx context.Context, r KeyDocRead) (hostreport.AppliedReport, *hosts.KeptKeyDoc, error) {
	doc, kept, err := ReadKeyDoc(ctx, r)
	if err != nil {
		return hostreport.AppliedReport{}, nil, fmt.Errorf("%w: %w", ErrNoFreshReport, err)
	}
	report, err := AppliedUnder(ctx, r, doc)
	if err != nil {
		return hostreport.AppliedReport{}, nil, err
	}
	return report, kept, nil
}

type Latest struct {
	// Report is the latest report that verified under the host's key document, whatever its age, and the zero report when
	// Verified is false.
	Report   hostreport.AppliedReport
	Verified bool
	// Kept is the key-document record that [ReadReport] returned, set only when NotFresh is nil, so that a caller that
	// saves it keeps no more than [ReadApplied] would have.
	Kept *hosts.KeptKeyDoc
	// NotFresh is nil when [ReadApplied] would have returned Report, and otherwise holds the refusal that it would have
	// returned, which wraps [ErrNoFreshReport] beside the cause.
	NotFresh error
}

// ReadLatest is [ReadReport] with the verdict of [ReadApplied] beside it, for a caller that judges a host by the latest
// verified report whatever its age. Its failures are NotFresh and never a returned error.
func ReadLatest(ctx context.Context, r KeyDocRead) Latest {
	report, kept, err := ReadReport(ctx, r)
	if err != nil {
		return Latest{NotFresh: fmt.Errorf("%w: %w", ErrNoFreshReport, err)}
	}
	if err := Fresh(report, r.Now); err != nil {
		return Latest{Report: report, Verified: true, NotFresh: fmt.Errorf("%w: %w", ErrNoFreshReport, err)}
	}
	return Latest{Report: report, Verified: true, Kept: kept}
}

// AppliedUnder is [ReadApplied] for a caller that already holds doc from [ReadKeyDoc], so that the report is verified
// under the key of the document that the caller keeps and not of one that a second read returned. Every failure wraps
// [ErrNoFreshReport] beside its cause.
func AppliedUnder(ctx context.Context, r KeyDocRead, doc hostreport.KeyDoc) (hostreport.AppliedReport, error) {
	report, err := ReportUnder(ctx, r, doc)
	if err == nil {
		err = Fresh(report, r.Now)
	}
	if err != nil {
		return hostreport.AppliedReport{}, fmt.Errorf("%w: %w", ErrNoFreshReport, err)
	}
	return report, nil
}

// Revert is what an applied-state report says of a host that undid a grants document: Hash and Version are the document
// it runs, and Undone is the newest document that the host refused or reverted, named in `rejected`. Undone is zero
// when the report names none.
type Revert struct {
	Hash    string
	Version uint64
	Undone  hostreport.Rejection
}

// Reverted returns the revert that report states, and false when `rolled_back` is unset or the host runs no document. report
// must be one that [ReadApplied] returned, whose ts sits inside the 10-minute window, so Reverted checks no time.
func Reverted(report hostreport.AppliedReport) (Revert, bool) {
	if !report.RolledBack || report.Hash == "" {
		return Revert{}, false
	}
	return Revert{Hash: report.Hash, Version: report.Version, Undone: report.Rejected}, true
}

// Undid reports whether the report names in `rejected` 1 of the documents of path, from the ancestor's child up to the
// head. That is the coordinator's condition for moving a head onto the ancestor, and a client that chains there without
// it is refused with REFUSAL_CHAIN.
func (v Revert) Undid(path []string) bool { return slices.Contains(path, v.Undone.Hash) }

// ReportUnder fetches the report of r.Host and returns it when it verifies under the key of doc, from [ReadKeyDoc] for r, with
// no bound on its age. A service that holds no report is [ErrNoReport], and a failed call a [CallError].
func ReportUnder(ctx context.Context, r KeyDocRead, doc hostreport.KeyDoc) (hostreport.AppliedReport, error) {
	key, err := doc.PublicKey()
	if err != nil {
		return hostreport.AppliedReport{}, &VerifyError{What: "the report key of " + r.Host + " is not a key", Err: err}
	}
	entry, ok, err := coordinator.GetHostReport(ctx, r.Service, r.Tenant, r.Read, r.Host)
	switch {
	case err != nil:
		return hostreport.AppliedReport{}, &CallError{What: "the applied-state report of " + r.Host, Err: err}
	case !ok && r.Service.Local():
		return hostreport.AppliedReport{}, &plainError{"this device holds no applied-state report from " + r.Host + ", which comes with its answer to a push", ErrNoReport}
	case !ok:
		return hostreport.AppliedReport{}, &plainError{"the service holds no applied-state report for " + r.Host, ErrNoReport}
	}
	return CheckReport(ctx, r.Verifier, key, r.Host, entry.GetPayload(), entry.GetSig())
}

// CheckReport verifies a report under key, the report key of host's key document, and under no other, and checks that it
// names host. The report's own fetcher_key plays no part, and it holds no age, which [Fresh] holds.
func CheckReport(ctx context.Context, v sigdoc.Verifier, key ssh.PublicKey, host string, payload, sig []byte) (hostreport.AppliedReport, error) {
	report, err := hostreport.VerifyApplied(ctx, v, key, payload, sig)
	if err != nil {
		return hostreport.AppliedReport{}, &VerifyError{What: "the applied-state report of " + host + " does not verify under its key document", Err: err}
	}
	if report.Host != host {
		return hostreport.AppliedReport{}, &plainError{"the applied-state report that was read for " + host + " is not for it", ErrReportHost}
	}
	return report, nil
}

// CheckLoginReport is [CheckReport] for a login report: it verifies under key, the report key of host's key document, and
// under no other, in the login report's namespace, and it names host. So a coordinator can serve no host's report as
// another's.
func CheckLoginReport(ctx context.Context, v sigdoc.Verifier, key ssh.PublicKey, host string, payload, sig []byte) (hostreport.LoginReport, error) {
	report, err := hostreport.VerifyLogins(ctx, v, key, payload, sig)
	if err != nil {
		return hostreport.LoginReport{}, &VerifyError{What: "a login report of " + host + " does not verify under its key document", Err: err}
	}
	if report.Host != host {
		return hostreport.LoginReport{}, &plainError{"the login report that was read for " + host + " is not for it", ErrReportHost}
	}
	return report, nil
}
