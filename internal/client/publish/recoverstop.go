package publish

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tlmaccess/internal/client/join"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// The ids of `stop` that this build prints. `other` is every end that no row of [stopIDs] names, and in the device-token form
// every end that no step names ([joinStopOf]).
const (
	stopThreshold   = "threshold"
	stopCarry       = "carry"
	stopChoiceStale = "choice-stale"
	stopLostHeld    = "lost-held"
	stopHeadBehind  = "head-behind"
	stopForget      = "helper-forget"
	stopLostReadKey = "lost-read-key"
	stopNewKey      = "new-key"
	stopStateInUse  = "state-in-use"
	// stopTerminalPublished is a terminal's recovery that the app does not take over, because its keys may be in the account.
	stopTerminalPublished = "terminal-published"
	stopService           = "service"
	stopSigner            = "signer"
	stopState             = "state"
	stopDeclined          = "declined"
	stopNoRecovery        = "helper-no-recovery"
	stopRemovalHeld       = "removal-held"
	stopKeptChange        = "kept-change"
	stopRefused           = "refused"
	// stopMethodKept is a sign-in method that the drops of methods picked and could not remove.
	stopMethodKept = "method-kept"
	// stopOtherAccount is a key list that FILE's key signed, or a head that the walk reaches, for another tenant than
	// --confirm-tenant.
	stopOtherAccount = "other-account"
	stopConfirmMove  = "confirm-move"
	stopConsolePair  = "console-pair-first"
	stopOtherKey     = "other-key"
	stopNotSigned    = "not-signed"
	stopOther        = "other"
)

// stopTable maps the sentinel of a stop to its id, matched with [errors.Is], so the first row that the error wraps decides
// when it wraps more than 1. A stop that no row names is [stopOther].
type stopTable []struct {
	sentinel error
	id       string
}

func (t stopTable) of(err error) string {
	for _, row := range t {
		if errors.Is(err, row.sentinel) {
			return row.id
		}
	}
	return stopOther
}

// stopIDs is the table of the forms that share their stops. A step that returns a new kind of stop adds its row here and
// nowhere else, except a console move's, whose stops are [consoleMoveStops].
var stopIDs = stopTable{
	{errAppRecoverThreshold, stopThreshold},
	{errAppRecoverCarry, stopCarry},
	{errAppRecoverCarryTooLarge, stopCarry},
	{errAppRecoverCarryLinesTooLarge, stopCarry},
	{errAppRecoverNotCandidate, stopChoiceStale},
	{errAppRecoverLostHeld, stopLostHeld},
	{errRecoverHeadBehind, stopHeadBehind},
	{errRecoverHelperForget, stopForget},
	{errAppRecoverLostReadAlone, stopLostReadKey},
	{errRecoveryDoneThenRemoved, stopNewKey},
	{errStateInUse, stopStateInUse},
	{errTerminalPublished, stopTerminalPublished},
	{errAppRecoverNoVerdict, stopService},
	{errAppRecoverNoRecoveryCall, stopNoRecovery},
	{errRemovalHeld, stopRemovalHeld},
	{ErrRemovalKeptChange, stopKeptChange},
	{ErrRemovalService, stopService},
	{errRemovalNoVerdict, stopService},
	{errRemovalThreshold, stopThreshold},
	{errRemovalNewKey, stopNewKey},
	{errRemovalNotCandidate, stopChoiceStale},
	{errRemovalRefused, stopRefused},
	{signer.ErrDeclined, stopDeclined},
	{errRetireNotConfirmed, stopDeclined},
	{errReviewService, stopService},
	{errRecoverMethodsUnlisted, stopService},
	{errRecoverMethodNotRemoved, stopMethodKept},
	{errRecoverRemovalSigner, stopMethodKept},
	{errRecoverNoRemover, stopMethodKept},
	{join.ErrOtherTenant, stopOtherAccount},
}

func stopOf(err error) string { return stopIDs.of(err) }

type thresholdStop struct {
	error
	threshold uint64
}

func (s thresholdStop) Unwrap() error { return s.error }

// staleChoice is [errAppRecoverNotCandidate] with the head's candidates, which the document of the `choice-stale` stop prints, so
// that the app asks the choice again over them.
type staleChoice struct {
	error
	head       policydoc.Doc
	candidates []policydoc.AdminKey
	ownRead    string
}

func (s staleChoice) Unwrap() error { return s.error }

// helperDeclared is a stop of a run whose helper has declared the app key's storage, which a stop's document prints, and null
// before that.
type helperDeclared struct {
	error
	app keys.Key
}

func (s helperDeclared) Unwrap() error { return s.error }

func declared(app keys.Key, err error) error {
	if err == nil {
		return nil
	}
	return helperDeclared{err, app}
}

// endsWithoutDocument reports whether err is an end that exits 2 or 75 and prints nothing on stdout: a flag that breaks its
// rule, and another tlmaccess command's lock.
func endsWithoutDocument(err error) bool {
	return errors.Is(err, machine.ErrUsage) || errors.Is(err, localstate.ErrBusy)
}

// noOwnState is the paths of [Publisher.endApp] for a run with --fresh-state before its swap: the state directory then holds the
// old state, whose kept IDs are not this run's, so the stop is exit 1 with the flags' document.
var noOwnState = localstate.Paths{}

// endApp ends a run of [Publisher.RecoverApp] with err; a wait that printed its document already, and an end that exits 2 or 75,
// return err as it is. Every other stop prints its document on stdout. While the state keeps an ID of the drops' records the
// stop is the `publish` wait, exit 3, wrapping err in [machine.ErrSetupWaiting], and any other is exit 1.
func (p Publisher) endApp(paths localstate.Paths, flagsKey keys.Key, flagsAcct keys.Account, err error) error {
	if err == nil || errors.Is(err, machine.ErrSetupWaiting) || endsWithoutDocument(err) {
		return err
	}
	doc, waits := stopDocOf(paths, flagsKey, flagsAcct, err)
	doc, stampErr := stampStop(doc, err)
	if stampErr != nil {
		return fmt.Errorf("%w, and the document of the stop could not be made: %w", err, stampErr)
	}
	if werr := writeRecoverAppDoc(p.Admin.Out, doc); werr != nil {
		return fmt.Errorf("%w, and the document of the stop could not be printed: %w", err, werr)
	}
	if !waits {
		return err
	}
	say(p.Admin.Err, "tlmaccess: %v\n", err)
	return fmt.Errorf("%w: %w", machine.ErrSetupWaiting, err)
}

// stopDocOf is the document of a stop, without its `stop`, and whether the stop is the `publish` wait. The wait takes its key and
// account from the state, because a stop can come before this run pins its own key, and any other stop uses the flags' key and
// account, and a run with [noOwnState] reads no state.
func stopDocOf(paths localstate.Paths, flagsKey keys.Key, flagsAcct keys.Account, err error) (doc recoverAppDoc, waits bool) {
	if paths.Owner != "" {
		if s, loadErr := keys.Load(paths.Owner); loadErr == nil && s.RecoveryPosted() {
			app, pinned := s.PinnedAppKey()
			acct, acctErr := keys.StoredAccount(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
			if pinned && acctErr == nil {
				doc = appRecoverDocOf(app, acct, s)
				doc.CutRefused, doc.WaitingFor = cutRefusedDoc(refusedCuts(s)), []string{appRecoverWaitPublish}
				return doc, true
			}
		}
	}
	var at helperDeclared
	if errors.As(err, &at) {
		flagsKey.Storage = at.app.Storage
	}
	return appRecoverDocOf(flagsKey, flagsAcct, keys.State{}), false
}

// stampStop is doc with its `stop` set to the id of err, and beside it the head's admin_threshold for the `threshold`
// stop or the head's candidates for the `choice-stale` stop.
func stampStop(doc recoverAppDoc, err error) (recoverAppDoc, error) {
	id := stopOf(err)
	doc.Stop = &id
	switch id {
	case stopThreshold:
		var t thresholdStop
		if errors.As(err, &t) {
			doc.Threshold = &t.threshold
		}
	case stopChoiceStale:
		var c staleChoice
		if errors.As(err, &c) {
			candidates, cerr := candidateDocsOf(c.head, c.candidates, c.ownRead)
			if cerr != nil {
				return doc, cerr
			}
			doc.Candidates = candidates
		}
	}
	return doc, nil
}
