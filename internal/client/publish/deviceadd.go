package publish

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/changes"
	"github.com/tilism-labs/tlmaccess/internal/client/join"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/pkg/agentdoc"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
)

const (
	DeviceWaitJoin      = "join"
	DeviceWaitHeadMoved = "head-moved"
	DeviceWaitCode      = "code"
	DeviceWaitFollow    = "follow"

	DeviceEndJoined           = "joined"
	DeviceEndMismatch         = "mismatch"
	DeviceEndRefused          = "refused"
	DeviceEndCancelled        = "cancelled"
	DeviceEndExpired          = "expired"
	DeviceEndApproveElsewhere = "approve-elsewhere"

	DeviceCodeTypo           = "typo"
	DeviceCodeDiffers        = "differs"
	DeviceCodeStopReading    = "stop-reading"
	DeviceCodePayloadRefused = "payload-refused"
)

const (
	DeviceWaitProof = "proof"

	DeviceProofWaiting = "waiting"
	DeviceProofMatched = "matched"
	DeviceProofDiffers = "differs"

	DeviceWayScan    = "scan"
	DeviceWaySwap    = "swap"
	DeviceWayCompare = "compare"
	DeviceWayTyped   = "typed"

	DevicePayloadOtherDeviceScans = "other-device-scans"
	DevicePayloadNotACode         = "not-a-code"
	DevicePayloadOtherRun         = "other-run"
	DevicePayloadDevice           = "device:"
)

// DeviceArgs is what `device add` and `device approve` are asked. It holds at most 1 of the owner's answers, such as the code
// that the owner typed, the bytes that the app's camera read, the owner's Approve, or the cancel of the invite.
type DeviceArgs struct {
	Label     string
	File      string
	InviteID  string
	Wait      time.Duration
	Continue  bool
	CodeStdin bool
	CodeFile  string
	ScanStdin bool
	ScanFile  string
	Compare   bool
	Swap      bool
	Approve   bool
	Cancel    bool

	// askCode is the terminal's question for the code, put just before the line is read from stdin, so that a run that stops
	// earlier has not left the owner typing a code that the shell would take.
	askCode func()
}

// Ways is the ways that a run that waits for the owner's input or the role swap's proof still takes, and nil for every
// other document. Its order never puts compare and confirm before the scan or the role swap.
func (r DeviceResult) Ways() []string {
	if r.Waiting != DeviceWaitCode && r.Waiting != DeviceWaitProof {
		return nil
	}
	switch r.Way {
	case join.WayText:
		return []string{DeviceWayCompare}
	case join.WaySwap:
		return []string{DeviceWaySwap}
	case join.WayNone:
		return []string{DeviceWayScan, DeviceWaySwap, DeviceWayCompare, DeviceWayTyped}
	}
	return nil
}

func (a DeviceArgs) hasCode() bool { return a.CodeStdin || a.CodeFile != "" }

func (a DeviceArgs) hasScan() bool { return a.ScanStdin || a.ScanFile != "" }

func (a DeviceArgs) hasInput() bool {
	return a.hasCode() || a.hasScan() || a.Compare || a.Swap || a.Approve
}

// DeviceInvite is what a document of `device add` says of the invite that it is about. Its anchor check is "" in `device
// approve`, because only the device that made the invite knows the head that its token names.
type DeviceInvite struct {
	ID          string
	Expires     time.Time
	Tenant      string
	Version     uint64
	AnchorCheck string
	InvitedBy   *Inviter
}

// Inviter is the owner device that made a device invite: the `device` of the read key that signed it, and the invite's ts.
type Inviter struct {
	Device string
	At     time.Time
}

// DeviceResult is where a run of `device add` stopped, which cmdtab prints as the document. Exactly 1 of Waiting and End is set, and Refusal is the run's 1 line on stderr that goes with the document, or nil.
type DeviceResult struct {
	Label         string
	Invite        DeviceInvite
	Approver      string
	CodeResult    string
	TriesLeft     int
	Waiting       string
	Retry         string
	End           string
	Refusal       error
	Way           join.Way
	Code          string
	Payload       string
	ProofResult   string
	PayloadReason string
}

type deviceStep int

const (
	deviceShow deviceStep = iota
	deviceMake
	deviceSend
	deviceCancel
	deviceResume
	deviceAwait
)

// deviceMakerRules is [deviceRules] with the 2 refusals that only a run which makes an invite is held to, because a rerun whose
// device is already published must reach the invite's own end. They come in order: the head's room for the label, and then a
// signer helper that must still answer the head's seal key.
func deviceMakerRules() flowRules {
	rules := deviceRules
	rules.held, rules.helperSealKey = refuseNoRoomForLabel, checkHelperSealKey
	return rules
}

func refuseNoRoomForLabel(head policydoc.Parsed, label string) error {
	if err := head.CheckDeviceRoom(label); err != nil {
		return fmt.Errorf("the policy that this device follows has no room for a device called %s, so nothing was signed: %w", canon.ShellWord(label), err)
	}
	return nil
}

// AddDevice is `tlmaccess device add LABEL --token-out FILE --json` and its `--cancel`. The writes follow in the order that a rerun
// repairs: the record, FILE, and the record's mark that FILE was written. A rerun sends the recorded bytes again with no second
// signature and no second seal.
func (p Publisher) AddDevice(ctx context.Context, args DeviceArgs) (DeviceResult, error) {
	p.Admin.Out, p.Admin.Terminal = io.Discard, false
	return p.addDevice(ctx, args, tokenFile(args.File))
}

// AddDeviceInTerminal is `tlmaccess device add LABEL` in a terminal, with the token on Admin.Out in place of FILE. Admin.Out holds
// the token's 1 line and nothing else, because the token is the invite's bearer secret, and the line is printed only once the
// service holds the invite.
func (p Publisher) AddDeviceInTerminal(ctx context.Context, label string, wait time.Duration) error {
	if err := p.needDeviceTerminal(deviceFlowWords.add, label, "--token-out FILE "); err != nil {
		return err
	}
	out := &tokenStdout{w: p.Admin.Out}
	p, in := p.atTerminal()
	res, err := p.addDevice(ctx, DeviceArgs{Label: label, Wait: wait}, out)
	if out.discard() {
		err, res.Refusal = withNoToken(err), withNoToken(res.Refusal)
	}
	if err != nil {
		return err
	}
	if res.End == "" {
		say(p.Admin.Err, "On the new device, run tlmaccess init --token and paste this token, or put it in a file and run tlmaccess init --token-file FILE. The token is a secret that works once.\n"+
			"The new device asks you to check that it shows the tenant %s, the version %d and the anchor check %s.\n", res.Invite.Tenant, res.Invite.Version, res.Invite.AnchorCheck)
	}
	return p.inTerminal(ctx, in, res, wait)
}

// withNoToken is err with the word that the terminal printed no token and what the owner does next, and nil for nil. The
// advice holds whether the send failed before or after the service took the invite, which the run can't tell.
func withNoToken(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w. No token was printed, so no device can join this invite. The same command makes a new invite, or says how to cancel this one if the service holds it", err)
}

func (p Publisher) addDevice(ctx context.Context, args DeviceArgs, out tokenOut) (DeviceResult, error) {
	if err := validDeviceLabel(args.Label); err != nil {
		return DeviceResult{}, err
	}
	run := &deviceRun{p: p, args: args, deadline: p.Admin.Now().Add(args.Wait), book: addBook{}, token: out}
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return run.begin(ctx, paths, s) }); err != nil {
		return DeviceResult{}, err
	}
	return run.finish(ctx)
}

// tokenOut is where the run that makes an invite puts its token, which leaves the run by no other way. A place that a rerun
// can't repair, because the token leaves with the process, takes the token only once the invite is sent ([tokenOut.sent]).
type tokenOut interface {
	// ready refuses, before anything is signed, a place that can't take the token, because a refusal after the signature
	// would leave a signed invite that no one can use.
	ready() error
	// put takes the token at FILE's place, and its errors hold no byte of the token.
	put(token join.DeviceToken) error
	// sent is the run's word that the service holds the invite, after which a place that held the token back gives it out.
	sent() error
	kept() string
}

// tokenFile is the absolute path of --token-out FILE, which [join.WriteTokenFile] creates once, before the invite is sent, so
// that a rerun sends the invite whose token is already in FILE.
type tokenFile string

func (f tokenFile) ready() error { return refuseExistingFile(string(f)) }

func (f tokenFile) put(token join.DeviceToken) error { return join.WriteTokenFile(string(f), token) }

func (tokenFile) sent() error { return nil }

func (tokenFile) kept() string { return keptInRecord }

const keptInRecord = "The invite is kept in this device's record, and the same command sends it again"

// tokenStdout prints the token only once the service holds the invite, because the terminal's run has no rerun of its send: a
// token printed before the send could name an invite that never exists.
type tokenStdout struct {
	w    io.Writer
	line []byte
}

func (*tokenStdout) ready() error { return nil }

func (s *tokenStdout) put(token join.DeviceToken) error {
	text, err := token.Encode()
	if err != nil {
		return err
	}
	s.line = []byte(text + "\n")
	return nil
}

func (s *tokenStdout) sent() error {
	if len(s.line) == 0 {
		return nil
	}
	defer s.discard()
	if _, err := s.w.Write(s.line); err != nil {
		return fmt.Errorf("the device token could not be printed: %w", err)
	}
	return nil
}

func (*tokenStdout) kept() string { return "The invite is not kept" }

func (s *tokenStdout) discard() bool {
	held := len(s.line) > 0
	clear(s.line)
	s.line = nil
	return held
}

type deviceRun struct {
	p        Publisher
	args     DeviceArgs
	deadline time.Time
	step     deviceStep
	book     deviceBook
	rec      join.AddRecord
	sess     inviteSession
	a        *Approval
	token    tokenOut
	// base is the head of the run's step 3, against which [deviceRun.refuseHeldDevice] tells a device that another device
	// published since then. It holds no key on a --cancel of `device add`.
	base policydoc.Doc
}

type deviceBook interface {
	// held is the record of held's invite as the store under owner holds it now. A store that holds no record of that invite
	// under held's key is an error, so that a run never writes over another invite.
	held(owner string, held join.AddRecord) (join.AddRecord, error)
	write(owner string, rec join.AddRecord) error
	invite(rec join.AddRecord) (DeviceInvite, error)
}

// addBook is the [deviceBook] of `device add`: the add record for the label, which must still name held's FILE and invite,
// because a FILE can be reused for a later invite.
type addBook struct{}

func (addBook) held(owner string, held join.AddRecord) (join.AddRecord, error) {
	store, err := join.OpenDeviceInvites(owner)
	if err != nil {
		return join.AddRecord{}, err
	}
	rec, found, err := store.ReadAdd(held.Label)
	switch {
	case err != nil:
		return join.AddRecord{}, err
	case !found || rec.File != held.File || !bytes.Equal(rec.Invite, held.Invite):
		return join.AddRecord{}, errRecordChanged
	}
	return rec, nil
}

func (addBook) write(owner string, rec join.AddRecord) error {
	store, err := join.OpenDeviceInvites(owner)
	if err != nil {
		return err
	}
	return store.WriteAdd(rec)
}

func (addBook) invite(rec join.AddRecord) (DeviceInvite, error) { return deviceInviteOf(rec) }

func (r *deviceRun) begin(ctx context.Context, paths localstate.Paths, s *keys.State) (err error) {
	store, err := join.OpenDeviceInvites(paths.Owner)
	if err != nil {
		return err
	}
	rec, found, err := store.ReadAdd(r.args.Label)
	if err != nil {
		return err
	}
	if r.step, err = r.settle(rec, found); err != nil {
		return err
	}
	r.rec = rec
	//nolint:exhaustive // deviceShow prints the record as it is, and deviceResume follows the head through its own approval
	switch r.step {
	case deviceMake:
		return r.makeInvite(ctx, paths, s, store)
	case deviceSend, deviceCancel:
		r.sess, err = r.p.deviceSession(ctx, paths, s)
	}
	return err
}

// settle decides what the run does with rec, the record for the label. A run in a terminal names no FILE and no record is ever
// its own, because its token went to an earlier process's stdout, so its invite goes on only through `device approve`.
func (r *deviceRun) settle(rec join.AddRecord, found bool) (deviceStep, error) {
	label, file := canon.ShellWord(r.args.Label), canon.ShellWord(r.args.File)
	ours := found && r.args.File != "" && rec.File == r.args.File
	// A cancel may replace the end that the record holds ([supersedes]), so the run goes on to cancel and does not print the end.
	cancelReplacesEnd := supersedes(rec.End, DeviceEndCancelled, r.args.Cancel)
	switch {
	case ours && rec.End != "" && !cancelReplacesEnd:
		return deviceShow, nil
	case ours && !rec.FileWritten:
		return 0, fmt.Errorf("the invite for %s that this device recorded was never sent, because %s may not have been written, so its token may be lost. Run the command again with a new --token-out path", label, file)
	case ours && r.args.Cancel:
		return deviceCancel, nil
	case ours && !rec.Stood:
		return deviceSend, nil
	case ours:
		return deviceResume, nil
	case r.args.Cancel:
		return 0, fmt.Errorf("this device holds no invite for %s whose token is in %s, so it cancels nothing", label, file)
	case !found:
		return deviceMake, nil
	}
	return r.replace(rec)
}

// replace is [deviceMake] for rec, a record that names another FILE, once its invite is over: it has an end, it was never sent, it
// is a terminal's and never stood, or this device's clock is at its expires plus [waitGrace]. Before then it is a refusal that
// names the FILE whose run cancels it, or, for a terminal's invite, the `device approve` that approves or cancels it.
func (r *deviceRun) replace(rec join.AddRecord) (deviceStep, error) {
	if rec.End != "" || !rec.FileWritten || (rec.File == "" && !rec.Stood) {
		return deviceMake, nil
	}
	inv, err := deviceInviteOf(rec)
	if err != nil {
		return 0, err
	}
	if !r.p.Admin.Now().Before(inv.Expires.Add(waitGrace)) {
		return deviceMake, nil
	}
	label := canon.ShellWord(r.args.Label)
	if rec.File == "" {
		return 0, fmt.Errorf("this device made an invite for %s in a terminal, and it ends at %s. Run %s %[1]s to approve it, or %s to cancel it", label, Clock(inv.Expires), deviceFlowWords.approve, deviceFlowWords.cancel(label))
	}
	return 0, fmt.Errorf("this device made an invite for %s whose token is in %s, and it ends at %s. Run %s %s --token-out %s --json --cancel to cancel it", label, canon.ShellWord(rec.File), Clock(inv.Expires), deviceFlowWords.add, label, canon.ShellWord(rec.File))
}

// makeInvite makes a new invite up to the mark that FILE was written. Every refusal comes before the signature, so no unusable
// invite is signed, and the secret of the invite is cleared when the function returns.
func (r *deviceRun) makeInvite(ctx context.Context, paths localstate.Paths, s *keys.State, store *join.DeviceInvites) error {
	a, err := r.p.newApproval(r.args.Label, deviceMakerRules())
	if err != nil {
		return err
	}
	if err := a.open(ctx, paths, s); err != nil {
		return err
	}
	r.sess = a.sess
	if err := r.refuseOpenInvite(ctx); err != nil {
		return err
	}
	if err := r.token.ready(); err != nil {
		return err
	}
	acct, err := keys.StoredAccount(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
	if err != nil {
		return fmt.Errorf("a device token can't name this account: %w", err)
	}
	pending, err := join.NewDeviceInvite(rand.Reader, r.p.Admin.Now(), s.Tenant, r.args.Label, a.head)
	if err != nil {
		return err
	}
	defer pending.Forget()
	token, err := pending.DeviceToken(acct)
	if err != nil {
		return err
	}
	defer token.Forget()
	by, err := s.InviteDevice(a.head.Doc())
	if err != nil {
		return err
	}
	sig, err := a.readKey.SignDeviceInvite(pending.Document())
	if err != nil {
		return fmt.Errorf("signing the invite: %w", err)
	}
	version, hash := token.Anchor()
	rec := join.AddRecord{Label: r.args.Label, File: r.args.File, Invite: pending.Document(), Sig: sig, Seal: pending.Seal(), HeadVersion: version, HeadHash: hash, InvitedBy: by}
	if err := store.WriteAdd(rec); err != nil {
		return err
	}
	if err := r.token.put(token); err != nil {
		return err
	}
	rec.FileWritten = true
	if err := store.WriteAdd(rec); err != nil {
		return err
	}
	r.rec, r.step = rec, deviceSend
	return nil
}

// refuseOpenInvite refuses a tenant that lists an open or joined invite of either kind under the label, which a second invite
// would make ambiguous.
func (r *deviceRun) refuseOpenInvite(ctx context.Context) error {
	rows, err := r.sess.openRows(ctx, r.args.Label)
	switch {
	case err != nil:
		return err
	case len(rows) > 0:
		label := canon.ShellWord(r.args.Label)
		return fmt.Errorf("the coordination service lists an open invite for %s, so nothing was signed. Run %s %s to approve it, or %s to cancel it", label, deviceFlowWords.approve, label, deviceFlowWords.cancel(label))
	}
	return nil
}

// refuseExistingFile refuses a FILE that exists, a link included, whether or not it leads anywhere. It is decided before the
// signature, because FILE is created exclusively after it and a refusal then would leave a signed invite that no one can use.
func refuseExistingFile(path string) error {
	switch _, err := os.Lstat(path); {
	case err == nil:
		return fmt.Errorf("%s exists, so nothing was signed. Run the command again with a path where nothing is", canon.ShellWord(path))
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s can't be checked, so nothing was signed: %w", canon.ShellWord(path), err)
	}
	return nil
}

// deviceSession follows no head and asks no helper, because neither is needed to send the recorded bytes or to cancel, and a
// signer that has moved on must not stop the owner from cancelling.
func (p Publisher) deviceSession(ctx context.Context, paths localstate.Paths, s *keys.State) (inviteSession, error) {
	service, err := s.Service()
	if err != nil {
		return inviteSession{}, err
	}
	read, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return inviteSession{}, err
	}
	return inviteSession{service: service, tenant: s.Tenant, read: read.Read, call: read.Call}, nil
}

func (r *deviceRun) finish(ctx context.Context) (DeviceResult, error) {
	//nolint:exhaustive // deviceShow prints the record as it is, and makeInvite has set the step of a new invite to deviceSend
	switch r.step {
	case deviceSend:
		return r.send(ctx)
	case deviceCancel:
		return r.cancel(ctx)
	case deviceResume:
		return r.resume(ctx)
	case deviceAwait:
		return r.await(ctx, r.a)
	}
	return r.result()
}

// post sends the recorded invite and its seal to the service. It returns a refusal as it is, wrapping [errInviteRefused], and records
// nothing; kept is what the run says stays on this device when the call token is refused.
func (r *deviceRun) post(ctx context.Context, kept string) error {
	inv, err := deviceInviteOf(r.rec)
	if err != nil {
		return err
	}
	signed := &commonv1.Signed{Payload: r.rec.Invite, Sig: r.rec.Sig}
	_, err = r.sess.createInvite(ctx, signed, r.rec.Seal, inv.ID, kept, deviceFlowWords)
	return err
}

// send posts the invite, marks that it stood, and only then releases the token, for an invite that has no end. A refusal by the
// service is the end [DeviceEndRefused], recorded because no invite exists to cancel. Any other failure is returned with the
// record as it is, which the rerun with FILE sends again.
func (r *deviceRun) send(ctx context.Context) (DeviceResult, error) {
	err := r.post(ctx, r.token.kept())
	switch {
	case errors.Is(err, errInviteRefused):
		return r.end(ctx, DeviceEndRefused, err)
	case err != nil:
		return DeviceResult{}, err
	}
	res, err := r.mark(ctx, func(rec *join.AddRecord) { rec.Stood = true })
	if err != nil {
		return DeviceResult{}, err
	}
	// A run that ended the invite meanwhile ([markHeld] keeps its end) tells the owner so, and a token for an ended invite is none.
	if res.End != "" {
		return res, nil
	}
	return res, r.token.sent()
}

// cancel is `--cancel`. An invite never confirmed as sent is sent first, because the service answers the same bytes as a
// duplicate, while a not_found proves nothing: a request still in flight could store the invite after that answer. A refusal
// of that send records no end, for the same reason.
func (r *deviceRun) cancel(ctx context.Context) (DeviceResult, error) {
	if !r.rec.Stood {
		err := r.post(ctx, keptInRecord)
		switch {
		case errors.Is(err, errInviteRefused):
			label := canon.ShellWord(r.args.Label)
			return DeviceResult{}, fmt.Errorf("the invite for %s was not cancelled, and nothing was recorded, because the service refused to take it first: %w. Run the same command with --cancel again, or run it with the same FILE and no --cancel, which records the refusal so that a new FILE makes a new invite at once", label, err)
		case err != nil:
			return DeviceResult{}, err
		}
		if _, err := r.mark(ctx, func(rec *join.AddRecord) { rec.Stood = true }); err != nil {
			return DeviceResult{}, err
		}
	}
	inv, err := r.book.invite(r.rec)
	if err != nil {
		return DeviceResult{}, err
	}
	state, err := r.sess.cancel(ctx, inv.ID, ownerv1.CancelReason_CANCEL_REASON_OWNER)
	if err != nil {
		return DeviceResult{}, fmt.Errorf("the invite for %s could not be cancelled: %w", canon.ShellWord(r.args.Label), err)
	}
	var end string
	//nolint:exhaustive // only an ended invite is recorded, an approved one is step 13's, and the default arm refuses the rest
	switch state {
	case ownerv1.InviteState_INVITE_STATE_CANCELLED:
		end = DeviceEndCancelled
	case ownerv1.InviteState_INVITE_STATE_EXPIRED:
		end = DeviceEndExpired
	case ownerv1.InviteState_INVITE_STATE_APPROVED:
		return r.joined(ctx)
	default:
		return DeviceResult{}, fmt.Errorf("the coordination service says that the invite for %s is %s, so it is not cancelled and nothing was recorded", canon.ShellWord(r.args.Label), state)
	}
	return r.end(ctx, end, nil)
}

func (r *deviceRun) mark(ctx context.Context, change func(*join.AddRecord)) (DeviceResult, error) {
	err := r.p.Admin.LockedState(func(paths localstate.Paths, _ *keys.State) error { return r.markHeld(ctx, paths.Owner, change) })
	if err != nil {
		return DeviceResult{}, err
	}
	return r.result()
}

func (r *deviceRun) markHeld(ctx context.Context, owner string, change func(*join.AddRecord)) error {
	rec, err := markHeld(ctx, r.book, owner, r.rec, r.args.Cancel, change)
	if err != nil {
		return err
	}
	r.rec = rec
	return nil
}

func (r *deviceRun) result() (DeviceResult, error) {
	inv, err := r.book.invite(r.rec)
	if err != nil {
		return DeviceResult{}, err
	}
	return deviceResultOf(r.rec, inv), nil
}

func (r *deviceRun) end(ctx context.Context, word string, cause error) (DeviceResult, error) {
	err := r.p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return r.endHeld(ctx, paths, s, word) })
	if err != nil {
		return DeviceResult{}, err
	}
	res, err := r.result()
	res.Refusal = cause
	return res, err
}

// endHeld records word, [DeviceEndCancelled] or [DeviceEndExpired], for a caller that holds the owner lock, only if the head
// this device follows now passes [deviceRun.refuseHeldDevice]. The change kept for the device is dropped before the guard
// decides, and a refused end repeats on every rerun.
func (r *deviceRun) endHeld(ctx context.Context, paths localstate.Paths, s *keys.State, word string) error {
	if word == DeviceEndCancelled || word == DeviceEndExpired {
		rec, err := r.book.held(paths.Owner, r.rec)
		if err != nil {
			return err
		}
		if supersedes(rec.End, word, r.args.Cancel) {
			if err := dropKeptForEnd(ctx, paths.Owner, rec, word); err != nil {
				return err
			}
			if err := r.refuseHeldDevice(ctx, paths, s, rec, word); err != nil {
				return err
			}
		}
	}
	return r.markHeld(ctx, paths.Owner, func(rec *join.AddRecord) { rec.End = word })
}

// refuseHeldDevice refuses word, an end that says nothing was added, when the head this device follows now gives the label to a
// key that may be the invite's device. A refusal records no end and repeats on every rerun.
func (r *deviceRun) refuseHeldDevice(ctx context.Context, paths localstate.Paths, s *keys.State, rec join.AddRecord, word string) error {
	a, err := r.p.followDevice(ctx, paths, s, r.args.Label)
	if err != nil {
		return err
	}
	fromBase := func(key string) bool {
		return listAny(r.base.AdminKeys, func(k policydoc.AdminKey) bool { return k.Key == key && k.Label == rec.Label })
	}
	mayBeTheDevice := func(k policydoc.AdminKey) bool {
		return k.Label == rec.Label && (rec.JoinKey == "" || k.Key == rec.JoinKey || !fromBase(k.Key))
	}
	if !listAny(a.head.Doc().AdminKeys, mayBeTheDevice) {
		return nil
	}
	return fmt.Errorf("the invite for %s reads %s, and the policy that this device follows holds a device called %[1]s that may be the one that it invites, so no end was recorded. Run tlmaccess status to check", canon.ShellWord(rec.Label), word)
}

func (r *deviceRun) at(waiting string) (DeviceResult, error) {
	res, err := r.result()
	res.Waiting = waiting
	return res, err
}

// A publish that an earlier run signed and did not send is not read here, because the code that it was signed for is not
// recorded: the run takes the code again, and [Approval.PublishDevice] sends that publish with no new signature.
func (r *deviceRun) resume(ctx context.Context) (DeviceResult, error) {
	a, err := r.approval(ctx)
	if err != nil {
		return DeviceResult{}, err
	}
	r.base = a.head.Doc()
	if holdsJoin(r.base, r.rec) {
		return r.end(ctx, DeviceEndJoined, nil)
	}
	return r.await(ctx, a)
}

func (r *deviceRun) await(ctx context.Context, a *Approval) (DeviceResult, error) {
	stored, err := a.WaitJoined(ctx, r.deadline)
	switch {
	case errors.Is(err, ErrStillWaiting):
		return r.at(DeviceWaitJoin)
	case errors.Is(err, ErrInviteApproved):
		return r.joined(ctx)
	case errors.Is(err, ErrInviteCancelled):
		return r.end(ctx, DeviceEndCancelled, nil)
	case errors.Is(err, join.ErrExpired):
		return r.end(ctx, DeviceEndExpired, nil)
	case err != nil:
		return DeviceResult{}, err
	}
	return r.approve(ctx, a, stored)
}

func (r *deviceRun) approval(ctx context.Context) (*Approval, error) {
	inv, err := r.book.invite(r.rec)
	if err != nil {
		return nil, err
	}
	return r.p.DeviceApproval(ctx, r.args.Label, join.Want{InviteID: inv.ID, Doc: r.rec.Invite}, inv.Expires)
}

// approve runs [Approval.Admit], [Approval.Open], [Approval.Reveal] and [Approval.Check] in order on every run, a rerun included,
// because each holds the checks of its step. A join that the head refuses at step 7 has its keys recorded before the refusal's
// cancel, because the service may answer that cancel with the invite approved.
func (r *deviceRun) approve(ctx context.Context, a *Approval, stored *ownerv1.StoredInvite) (DeviceResult, error) {
	joined, err := a.Admit(ctx, stored)
	if joined != nil {
		if recErr := r.recordJoin(ctx, joined); recErr != nil {
			return DeviceResult{}, oneLine(err, recErr)
		}
	}
	if err != nil {
		return r.refused(ctx, a, err)
	}
	opened, err := a.Open(ctx, stored, joined)
	if err != nil {
		return r.refused(ctx, a, err)
	}
	if a.HeadMoved(opened) && !r.args.Continue && !revealedBy(stored, opened.joined, opened.device) {
		opened.Forget()
		return r.at(DeviceWaitHeadMoved)
	}
	pins, device := opened.pins, opened.device
	expected, err := a.Reveal(ctx, opened)
	defer expected.Forget()
	var elsewhere *OtherDeviceFirstError
	switch {
	case errors.As(err, &elsewhere):
		return r.mark(ctx, func(rec *join.AddRecord) { rec.Approver, rec.End = elsewhere.Device, DeviceEndApproveElsewhere })
	case err != nil:
		return r.refused(ctx, a, err)
	}
	if r.rec.Approver != device {
		if _, err := r.mark(ctx, func(rec *join.AddRecord) { rec.Approver = device }); err != nil {
			return DeviceResult{}, err
		}
	}
	return r.takeInput(ctx, codeStep{a: a, expected: expected, pins: pins, stored: stored})
}

func (r *deviceRun) recordJoin(ctx context.Context, joined *join.Joined) error {
	device, err := agentdoc.DecodeDeviceJoin(joined.Document())
	switch {
	case err != nil:
		return err
	case r.rec.JoinKey == device.Key && r.rec.JoinReadKey == device.ReadKey:
		return nil
	}
	_, err = r.mark(ctx, func(rec *join.AddRecord) { rec.JoinKey, rec.JoinReadKey = device.Key, device.ReadKey })
	return err
}

type codeStep struct {
	a        *Approval
	expected *join.Expected
	pins     *join.Pins
	stored   *ownerv1.StoredInvite
}

// takeInput takes the owner's input by the way that the run's act flag names, after the clock against the invite's expires.
// Every input reaches 1 Match method of [join.Expected] and goes through [Approval.Count], so no input reads or compares a
// code here.
func (r *deviceRun) takeInput(ctx context.Context, s codeStep) (DeviceResult, error) {
	way, err := s.expected.Shown()
	switch {
	case err != nil:
		return DeviceResult{}, err
	case !r.args.hasInput() && way != join.WaySwap:
		return r.waitsForCode(s, "")
	case !r.p.Admin.Now().Before(s.a.expires):
		return r.end(ctx, DeviceEndExpired, nil)
	}
	switch {
	case r.args.Compare:
		return r.showText(s)
	case r.args.Swap:
		return r.showSwap(s)
	case r.args.hasCode():
		typed, err := r.typedCode()
		if err != nil {
			return DeviceResult{}, err
		}
		defer clear(typed)
		return r.answered(ctx, s, DeviceCodeDiffers)(s.a.Check(ctx, s.expected, typed))
	case r.args.hasScan():
		scan, err := r.scanned()
		if err != nil {
			return DeviceResult{}, err
		}
		defer clear(scan)
		return r.answered(ctx, s, DeviceCodeStopReading)(s.a.Count(ctx, func(now time.Time) (join.Matched, error) { return s.expected.MatchScan(scan, now) }))
	case r.args.Approve && way == join.WaySwap:
		return r.answered(ctx, s, "")(s.a.Count(ctx, func(now time.Time) (join.Matched, error) { return s.expected.MatchProof(s.stored.GetProof(), now) }))
	case r.args.Approve:
		return r.answered(ctx, s, "")(s.a.Count(ctx, s.expected.MatchShown))
	}
	return r.judgeProof(ctx, s)
}

func (r *deviceRun) showText(s codeStep) (DeviceResult, error) {
	if _, err := s.expected.ShowText(); err != nil {
		return DeviceResult{}, wayClosed(err)
	}
	return r.waitsForCode(s, "")
}

func (r *deviceRun) showSwap(s codeStep) (DeviceResult, error) {
	if _, err := s.expected.ShowSwap(rand.Reader); err != nil {
		return DeviceResult{}, wayClosed(err)
	}
	return r.waitsForProof(s)
}

// judgeProof judges the first proof that it reads, once ([join.Expected.MatchProof]). A proof that verifies waits for the
// owner's Approve, and one that does not cancels the invite at once.
func (r *deviceRun) judgeProof(ctx context.Context, s codeStep) (DeviceResult, error) {
	proof := s.stored.GetProof()
	if len(proof) == 0 {
		var err error
		if proof, err = s.a.WaitProof(ctx, r.deadline); err != nil {
			return DeviceResult{}, err
		}
	}
	_, err := s.a.Count(ctx, func(now time.Time) (join.Matched, error) { return s.expected.MatchProof(proof, now) })
	if err != nil {
		return r.answered(ctx, s, "")(join.Matched{}, err)
	}
	res, err := r.waitsForCode(s, "")
	res.ProofResult = DeviceProofMatched
	return res, err
}

// answered ends step 11 for 1 input that [Approval.Count] has counted, where differs is the `code_result` of a well-formed
// code that differs: `differs` for a typed code and `stop-reading` for a scan. The 3rd code that differs and a proof that does
// not verify are Count's cancel and so [deviceRun.refused]'s.
func (r *deviceRun) answered(ctx context.Context, s codeStep, differs string) func(join.Matched, error) (DeviceResult, error) {
	return func(m join.Matched, err error) (DeviceResult, error) {
		var miss *MismatchError
		var refused *agentdoc.PayloadError
		switch {
		case errors.Is(err, agentdoc.ErrTypo):
			return r.waitsForCode(s, DeviceCodeTypo)
		case errors.As(err, &refused):
			res, err := r.waitsForCode(s, DeviceCodePayloadRefused)
			res.PayloadReason, res.Refusal = payloadReason(refused)
			return res, err
		case errors.As(err, &miss):
			return r.waitsForCode(s, differs)
		case errors.Is(err, join.ErrNoProof):
			return r.waitsForProof(s)
		case errors.Is(err, join.ErrWayClosed):
			return DeviceResult{}, wayClosed(err)
		case errors.Is(err, join.ErrExpired):
			return r.end(ctx, DeviceEndExpired, nil)
		case err != nil:
			res, endErr := r.refused(ctx, s.a, err)
			if errors.Is(err, join.ErrSwapFailed) && endErr == nil && res.End == DeviceEndMismatch {
				res.ProofResult = DeviceProofDiffers
			}
			return res, endErr
		}
		return r.publish(ctx, s.a, m)
	}
}

func wayClosed(err error) error {
	if !errors.Is(err, join.ErrWayClosed) {
		return err
	}
	return fmt.Errorf("%w, so nothing was counted or approved. Pass the input of the way that the document's ways lists, or cancel the invite with --cancel", err)
}

// payloadReason is the reason word of a refused scan for the document, and the owner's words for it. Only DEVICE, which step 2
// held to the account name grammar, is repeated.
func payloadReason(refused *agentdoc.PayloadError) (string, error) {
	switch {
	case refused.ForOtherReader:
		return DevicePayloadOtherDeviceScans, errors.New("this code is for the other device to scan, so nothing was counted")
	case refused.Device != "":
		return DevicePayloadDevice + refused.Device, fmt.Errorf("this code is for %[1]s. Scan it on %[1]s", refused.Device)
	case refused.Step == 3:
		return DevicePayloadOtherRun, errors.New("this code is for another run or another step, so nothing was counted")
	}
	return DevicePayloadNotACode, errors.New("this is no pairing code of Tilism Access, so nothing was counted")
}

func (r *deviceRun) typedCode() ([]byte, error) {
	if r.args.CodeStdin && r.args.askCode != nil {
		r.args.askCode()
	}
	return localstate.ReadOwnerInput(r.p.Admin.In, r.args.CodeStdin, r.args.CodeFile, "the code that was typed", "nothing was approved", localstate.ReadCodeInput)
}

// scanned is the bytes that the app's camera read, from stdin or from PATH, read unchanged by [join.ReadScanInput], the 1
// reader of a scan.
func (r *deviceRun) scanned() ([]byte, error) {
	return localstate.ReadOwnerInput(r.p.Admin.In, r.args.ScanStdin, r.args.ScanFile, "the scan", "nothing was approved", join.ReadScanInput)
}

func (r *deviceRun) waitsForCode(s codeStep, found string) (DeviceResult, error) {
	res, err := r.at(DeviceWaitCode)
	if err != nil {
		return res, err
	}
	res.CodeResult = found
	if res.TriesLeft, err = triesLeft(s.pins, s.a.id); err != nil {
		return DeviceResult{}, err
	}
	return r.ways(res, s.expected)
}

func (r *deviceRun) waitsForProof(s codeStep) (DeviceResult, error) {
	res, err := r.at(DeviceWaitProof)
	if err != nil {
		return res, err
	}
	res.ProofResult = DeviceProofWaiting
	return r.ways(res, s.expected)
}

// ways is res with the way that the run showed its code in and what that way carries, which every later document of the run
// shows again, because the app draws the screen from the last document.
func (r *deviceRun) ways(res DeviceResult, expected *join.Expected) (DeviceResult, error) {
	way, err := expected.Shown()
	if err != nil {
		return DeviceResult{}, err
	}
	res.Way = way
	switch way {
	case join.WayNone:
	case join.WayText:
		res.Code, err = expected.ShowText()
	case join.WaySwap:
		res.Payload, err = expected.ShowSwap(rand.Reader)
	}
	if err != nil {
		return DeviceResult{}, err
	}
	return res, nil
}

// triesLeft is the codes that this device still takes for the invite id, counted in the pin store that every run and both
// forms share.
func triesLeft(pins *join.Pins, id string) (int, error) {
	misses, err := pins.Misses(id)
	return join.MaxMisses - misses, err
}

// publish is step 12 and then step 13 with no wait for the service to show the invite approved, because a cancel or the clock
// in that wait would end as nothing added a run whose device is in the head. It holds the owner lock once for the publish and
// the run's record, so no end comes between the publish and `joined`.
func (r *deviceRun) publish(ctx context.Context, a *Approval, m join.Matched) (DeviceResult, error) {
	_, err := a.publishDeviceFor(ctx, m, r)
	switch {
	case err == nil, errors.Is(err, errDeviceEnded):
		return r.result()
	case r.rec.End == DeviceEndJoined:
		res, resErr := r.result()
		res.Refusal = err
		return res, resErr
	}
	return DeviceResult{}, err
}

var errDeviceEnded = errors.New("the invite has an end that another run recorded, so the device was not published")

// admit refuses the publish with [errDeviceEnded] once the run's record, as the store holds it now, has an end. A --cancel
// between this run's check and its publish has recorded its end by then, and a publish after it would add a device that the
// end told the owner was not added.
func (r *deviceRun) admit(owner string) error {
	rec, err := r.book.held(owner, r.rec)
	switch {
	case err != nil:
		return err
	case rec.End != "":
		r.rec = rec
		return errDeviceEnded
	}
	return nil
}

// kept adds id, the change kept for the device, to the run's record as the store holds it now, so that every end but
// [DeviceEndJoined] drops it by that ID ([dropKeptDevice]).
func (r *deviceRun) kept(owner, id string) error {
	rec, err := r.book.held(owner, r.rec)
	if err != nil {
		return err
	}
	if rec.KeptChange != id {
		rec.KeptChange = id
		if err := r.book.write(owner, rec); err != nil {
			return err
		}
	}
	r.rec = rec
	return nil
}

func (r *deviceRun) published(ctx context.Context, owner string) error {
	return r.markHeld(ctx, owner, func(rec *join.AddRecord) { rec.End = DeviceEndJoined })
}

// joined is step 13 for an invite that the service shows approved: the head that this device follows now must hold the join
// that step 7 recorded. A head that lacks it is refused, because the service's word is not the head's.
func (r *deviceRun) joined(ctx context.Context) (DeviceResult, error) {
	a, err := r.approval(ctx)
	if err != nil {
		word, retry := followRetry(err)
		if !retry {
			return DeviceResult{}, err
		}
		if err := pause(ctx, r.deadline.Sub(r.p.Admin.Now())); err != nil {
			return DeviceResult{}, err
		}
		res, resErr := r.at(DeviceWaitFollow)
		res.Retry, res.Refusal = word, err
		return res, resErr
	}
	if !holdsJoin(a.head.Doc(), r.rec) {
		return DeviceResult{}, r.approvedNotHeld()
	}
	return r.end(ctx, DeviceEndJoined, nil)
}

// approvedNotHeld refuses an invite that the service shows approved while the head that this device verified does not hold
// the recorded join, because the service's word is not the head's.
func (r *deviceRun) approvedNotHeld() error {
	return fmt.Errorf("the coordination service shows the invite for %s approved, and the policy that this device follows holds no such device. Run tlmaccess status to check", canon.ShellWord(r.args.Label))
}

// refused records the end of a refusal that cancels the invite only once the cancel took, so a failed cancel is an error with no
// end and the rerun cancels again. A cancel answered with [ErrInviteApproved] cancelled nothing, so the end is step 13's, which
// records an end only from the head.
func (r *deviceRun) refused(ctx context.Context, a *Approval, err error) (DeviceResult, error) {
	switch {
	case !a.cancelOnClose && !a.ended && errors.Is(err, join.ErrExpired):
		return r.end(ctx, DeviceEndExpired, nil)
	case !a.cancelOnClose && !a.ended:
		return DeviceResult{}, err
	}
	closeErr := a.Close()
	switch {
	case errors.Is(err, ErrInviteApproved), errors.Is(closeErr, ErrInviteApproved):
		res, joinErr := r.joined(ctx)
		if joinErr != nil {
			return res, oneLine(err, joinErr)
		}
		res.Refusal = oneLine(err, res.Refusal)
		return res, nil
	case closeErr != nil:
		return DeviceResult{}, oneLine(err, closeErr)
	case errors.Is(err, join.ErrMismatch):
		return r.end(ctx, DeviceEndMismatch, nil)
	}
	return r.end(ctx, DeviceEndRefused, err)
}

// oneLine is err and then more in 1 sentence, or whichever is not nil, because a run prints its reason as 1 `tlmaccess:` line and
// [errors.Join] puts a newline between its errors. errors.Is and errors.As find both.
func oneLine(err, more error) error {
	switch {
	case more == nil:
		return err
	case err == nil:
		return more
	}
	return fmt.Errorf("%w, and %w", err, more)
}

// holdsJoin is whether head holds the join that rec recorded: its key as an admin key with rec's label, and its read key as
// that device's read key, whoever published them.
func holdsJoin(head policydoc.Doc, rec join.AddRecord) bool {
	return rec.JoinKey != "" &&
		listAny(head.AdminKeys, func(k policydoc.AdminKey) bool { return k.Key == rec.JoinKey && k.Label == rec.Label }) &&
		listAny(head.ReadKeys, func(k policydoc.ReadKey) bool { return k.Key == rec.JoinReadKey && k.Device == rec.Label })
}

func listAny[T any](l policydoc.List[T], match func(T) bool) bool {
	for _, v := range l.All() {
		if match(v) {
			return true
		}
	}
	return false
}

// revealedBy is whether the invite as stored holds a reveal of device that meets device's commit. The service can list any reveal
// under any name, so only one that device made counts as the owner's earlier yes.
func revealedBy(stored *ownerv1.StoredInvite, joined *join.Joined, device string) bool {
	return slices.ContainsFunc(stored.GetReveals(), func(r *ownerv1.InviteReveal) bool {
		return r.GetDevice() == device && joined.Invite().CheckReveal(device, r.GetReveal()) == nil
	})
}

// markHeld applies change to the record of held's invite in book as the store holds it now, for a caller that holds the owner
// lock, so a run never writes over another run's record. A record that has an end keeps it, because the app may have acted on
// it, unless the new end replaces it ([supersedes]). Every end but [DeviceEndJoined] first drops the kept change
// ([dropKeptDevice]), and a failed drop records nothing.
func markHeld(ctx context.Context, book deviceBook, owner string, held join.AddRecord, cancels bool, change func(*join.AddRecord)) (join.AddRecord, error) {
	rec, err := book.held(owner, held)
	if err != nil {
		return join.AddRecord{}, err
	}
	next := rec
	change(&next)
	if rec.End != "" && !supersedes(rec.End, next.End, cancels) {
		return rec, nil
	}
	rec = next
	if rec.End != "" && rec.End != DeviceEndJoined {
		if err := dropKeptForEnd(ctx, owner, rec, rec.End); err != nil {
			return join.AddRecord{}, err
		}
	}
	return rec, book.write(owner, rec)
}

// supersedes is whether the end word may be recorded over the end held, "" for none. Only a run that cancels may replace
// [DeviceEndApproveElsewhere] when the service answers CANCELLED, because that end leaves the invite open at the service; no
// other end replaces another, because the app may have acted on the first.
func supersedes(held, word string, cancels bool) bool {
	return held == "" || (cancels && held == DeviceEndApproveElsewhere && word == DeviceEndCancelled)
}

// dropKeptForEnd drops the change that rec kept for its device, for the end word about to be recorded. A drop that
// fails is the error, so that the rerun meets the same end and drops again.
func dropKeptForEnd(ctx context.Context, owner string, rec join.AddRecord, word string) error {
	if err := dropKeptDevice(ctx, owner, rec.KeptChange); err != nil {
		return fmt.Errorf("the publish of %s that this device kept could not be dropped, so the end %s was not recorded. Run the command again: %w", canon.ShellWord(rec.Label), word, err)
	}
	return nil
}

var errRecordChanged = errors.New("the record of the invite changed while this run called the service, so nothing more was recorded. Run the command again")

// dropKeptDevice cancels the change id that step 12 kept for the device under owner, so that an end which says nothing was
// added leaves no change that a later `tlmaccess publish` sends. It drops that ID and no other, because another kept change that
// holds the device may be another device's publish or a later change of the owner's.
func dropKeptDevice(ctx context.Context, owner, id string) error {
	if id == "" {
		return nil
	}
	digits, err := changes.ParseID(id)
	if err != nil {
		return err
	}
	_, err = changes.Cancel(ctx, filepath.Join(owner, localstate.PendingPublishFile), digits)
	if errors.Is(err, changes.ErrNoChange) || errors.Is(err, changes.ErrOtherChange) {
		return nil
	}
	return err
}

// deviceInviteOf reads the invite's document from rec, so that the document of a run that made the invite and of a rerun are the
// same bytes.
func deviceInviteOf(rec join.AddRecord) (DeviceInvite, error) {
	inv, err := recordedInvite(rec)
	if err != nil {
		return DeviceInvite{}, err
	}
	if inv.AnchorCheck, err = agentdoc.AnchorCheck(sha256.Sum256(rec.Invite), rec.HeadHash); err != nil {
		return DeviceInvite{}, fmt.Errorf("the record of the invite for %s holds no head to anchor it to: %w", canon.ShellWord(rec.Label), err)
	}
	return inv, nil
}

func recordedInvite(rec join.AddRecord) (DeviceInvite, error) {
	inv, err := agentdoc.DecodeDeviceInvite(rec.Invite)
	if err != nil {
		return DeviceInvite{}, fmt.Errorf("the record of the invite for %s holds no invite that a reader accepts: %w", canon.ShellWord(rec.Label), err)
	}
	return DeviceInvite{ID: inv.InviteID, Expires: time.Unix(int64(inv.Expires), 0), Tenant: inv.Tenant, Version: rec.HeadVersion}, nil //nolint:gosec // G115: DecodeDeviceInvite holds expires to 2^53-1
}

func deviceResultOf(rec join.AddRecord, inv DeviceInvite) DeviceResult {
	res := DeviceResult{Label: rec.Label, Invite: inv, Approver: rec.Approver, End: rec.End}
	switch rec.End {
	case "":
		res.Waiting = DeviceWaitJoin
	case DeviceEndMismatch:
		res.CodeResult = DeviceCodeDiffers
	}
	return res
}

// ErrOtherChangeWaits is a device's publish that found another change kept on this device. The run publishes nothing until the
// owner has cancelled that change.
var ErrOtherChangeWaits = errors.New("another change is kept on this device, so the device was not published")

// DevicePublished is the head that holds the device's 2 keys after [Approval.PublishDevice]: the one that the coordination
// service took from this run's send, or the one that an earlier run's kept pair made.
type DevicePublished struct {
	Head keys.Head
}

// PublishDevice publishes the device that the owner's code approved: the verified head with the device's admin key and read
// key added as 1 unit, and nothing else. It refuses a [join.Matched] of another invite or of an agent invite, and a head that
// moved since the code is [ErrHeadMoved].
func (r *Approval) PublishDevice(ctx context.Context, m join.Matched) (DevicePublished, error) {
	return r.publishDeviceFor(ctx, m, unrecorded{})
}

// publishRecord is the add record of a device's publish, read and written under the owner lock held for the publish, so that
// no other run's end comes between the read, the publish and its end.
type publishRecord interface {
	// admit is called before the publish is kept, signed or sent, and its error stops the publish.
	admit(owner string) error
	// kept records id, the change that this device keeps for the device, before that change is kept or sent.
	kept(owner, id string) error
	// published is called once the head holds the device, before the lock is released.
	published(ctx context.Context, owner string) error
}

type unrecorded struct{}

func (unrecorded) admit(string) error                      { return nil }
func (unrecorded) kept(string, string) error               { return nil }
func (unrecorded) published(context.Context, string) error { return nil }

func (r *Approval) publishDeviceFor(ctx context.Context, m join.Matched, rec publishRecord) (DevicePublished, error) {
	if m.Flow() != agentdoc.FlowDeviceInvite || m.InviteID() != r.id {
		return DevicePublished{}, errNotThisMatch
	}
	return r.p.publishMatched(ctx, m, r.head, rec)
}

// publishMatched is the 1 publish of a device that a code matched, for both device flows, adding m's device to head under the
// owner lock with rec. Each caller must first hold m to its own run: [Approval.publishDeviceFor] to its invite and
// [RequestApproval.PublishDevice] to its join request.
func (p Publisher) publishMatched(ctx context.Context, m join.Matched, head policydoc.Parsed, rec publishRecord) (DevicePublished, error) {
	if err := checkLife(p.Life); err != nil {
		return DevicePublished{}, err
	}
	d := deviceOf(m)
	p.onlyHead = head.Hash()
	var published DevicePublished
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var err error
		published, err = p.publishDevice(ctx, paths, s, d, rec)
		return err
	})
	return published, err
}

// deviceOf is the keys that m's join gave its device, which are the 1 source of the keys that a device's publish carries.
func deviceOf(m join.Matched) policy.Device {
	return deviceNamed(m.Label(), keyLine(m.Key()), m.Kind(), m.ReadKey(), m.SealKey())
}

// deviceNamed forms the device for both the inviting side's publish ([deviceOf]) and the new device's walk
// ([deviceOfJoin]), because the walk looks for exactly the device that the publish adds, so a difference would leave the
// walk at `publish` for good.
func deviceNamed(label, key, kind, readKey, sealKey string) policy.Device {
	return policy.Device{
		Admin: policydoc.AdminKey{Key: key, Label: label, Kind: kind},
		Read:  policydoc.ReadKey{Key: readKey, Device: label, SealKey: sealKey},
	}
}

func deviceWords(d policy.Device) (string, error) {
	admin, err := names.KeyLine(d.Admin.Key)
	if err != nil {
		return "", fmt.Errorf("the device's admin key: %w", err)
	}
	read, err := names.KeyLine(d.Read.Key)
	if err != nil {
		return "", fmt.Errorf("the device's read key: %w", err)
	}
	return fmt.Sprintf("Adds the device %s, admin key %s, read key %s", d.Admin.Label, ssh.FingerprintSHA256(admin), ssh.FingerprintSHA256(read)), nil
}

// publishDevice is [Approval.PublishDevice] with the owner lock held. rec admits the publish before anything is kept or
// signed, records the change's ID before that change is kept ([recordingKept]), and records the end once the head holds the
// device, all under the 1 hold of the lock. A record that can't be written stops the publish before the next step.
func (p Publisher) publishDevice(ctx context.Context, paths localstate.Paths, s *keys.State, d policy.Device, rec publishRecord) (DevicePublished, error) {
	service, err := s.Service()
	if err != nil {
		return DevicePublished{}, err
	}
	if later, err := laterState(*s); err != nil || !later {
		return DevicePublished{}, errors.Join(errNoPolicyForDevice, err)
	}
	pl, adopted, err := p.laterPlan(ctx, paths, service, s, nil, nil, &d)
	if adopted && err == nil && !holdsDevice(pl.head.Doc(), d) {
		// adopt removed the file of a kept change that is not the device's, so this plan can't adopt again.
		pl, _, err = p.laterPlan(ctx, paths, service, s, nil, nil, &d)
	}
	switch {
	case errors.Is(err, ErrHeadMoved):
		// laterPlan's own wrap speaks of policy.yaml and host add, which a device's owner never ran.
		return DevicePublished{}, fmt.Errorf("%w: the code was bound to an earlier policy. Run device add again, which makes a new code", ErrHeadMoved)
	case err != nil:
		return DevicePublished{}, err
	case holdsDevice(pl.head.Doc(), d):
		return devicePublished(ctx, paths.Owner, s, rec)
	}
	if err := rec.admit(paths.Owner); err != nil {
		return DevicePublished{}, err
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	id, err := keptDevicePair(ctx, file, pl.head.Doc(), d)
	if err != nil {
		return DevicePublished{}, err
	}
	if pl, err = recordingKept(paths.Owner, id, rec, pl); err != nil {
		return DevicePublished{}, err
	}
	pub, err := p.pair(ctx, paths, file, s, pl)
	if err != nil {
		return DevicePublished{}, err
	}
	if _, err := p.send(ctx, service, paths, s, file, pub, pl); err != nil {
		return DevicePublished{}, sendFailed(ctx, paths.Owner, s, pub, d, rec, err)
	}
	return devicePublished(ctx, paths.Owner, s, rec)
}

// sendFailed records rec's end when the service took the policy before a grants upload or its save failed, because that head
// holds d. Otherwise a later end, such as a --cancel that a hostile service answers CANCELLED, would tell the owner that a
// device the head holds was not added.
func sendFailed(ctx context.Context, owner string, s *keys.State, pub publication, d policy.Device, rec publishRecord, err error) error {
	if !landedDevice(s, pub, d) {
		return err
	}
	return oneLine(err, rec.published(ctx, owner))
}

func landedDevice(s *keys.State, pub publication, d policy.Device) bool {
	object := pub.pair.GetPolicy().GetObject()
	if s.Head == nil || s.Head.Hash != policydoc.Hash(object) {
		return false
	}
	draft, err := policydoc.ParseDraft(object)
	return err == nil && holdsDevice(draft.DraftDoc(), d)
}

// recordingKept is pl with rec recording the ID of the change for the device before anything is kept. An ID is the hash of
// the policy alone ([changes.ID]), so it is known before [Publisher.newChange] keeps the change, and a stop between the 2
// writes leaves an ID that drops nothing.
func recordingKept(owner, id string, rec publishRecord, pl plan) (plan, error) {
	if id != "" {
		return pl, rec.kept(owner, id)
	}
	compile := pl.compile
	pl.compile = func() (compiled, error) {
		c, err := compile()
		if err != nil {
			return c, err
		}
		return c, rec.kept(owner, changes.ID(c.policy))
	}
	return pl, nil
}

// devicePublished is the result of a publish whose head s holds the device, with rec's end recorded while the lock is held.
func devicePublished(ctx context.Context, owner string, s *keys.State, rec publishRecord) (DevicePublished, error) {
	if err := rec.published(ctx, owner); err != nil {
		return DevicePublished{}, err
	}
	return DevicePublished{Head: *s.Head}, nil
}

func holdsDevice(head policydoc.Doc, d policy.Device) bool {
	return listHolds(head.AdminKeys, d.Admin) && listHolds(head.ReadKeys, d.Read)
}

func listHolds[T comparable](l policydoc.List[T], x T) bool {
	for _, v := range l.All() {
		if v == x {
			return true
		}
	}
	return false
}

var errNoPolicyForDevice = errors.New("this device has no published policy to add a device to")

// keptDevicePair is the ID of the change that file keeps when it is the head with the device d and nothing else, "" when
// none is kept, and [ErrOtherChangeWaits] for any other change. It decides by the policy ([policy.Unchanged]) and not by
// labels, so that a change that gives the label to another key is another change.
func keptDevicePair(ctx context.Context, file string, head policydoc.Doc, d policy.Device) (string, error) {
	kept, err := changes.Read(ctx, file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	case err != nil:
		return "", err
	}
	doc, err := kept.Doc()
	if err != nil {
		return "", err
	}
	switch only, err := devicePublishOf(head, doc, d); {
	case err != nil:
		return "", err
	case !only:
		return "", fmt.Errorf("%w: change %s waits and is not the publish of the device %s over the current head. Run tlmaccess change cancel %[2]s to drop it", ErrOtherChangeWaits, kept.ID(), d.Admin.Label)
	}
	return kept.ID(), nil
}

// devicePublishOf is whether doc, the policy of a kept change, is head with the device d and nothing else. It decides by the
// policy ([policy.Unchanged]), and not by labels, so that a change that gives the label to another key is another change.
func devicePublishOf(head, doc policydoc.Doc, d policy.Device) (bool, error) {
	return policy.Unchanged(d.AddedTo(head), doc)
}
