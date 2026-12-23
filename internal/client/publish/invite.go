package publish

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/join"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/pkg/agentdoc"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const (
	// waitGap is the least time between the starts of 2 WaitInvite calls, so that a service that answers at once is not
	// asked more than once a second.
	waitGap = time.Second
	// waitGrace is how long past the invite's expires the wait goes on, on this device's clock, so that the service's last
	// hold has ended and its answer can say EXPIRED.
	waitGrace = 30 * time.Second
	// closeLife is the longest that [Approval.Close] spends on the cancel, so that a service that does not answer can't hold
	// the end of a command.
	closeLife = 30 * time.Second
	// inviteRowsMax is the most invite rows that the service keeps for a tenant, so 1 page of [ownerv1.MaxPage] holds all of
	// them, and a page with a next is a service that is not one.
	inviteRowsMax = 16
)

var (
	// ErrOpenInvite is an invite for the same agent name that is open, which the owner chose to keep. Any owner device can
	// approve it until it ends, so the next steps are to approve it or to cancel it.
	ErrOpenInvite = errors.New("an invite for that agent is open, and you chose to keep it")
	// ErrOtherOpenInvite is a tenant that holds more than 1 open invite for the agent's name, or none that is the 1 this run
	// approves, so this device can't tell which invite the owner means. The pairing code was not asked for.
	ErrOtherOpenInvite = errors.New("the coordination service does not list exactly 1 open invite for that name, the one that this run approves")
	// ErrNoOpenInvite is `agent approve` for a name that the tenant holds no open invite for, so there is nothing to approve.
	ErrNoOpenInvite = errors.New("the coordination service lists no open invite")
	// ErrOpenInvites is `agent approve` for a name that the tenant holds more than 1 open invite for, so this device can't tell
	// which agent the owner means and opens none.
	ErrOpenInvites = errors.New("the coordination service lists more than 1 open invite, so this device can't tell which one you mean and opened none")
	// ErrApprovedCancelled is an invite that was approved and is cancelled now, which the service says when the join token was
	// used twice.
	ErrApprovedCancelled = errors.New("the invite that this key came from was cancelled")

	// errOtherDeviceFirst is an invite whose first stored reveal is another device's, so that the agent shows that device's
	// code and this device approves nothing ([Approval.firstRevealIs]). The error that a run returns names that device
	// ([OtherDeviceFirstError]).
	errOtherDeviceFirst = errors.New("another device of yours revealed first")

	// ErrStillWaiting is a wait for the join that reached the bound that its caller gave before the invite joined or ended, so
	// the invite is as open as it was and the caller may wait again.
	ErrStillWaiting = errors.New("the invite has not joined yet")
	// ErrInviteCancelled and ErrInviteApproved are a wait for the join that met the invite cancelled, or approved by a device
	// other than this run's. ErrInviteApproved is also this run's cancel that the service answered with the invite approved,
	// which cancelled nothing.
	ErrInviteCancelled = errors.New("the invite is cancelled")
	ErrInviteApproved  = errors.New("the coordination service shows the invite approved")
)

// OtherDeviceFirstError is [errOtherDeviceFirst] with the device whose reveal came first, which is the 1 that the new party
// shows the code of.
type OtherDeviceFirstError struct {
	Device string
	text   string
}

func (e *OtherDeviceFirstError) Error() string { return e.text }

func (*OtherDeviceFirstError) Unwrap() error { return errOtherDeviceFirst }

// approvedError is [ErrInviteApproved] in the words of the flow that met it, for a caller that tells it apart from the
// refusal that it is joined to.
type approvedError struct{ text string }

func (e *approvedError) Error() string { return e.text }

func (*approvedError) Unwrap() error { return ErrInviteApproved }

// MismatchError is a well-formed code that differs from the expected one, which [Approval.Check] has counted. It is
// [join.ErrMismatch] with the tries left before this device cancels the invite, above 0 because the code that takes the last
// try is the cancel and not this.
type MismatchError struct{ TriesLeft int }

func (*MismatchError) Error() string { return join.ErrMismatch.Error() }

func (*MismatchError) Unwrap() error { return join.ErrMismatch }

type flowRules struct {
	valid func(name string) error
	// taken reads this device's own files under paths, before the head is followed, and is nil for a flow that keeps no file
	// by name.
	taken func(paths localstate.Paths, name string) error
	// held reads the followed head, which another device may have published into after those files were last written. It is
	// nil for a flow whose run makes no invite.
	held func(head policydoc.Parsed, name string) error
	// helperSealKey asks a signer helper that holds this device's seal key whether it still answers the head's seal key, before
	// the run touches any invite. It is nil for a flow that asks only before each `open-seal`.
	helperSealKey func(ctx context.Context, admin keys.Admin, s keys.State, head policydoc.Parsed) error
	// fits holds a join to the head that verified it, and again to each newer head that the run follows, so that the head that
	// the code binds is one that the join's keys were checked against. A join that it refuses reveals nothing.
	fits func(head policydoc.Parsed, joined *join.Joined) error
	// beforeReveal is a refusal of the reveal itself, from the head and owner state that the run holds, so that no caller
	// sends a reveal that this flow's publish could not follow. It is nil for a flow with none.
	beforeReveal func(head policydoc.Parsed, s keys.State) error
	expect       func(joined *join.Joined, device string, nonce []byte, head policydoc.Parsed, pins *join.Pins) (*join.Expected, error)
	words        flowWords
}

// flowWords is what a flow's refusals say about the flow: who joins and the commands of the owner's next step. A command is
// written without the name that it runs for, and a function of the name has the name in the middle.
type flowWords struct {
	party    string
	add      string
	approve  string
	revoke   string
	noPolicy string
	// cancel is the command that the owner may run, as a function of the shell-quoted name, that cancels the open invite of a
	// name, which a wait that finds the invite cancelled names as a cause.
	cancel                func(name string) string
	cancelOne, cancelEach func(name string) string
}

func (w flowWords) otherOpenInvite(name string) error {
	return flowError{kind: ErrOtherOpenInvite, text: fmt.Sprintf("the coordination service does not list exactly 1 open invite for that %[1]s, the one that this run approves, so this device can't tell which %[1]s the code is for. Run %[2]s, and give the %[1]s the new token", w.party, w.cancelEach(name))}
}

// flowError is a refusal whose text is its flow's own, and that is still its kind for [errors.Is].
type flowError struct {
	kind error
	text string
}

func (e flowError) Error() string { return e.text }

func (e flowError) Unwrap() error { return e.kind }

var agentRules = flowRules{valid: validAgentName, taken: refuseTakenName, held: refuseHeldName, helperSealKey: checkHelperSealKey, expect: expectAgent, words: agentFlowWords}

var agentFlowWords = flowWords{
	party:    "agent",
	add:      "tlmaccess agent add",
	approve:  "tlmaccess agent approve",
	revoke:   "tlmaccess agent revoke",
	noPolicy: "an invite names an agent that your policy will hold",
	cancel:   func(name string) string { return "tlmaccess agent add " + name },
	cancelOne: func(name string) string {
		return "tlmaccess agent add " + name + " again, answer y to cancel it"
	},
	cancelEach: func(string) string { return "tlmaccess agent add again, answer y to cancel the open invites" },
}

// Approval is the owner's approval of 1 open invite for an agent, from the wait for its join to the publish that adds the agent's
// key. A caller takes [Approval.WaitJoined], [Approval.Admit], [Approval.Open], [Approval.Reveal] and [Approval.Check] one at a
// time, in that order, and defers [Approval.Close]. It is not safe for use by 2 goroutines.
type Approval struct {
	p     Publisher
	paths localstate.Paths
	state keys.State
	sess  inviteSession
	rules flowRules
	name  string
	id    string
	want  join.Want
	// expires is when the invite stops working, on this device's clock. Until the join verifies it is held to
	// [agentdoc.MaxInviteLife] from the start, which bounds only the wait for the join.
	expires time.Time
	head    policydoc.Parsed
	v       sigdoc.Verifier
	in      *bufio.Reader // the owner's answers, read 1 byte at a time so that the question after a question reads its own line
	ended   bool
	// cancelOnClose is an end after which no device may approve the invite, which [Approval.Close] cancels with the reason
	// OWNER: a join that does not verify or that the head does not take, a seal that fails its form, and a matched code
	// whose publish the owner declined. Every other end leaves the invite open, because another run or device of the owner
	// may still approve it.
	cancelOnClose bool
	// readKey is this device's read key, which signs the session's tokens and, with no touch, a device invite that this run
	// makes.
	readKey *keys.ReadKey
}

// InviteRun is `agent add`'s run: it makes 1 agent's invite, holds the invite secret in this process until the token is
// printed, and approves the invite through its [Approval]. The caller defers [Approval.Close].
type InviteRun struct {
	*Approval
	pending *join.Pending
	token   join.Token
}

type inviteSession struct {
	service *svc.Service
	tenant  string
	read    coordinator.Signer
	call    coordinator.Signer
}

// InviteAgent makes the invite of the agent called name, seals it and sends it to the coordination service. Every refusal, such as a name that is no agent's
// ([UsageError]) or a run with no terminal ([ErrNeedsTerminal]), comes before an admin key signs the invite, the 1 touch of the run. After a transport error it sends
// the same request again, with no second signature and no second seal.
func (p Publisher) InviteAgent(ctx context.Context, name string) (*InviteRun, error) {
	a, err := p.newAgentApproval(name, "an invite asks you for the agent's pairing code", "tlmaccess agent add")
	if err != nil {
		return nil, err
	}
	r := &InviteRun{Approval: a}
	var signed *commonv1.Signed
	err = p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) (err error) {
		signed, err = r.begin(ctx, paths, s)
		return err
	})
	if err != nil {
		r.pending.Forget()
		return nil, err
	}
	if lost, err := r.create(ctx, signed); err != nil {
		if lost {
			// The invite may have been stored with its answer lost, and no token was printed, so the cancel is best effort. It
			// is [Approval.Close]'s, which runs on its own life, because ctx is likely dead by now.
			r.cancelOnClose = true
			_ = r.Close()
			err = fmt.Errorf("%w. If the coordination service stored the invite, it ends at %s", err, Clock(r.pending.Expires()))
		}
		r.pending.Forget()
		return nil, err
	}
	return r, nil
}

// newApproval refuses a name that is no name of rules' flow ([UsageError]). It asks for no terminal, because the terminal is
// a property of the flow's entry points and not of the approval.
func (p Publisher) newApproval(name string, rules flowRules) (*Approval, error) {
	if err := rules.valid(name); err != nil {
		return nil, err
	}
	return &Approval{p: p, rules: rules, name: name, in: bufio.NewReader(byteReader{p.Admin.In})}, nil
}

// newAgentApproval is [Publisher.newApproval] for the agent flow, and also refuses a run with no terminal
// ([ErrNeedsTerminal]), because the owner types the code at the prompt. It is the 1 place where the agent's entry points ask
// for the terminal.
func (p Publisher) newAgentApproval(name, why, command string) (*Approval, error) {
	a, err := p.newApproval(name, agentRules)
	if err != nil {
		return nil, err
	}
	if err := p.needTerminal(why, command+" "+canon.ShellWord(name)); err != nil {
		return nil, err
	}
	return a, nil
}

// validAgentName is the agent flow's check of a name: a name that is no agent's is a [UsageError].
func validAgentName(name string) error {
	if !policydoc.ValidAgentName(name) {
		return &UsageError{fmt.Errorf("%s is not an agent name", canon.Quote([]byte(name)))}
	}
	return nil
}

// open runs under the owner lock before any invite is read: it refuses a device with no published policy or a name that the
// flow's files or the head hold already, and checks this device's seal key ([flowRules.helperSealKey]). The check comes before
// any invite is touched, because a device that can't open its own entry of a seal makes and approves no invite. A flow with a
// nil rule for a step skips it.
func (a *Approval) open(ctx context.Context, paths localstate.Paths, s *keys.State) error {
	service, err := s.Service()
	if err != nil {
		return err
	}
	switch later, err := laterState(*s); {
	case err != nil:
		return err
	case !later:
		return fmt.Errorf("this device follows no published policy, and %s. Run tlmaccess publish first", a.rules.words.noPolicy)
	}
	a.paths = paths
	if a.rules.taken != nil {
		if err := a.rules.taken(paths, a.name); err != nil {
			return err
		}
	}
	read, err := a.p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return err
	}
	if a.head, a.v, err = a.p.FollowHead(ctx, paths, service, s, read.Read); err != nil {
		return err
	}
	// policy.yaml is this device's file and nothing follows a head into it, so another device's publish of the name is
	// seen only here, before the service's listing is asked about the name.
	if a.rules.held != nil {
		if err := a.rules.held(a.head, a.name); err != nil {
			return err
		}
	}
	if a.rules.helperSealKey != nil {
		if err := a.rules.helperSealKey(ctx, a.p.Admin, *s, a.head); err != nil {
			return err
		}
	}
	a.state = *s
	a.sess, a.readKey = inviteSession{service: service, tenant: s.Tenant, read: read.Read, call: read.Call}, read
	return nil
}

// openApproval refuses what [Publisher.newAgentApproval] and [Approval.open] refuse, and then a tenant that does not list exactly 1
// open invite for name: none is [ErrNoOpenInvite], and more than 1 is [ErrOpenInvites]. Nothing of the invite is trusted: its join is
// verified under this device's own head and tenant.
func (p Publisher) openApproval(ctx context.Context, name string) (*Approval, error) {
	a, err := p.newAgentApproval(name, "approving an invite asks you for the agent's pairing code", "tlmaccess agent approve")
	if err != nil {
		return nil, err
	}
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return a.open(ctx, paths, s) }); err != nil {
		return nil, err
	}
	rows, err := a.sess.openRows(ctx, name)
	switch {
	case err != nil:
		return nil, err
	case len(rows) == 0:
		return nil, fmt.Errorf("%w for %s. Run tlmaccess agent add %[2]s to make one", ErrNoOpenInvite, canon.ShellWord(name))
	case len(rows) > 1:
		return nil, fmt.Errorf("%w: %d for %s. Run tlmaccess agent add %[3]s, answer y to cancel each, and give the agent the new token", ErrOpenInvites, len(rows), canon.ShellWord(name))
	}
	listed := time.Unix(int64(rows[0].GetExpires()), 0) //nolint:gosec // G115: the wire client holds expires to 2^53-1
	a.id = rows[0].GetInviteId()
	a.want = join.Want{Tenant: a.sess.tenant, InviteID: a.id, Agent: name}
	a.expires = earliest(listed, p.Admin.Now().Add(agentdoc.MaxInviteLife*time.Second))
	return a, nil
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// begin is the part of [Publisher.InviteAgent] that holds the owner lock: after [Approval.open] and
// [Approval.refuseRevokedName], it settles the open invites
// for the name, makes and seals the invite over the head that open followed, which the token anchors, and has an admin key
// sign it.
func (r *InviteRun) begin(ctx context.Context, paths localstate.Paths, s *keys.State) (*commonv1.Signed, error) {
	p := r.p
	if err := r.open(ctx, paths, s); err != nil {
		return nil, err
	}
	if err := r.refuseRevokedName(ctx); err != nil {
		return nil, err
	}
	acct, err := keys.StoredAccount(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
	if err != nil {
		return nil, fmt.Errorf("a join token can't name this account: %w", err)
	}
	if err := r.settleOpenInvites(ctx); err != nil {
		return nil, err
	}
	if r.pending, err = join.NewInvite(rand.Reader, p.Admin.Now(), s.Tenant, r.name, r.head); err != nil {
		return nil, err
	}
	if r.token, err = r.pending.Token(acct); err != nil {
		return nil, err
	}
	r.id, r.want, r.expires = r.token.InviteID(), r.pending.Want(), r.pending.Expires()
	return p.signInvite(ctx, *s, r.pending.Document(), "the invite for "+r.name)
}

// signInvite has an admin key sign doc, an agent invite, through the gate. what names the invite in the line that the owner
// reads once the gate has allowed the signature and before it is made.
func (p Publisher) signInvite(ctx context.Context, s keys.State, doc []byte, what string) (*commonv1.Signed, error) {
	g, err := p.Admin.SigningGate(ctx, s)
	if err != nil {
		return nil, err
	}
	if err := g.Register(agentdoc.NamespaceInvite, doc); err != nil {
		return nil, err
	}
	say(p.Admin.Err, "%s\n", g.Asking(what))
	sig, err := sshsig.Sign(g, agentdoc.NamespaceInvite, doc)
	if err != nil {
		return nil, fmt.Errorf("signing the invite: %w", err)
	}
	return &commonv1.Signed{Payload: doc, Sig: sig}, nil
}

// refuseTakenName is [policy.ErrAgentExists] for a policy.yaml that has the agent already, decided before any signature
// so that no touch is wasted on a key that [policy.AddAgent] then refuses. A policy.yaml that can't be read, or that
// has a finding, is refused too.
func refuseTakenName(paths localstate.Paths, name string) error {
	file := filepath.Join(paths.Owner, policy.FileName)
	data, err := policy.ReadFile(file)
	if err != nil {
		return fmt.Errorf("%s could not be read, so nothing was signed: %w", file, err)
	}
	taken, err := policy.AgentNamed(data, name)
	switch {
	case err != nil:
		return fmt.Errorf("%s could not be checked for the agent %s, so nothing was signed: %w", file, name, err)
	case taken:
		return agentExists(name)
	}
	return nil
}

func refuseHeldName(head policydoc.Parsed, name string) error {
	if _, held := head.Doc().Agents.Get(name); held {
		return fmt.Errorf("the policy that this device follows holds that agent already, so nothing was signed or asked: %w", agentExists(name))
	}
	return nil
}

// checkHelperSealKey is [keys.Admin.CheckHelperSealKey] as the agent flow's [flowRules.helperSealKey]: a device that can't
// open its own entry of a seal is refused before the invite is read.
func checkHelperSealKey(ctx context.Context, admin keys.Admin, s keys.State, head policydoc.Parsed) error {
	_, err := admin.CheckHelperSealKey(ctx, s, head.Doc())
	return err
}

// expectAgent is the agent flow's code, which is bound to the agent's key and to no head ([join.Joined.Expect]).
func expectAgent(joined *join.Joined, device string, nonce []byte, _ policydoc.Parsed, _ *join.Pins) (*join.Expected, error) {
	return joined.Expect(device, nonce)
}

func agentExists(name string) error {
	return fmt.Errorf("%w: %s. Run tlmaccess agent revoke %s first to give it a new key", policy.ErrAgentExists, name, name)
}

// settleOpenInvites asks the owner about each open or joined invite for the agent's name and cancels it on a yes, because a
// second open invite for the name would make every approval of either refuse. A no is [ErrOpenInvite].
func (r *InviteRun) settleOpenInvites(ctx context.Context) error {
	rows, err := r.sess.openRows(ctx, r.name)
	if err != nil {
		return err
	}
	for _, row := range rows {
		until := time.Unix(int64(row.GetExpires()), 0) //nolint:gosec // G115: the wire client holds expires to 2^53-1
		yes, err := r.p.Admin.Confirm(r.in, fmt.Sprintf("An invite for %s is open until %s, and tlmaccess agent approve %s approves it on any of your devices. Cancel it and make a new one?", r.name, Clock(until), canon.ShellWord(r.name)))
		switch {
		case err != nil:
			return err
		case !yes:
			return fmt.Errorf("%w. Run tlmaccess agent approve %s on any of your devices to approve it, or tlmaccess agent add %[2]s again and answer y to cancel it", ErrOpenInvite, canon.ShellWord(r.name))
		}
		state, err := r.sess.cancel(ctx, row.GetInviteId(), ownerv1.CancelReason_CANCEL_REASON_OWNER)
		switch {
		case err != nil:
			return fmt.Errorf("the open invite for %s could not be cancelled: %w", r.name, err)
		case state == ownerv1.InviteState_INVITE_STATE_APPROVED:
			return fmt.Errorf("the open invite for %s was approved already, so your policy holds its key. Run tlmaccess agent revoke %s if you don't want it", r.name, r.name)
		}
	}
	return nil
}

// create sends the invite and its seal, and the same request again once after a transport error, so that a lost answer costs
// no second signature and no second seal. lost is that the service may hold the invite although the run has no answer that
// says so.
func (r *InviteRun) create(ctx context.Context, signed *commonv1.Signed) (lost bool, err error) {
	return r.sess.createInvite(ctx, signed, r.pending.Seal(), r.id, "The invite is not kept", r.rules.words)
}

// createInvite is the 1 send of an invite of either kind, and sends the same request again once after a call that got no answer.
// A refusal that the service gave is [errInviteRefused] in words's flow, and lost is as for [InviteRun.create].
func (s inviteSession) createInvite(ctx context.Context, signed *commonv1.Signed, seal []byte, id, kept string, words flowWords) (lost bool, err error) {
	req := &ownerv1.CreateInviteRequest{Invite: signed, Seal: seal}
	resp, err := coordinator.CreateInvite(ctx, s.service, s.tenant, s.call, req)
	// A call that got no answer is sent again once with the same bytes, while this run's own context is still good.
	if ctx.Err() == nil && coordinator.NoReply(err) {
		resp, err = coordinator.CreateInvite(ctx, s.service, s.tenant, s.call, req)
	}
	switch {
	case coordinator.Unauthenticated(err):
		return false, coordinator.RefusedToken("the invite's upload", kept, err)
	case err != nil:
		return true, fmt.Errorf("the invite could not be sent: %w", err)
	case resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
		return false, refusedInvite(resp.GetRefusal(), words)
	case resp.GetInviteId() != id:
		return false, errors.New("the coordination service stored the invite under another ID than this device made")
	}
	return false, nil
}

func refusalAdvice(why ownerv1.Refusal, words flowWords) (advice string, ok bool) {
	//nolint:exhaustive // the other refusals have no next step, and the caller names them
	switch why {
	case ownerv1.Refusal_REFUSAL_WINDOW:
		return "its time is too far from the time on this device. Check this device's clock", true
	case ownerv1.Refusal_REFUSAL_CAP:
		return "it holds 16 invites, which is all that it keeps, and the oldest ends within the hour. Try again later", true
	case ownerv1.Refusal_REFUSAL_UNTRUSTED_KEY:
		return "the key that signed the invite is not an admin key of the policy that it holds. Run tlmaccess publish, and then " + words.add + " again", true
	}
	return "", false
}

// errInviteRefused is what every refusal of CreateInvite wraps, so a caller can tell the service's verdict, after which no invite
// exists, from a failed call, after which one may.
var errInviteRefused = errors.New("the coordination service refused the invite")

func refusedInvite(why ownerv1.Refusal, words flowWords) error {
	if advice, ok := refusalAdvice(why, words); ok {
		return fmt.Errorf("%w because %s", errInviteRefused, advice)
	}
	return fmt.Errorf("%w: %s", errInviteRefused, why)
}

// Token is the join token for the owner to carry to the agent's machine, once. It holds the invite secret, so
// [Publisher.AddAgent] prints it once, keeps it nowhere else, and clears its secret once it is printed.
func (r *InviteRun) Token() join.Token { return r.token }

// AwaitJoin waits, with no lock, for the agent's join to reach the invite and approves it, returning the [join.Matched] that
// only a code that matched makes. Seal and the [join.MaxMisses]th differing code cancel the invite with the reason MISMATCH,
// and most other ends leave it open for another run or device to approve. No refusal names the code, which is never shown or
// written.
func (r *Approval) AwaitJoin(ctx context.Context) (join.Matched, error) {
	stored, err := r.WaitJoined(ctx, r.expires.Add(waitGrace))
	if err != nil {
		return join.Matched{}, err
	}
	joined, err := r.Admit(ctx, stored)
	if err != nil {
		return join.Matched{}, err
	}
	opened, err := r.Open(ctx, stored, joined)
	if err != nil {
		return join.Matched{}, err
	}
	expected, err := r.Reveal(ctx, opened)
	if err != nil {
		return join.Matched{}, err
	}
	return r.askCode(ctx, expected)
}

// Admit is steps 2 to 4 of [Approval.AwaitJoin]. It writes only the record of a join that does not verify or that the head does
// not take, so an error otherwise leaves the pin store as it was and a rerun reads the invite again. A join that the head does
// not take is returned beside its refusal, because it verified.
func (r *Approval) Admit(ctx context.Context, stored *ownerv1.StoredInvite) (*join.Joined, error) {
	joined, err := r.verify(ctx, stored)
	if err != nil {
		return nil, err
	}
	rows, err := r.sess.openRows(ctx, r.name)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 || rows[0].GetInviteId() != r.id {
		return nil, r.rules.words.otherOpenInvite(canon.ShellWord(r.name))
	}
	if !r.p.Admin.Now().Before(r.expires) {
		return nil, join.ErrExpired
	}
	if err := r.holdToHead(joined, r.recordedOpening); err != nil {
		return joined, err
	}
	return joined, nil
}

// holdToHead refuses a join that the head that the run holds does not take, keeps it in the invite's record by record, and
// has [Approval.Close] cancel the invite, because the invite takes 1 join and no device may approve it once this one is
// refused.
func (r *Approval) holdToHead(joined *join.Joined, record func(cause error) error) error {
	if r.rules.fits == nil {
		return nil
	}
	if err := r.rules.fits(r.head, joined); err != nil {
		r.cancelOnClose = true
		return record(err)
	}
	return nil
}

// verify is step 2 of [Approval.AwaitJoin] under the head that the run holds. Only a join that does not verify
// ([join.ErrBadJoin]) is cancelled, by [Approval.Close], after it is kept in the invite's record, because only an attack or a
// bug makes one.
func (r *Approval) verify(ctx context.Context, stored *ownerv1.StoredInvite) (*join.Joined, error) {
	joined, err := r.want.Verify(ctx, r.v, r.head.Doc(), stored, r.p.Admin.Now())
	switch {
	case errors.Is(err, join.ErrExpired):
		return nil, err
	case errors.Is(err, join.ErrUnsealed):
		return nil, fmt.Errorf("%w. Run %s", err, r.cancelAndGiveToken())
	case err != nil:
		refused := fmt.Errorf("the join that the coordination service served is not one that this device will approve, so nothing was asked: %w", err)
		if !errors.Is(err, join.ErrBadJoin) {
			return nil, refused
		}
		r.cancelOnClose = true
		return nil, r.recordedOpening(refused)
	}
	r.expires = joined.Expires()
	return joined, nil
}

// Opened is this device's entry of an invite's seal, opened and pinned, which [Approval.Reveal] takes. The nonce is never
// written, and no call returns or stores it outside its [Opened], so that clearing the [Opened] clears every copy.
type Opened struct {
	pins        *join.Pins
	joined      *join.Joined
	device      string
	sealVersion uint64
	nonce       []byte
}

// Forget clears the reveal nonce. It is safe to call twice and on nil.
func (o *Opened) Forget() {
	if o != nil {
		clear(o.nonce)
		o.nonce = nil
	}
}

// Format prints that a seal entry was opened, and never the nonce, in every verb.
func (o *Opened) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "this device's opened entry of the invite's seal (nonce not shown)")
}

// Open is steps 5 and 6 of [Approval.AwaitJoin] for the join that [Approval.Admit] returned. The pin is written before any
// reveal can be sent, so a rerun pins the same join again and reads the count that the pin store holds, which at
// [join.MaxMisses] cancels the invite. The nonce is cleared when Open fails, and held by the returned [Opened] until
// [Approval.Reveal].
func (r *Approval) Open(ctx context.Context, stored *ownerv1.StoredInvite, joined *join.Joined) (*Opened, error) {
	pins, err := join.OpenPins(r.paths.Owner, r.p.Admin.Now())
	if err != nil {
		return nil, err
	}
	seal, err := agentdoc.DecodeSeal(joined.Seal())
	if err != nil {
		r.cancelOnClose = true
		return nil, r.recorded(pins, fmt.Errorf("the coordination service served the invite with a seal that no Tilism Access makes, so this device reveals nothing and asks for no code: %w", err))
	}
	nonce, device, joined, err := r.openOwn(ctx, stored, joined, pins, seal)
	if err != nil {
		return nil, err
	}
	opened := &Opened{pins: pins, joined: joined, device: device, sealVersion: seal.Version, nonce: nonce}
	if err := r.pin(ctx, opened); err != nil {
		opened.Forget()
		return nil, err
	}
	return opened, nil
}

func (r *Approval) pin(ctx context.Context, opened *Opened) error {
	switch err := opened.pins.Pin(r.id, opened.joined.Document(), r.expires); {
	case errors.Is(err, join.ErrPinned):
		return r.recorded(opened.pins, fmt.Errorf("%w, so it reveals nothing for the join that the coordination service serves now", err))
	case err != nil:
		return err
	}
	switch misses, err := opened.pins.Misses(r.id); {
	case err != nil:
		return err
	case misses >= join.MaxMisses:
		return r.cancelAfter(ctx, fmt.Errorf("%w. An earlier run on this device counted %d codes that differed and asks for no more", join.ErrMismatch, join.MaxMisses))
	}
	return nil
}

// Reveal is step 7 of [Approval.AwaitJoin]: it sends this device's reveal and returns the code that the owner must type. The
// nonce of opened is cleared when Reveal returns, whatever it returns. The reveal is the 1 durable write, so an error after
// it leaves the reveal stored and the rerun sends it again as a duplicate.
func (r *Approval) Reveal(ctx context.Context, opened *Opened) (*join.Expected, error) {
	defer opened.Forget()
	if r.rules.beforeReveal != nil {
		if err := r.rules.beforeReveal(r.head, r.state); err != nil {
			return nil, err
		}
	}
	resp, err := coordinator.RevealInvite(ctx, r.sess.service, r.sess.tenant, r.sess.call, r.id, opened.device, opened.nonce)
	switch {
	case coordinator.Unauthenticated(err):
		return nil, coordinator.RefusedToken("the reveal", "Nothing was asked", err)
	case err != nil:
		return nil, fmt.Errorf("this device's reveal could not be sent, so nothing was asked: %w", err)
	case resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED && resp.GetRefusal() == ownerv1.Refusal_REFUSAL_STALE:
		w := r.rules.words
		return nil, fmt.Errorf("the coordination service took no reveal, because the invite is no longer joined. Run %s %s again for a new one if the %s did not join", w.add, canon.ShellWord(r.name), w.party)
	case resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
		return nil, fmt.Errorf("the coordination service refused this device's reveal (%s), so nothing was asked", resp.GetRefusal())
	}
	if err := r.firstRevealIs(ctx, opened.device, opened.joined, opened.pins); err != nil {
		return nil, err
	}
	return r.rules.expect(opened.joined, opened.device, opened.nonce, r.head, opened.pins)
}

// openOwn opens this device's own entry of the seal under the head that the run holds. Seal cancels the invite with the reason MISMATCH and is kept in the invite's record in pins,
// because neither a typo nor a moved head makes one. Chain follows the head once and opens again, and Chain, Scope and this device's own failures cancel nothing.
func (r *Approval) openOwn(ctx context.Context, stored *ownerv1.StoredInvite, joined *join.Joined, pins *join.Pins, seal agentdoc.Seal) (nonce []byte, device string, _ *join.Joined, err error) {
	open := func(head policydoc.Doc) error {
		var err error
		if device, err = r.state.InviteDevice(head); err != nil {
			return err
		}
		nonce, err = r.p.Admin.OpenOwnSeal(ctx, r.paths.Owner, r.state, joined.Invite(), head, joined.Seal())
		if err != nil && !sealRefusal(err) {
			return fmt.Errorf("this device's part of the invite's seal could not be opened, so nothing was asked: %w", err)
		}
		return err
	}
	again := func() error {
		var err error
		if joined, err = r.verify(ctx, stored); err != nil {
			return err
		}
		// The reveal's code binds this head, so the join's keys are held to it before anything is revealed.
		return r.holdToHead(joined, func(cause error) error { return r.recorded(pins, cause) })
	}
	switch err := r.underSeal(seal.Version, func() error { return r.followNewerHead(ctx) }, open, again); {
	case errors.Is(err, agentdoc.ErrSeal):
		err = r.recorded(pins, fmt.Errorf("this device's part of the invite's seal does not open to the code that the invite commits to, so it reveals nothing and asks for no code: %w", err))
		return nil, "", nil, r.cancelAfter(ctx, err)
	case err != nil:
		return nil, "", nil, err
	}
	return nonce, device, joined, nil
}

// CheckSeal holds this device's own entry of the seal to the checks of opening a seal and opens nothing, so that a device that
// the seal leaves out never waits for the join. The caller holds the owner lock over paths and s, because the lock is not
// taken twice. Chain and Scope name the next step, and no refusal cancels anything.
func (r *Approval) CheckSeal(ctx context.Context, paths localstate.Paths, s *keys.State, stored *ownerv1.StoredInvite, verified agentdoc.VerifiedInvite) error {
	seal, err := agentdoc.DecodeSeal(stored.GetSeal())
	if err != nil {
		return fmt.Errorf("the coordination service serves the invite with a seal that no Tilism Access makes, so this device approves nothing: %w", err)
	}
	check := func(head policydoc.Doc) error {
		device, err := r.state.InviteDevice(head)
		if err != nil {
			return fmt.Errorf("%w: the policy that this device follows gives its read key no seal key, so the seal has no entry for it", bundle.ErrScope)
		}
		_, err = agentdoc.OpenInviteWith(verified, head, device, ownSealKey(head, device), checkedOnly, stored.GetSeal())
		if errors.Is(err, errSealChecked) {
			return nil
		}
		return err
	}
	again := func() error {
		verified, _, err = r.verifyDeviceInvite(ctx, stored, r.want)
		return err
	}
	return r.underSeal(seal.Version, func() error { return r.followHeld(ctx, paths, s) }, check, again)
}

var errSealChecked = errors.New("the seal passed steps 1 to 4 of opening a seal")

func checkedOnly([]byte, []byte) ([]byte, error) { return nil, errSealChecked }

// ownSealKey is the seal key that head gives the read key of device. A seal key that does not parse is nil, which
// [agentdoc.OpenInviteWith] refuses.
func ownSealKey(head policydoc.Doc, device string) *ecdh.PublicKey {
	for _, k := range head.ReadKeys.All() {
		if k.Device == device {
			key, _ := names.SealKey(k.SealKey)
			return key
		}
	}
	return nil
}

func sealRefusal(err error) bool {
	return errors.Is(err, agentdoc.ErrSeal) || errors.Is(err, bundle.ErrChain) || errors.Is(err, bundle.ErrScope)
}

func (r *Approval) underSeal(sealVersion uint64, follow func() error, try func(head policydoc.Doc) error, again func() error) error {
	for followed := false; ; followed = true {
		head := r.head.Doc()
		err := try(head)
		switch {
		case errors.Is(err, bundle.ErrChain) && !followed && sealVersion > head.Version:
			if err := follow(); err != nil {
				return err
			}
			if err := again(); err != nil {
				return err
			}
		case errors.Is(err, bundle.ErrChain), errors.Is(err, bundle.ErrScope):
			return fmt.Errorf("this device can't open its part of the invite's seal, so it reveals nothing and asks for no code: %w. Approve it on a device that the seal names, or run %s", err, r.cancelAndGiveToken())
		default:
			return err
		}
	}
}

func (r *Approval) recorded(pins *join.Pins, cause error) error {
	path, err := pins.Record(r.id, r.p.Admin.Now(), cause)
	if err != nil {
		return errors.Join(cause, err)
	}
	return fmt.Errorf("%w. The invite's record is %s", cause, path)
}

// recordedOpening is [Approval.recorded] for a refusal that comes before this run has opened the pin store. A store that
// can't be opened is joined to cause, which stands either way.
func (r *Approval) recordedOpening(cause error) error {
	pins, err := join.OpenPins(r.paths.Owner, r.p.Admin.Now())
	if err != nil {
		return errors.Join(cause, err)
	}
	return r.recorded(pins, cause)
}

// followNewerHead is [Approval.followHeld] under the owner lock, for a run that holds none.
func (r *Approval) followNewerHead(ctx context.Context) error {
	return r.p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return r.followHeld(ctx, paths, s) })
}

// followHeld follows the head for a caller that already holds the owner lock over paths and s, and takes the owner state that
// follows for the rest of the run.
func (r *Approval) followHeld(ctx context.Context, paths localstate.Paths, s *keys.State) error {
	head, v, err := r.p.FollowHead(ctx, paths, r.sess.service, s, r.sess.read)
	if err != nil {
		return err
	}
	r.head, r.v, r.state = head, v, *s
	return nil
}

// firstRevealIs holds the invite's first stored reveal to device, because the agent shows the code of the first reveal that
// the service stored. Another device's first cancels nothing, and is named only when its nonce meets that device's commit in
// the verified invite of joined. A first reveal that misses is one that no device of the head sealed, so it is kept in the
// invite's record in pins.
func (r *Approval) firstRevealIs(ctx context.Context, device string, joined *join.Joined, pins *join.Pins) error {
	w := r.rules.words
	stored, err := coordinator.OwnerGetInvite(ctx, r.sess.service, r.sess.tenant, r.sess.read, r.id)
	if err != nil {
		return fmt.Errorf("the invite could not be read after this device's reveal, so nothing was asked: %w", err)
	}
	reveals := stored.GetReveals()
	if len(reveals) == 0 {
		return errors.New("the coordination service took this device's reveal and lists no reveal for the invite, so nothing was asked")
	}
	first := reveals[0]
	// A reveal is this device's only when it meets this device's commit, because the service can list any reveal under any name.
	if first.GetDevice() == device && joined.Invite().CheckReveal(device, first.GetReveal()) == nil {
		return nil
	}
	if err := joined.Invite().CheckReveal(first.GetDevice(), first.GetReveal()); err != nil {
		return r.recorded(pins, fmt.Errorf("the coordination service lists first a reveal that no device of yours sealed, so the %s shows no code and nothing was asked: %w. Run %s", w.party, err, r.cancelAndGiveToken()))
	}
	return &OtherDeviceFirstError{Device: first.GetDevice(), text: fmt.Sprintf("%[1]s: the %[2]s shows the pairing code of %[3]q, whose reveal came first, so run %[4]s %[5]s on %[3]q until %[6]s and not here, or run %[7]s", errOtherDeviceFirst, w.party, first.GetDevice(), w.approve, canon.ShellWord(r.name), Clock(r.expires), r.cancelAndGiveToken())}
}

// Check compares typed, 1 line that the owner typed, with the expected code that [Approval.Reveal] returned. A typo
// ([agentdoc.ErrTypo]) counts for nothing, and a well-formed code that differs is a [MismatchError] and 1 more miss written to
// the pin store before Check returns, the [join.MaxMisses]th cancelling the invite. Check never says which code it expects.
func (r *Approval) Check(ctx context.Context, expected *join.Expected, typed []byte) (join.Matched, error) {
	return r.Count(ctx, func(now time.Time) (join.Matched, error) { return expected.Match(typed, now) })
}

// Count is the 1 count of a run's inputs, whatever way each crossed by: a well-formed code that differs is 1 more miss, a role
// swap's proof that does not verify ([join.ErrSwapFailed]) cancels the invite at once with MISMATCH, and every other answer
// counts for nothing.
func (r *Approval) Count(ctx context.Context, match func(now time.Time) (join.Matched, error)) (join.Matched, error) {
	m, err := match(r.p.Admin.Now())
	open := func() (*join.Pins, error) { return join.OpenPins(r.paths.Owner, r.p.Admin.Now()) }
	return countInput(ctx, m, err, open, r.id, r.cancelAfter)
}

func countInput(ctx context.Context, m join.Matched, err error, open func() (*join.Pins, error), id string, cancel func(context.Context, error) error) (join.Matched, error) {
	switch {
	case errors.Is(err, join.ErrSwapFailed):
		return join.Matched{}, cancel(ctx, err)
	case !errors.Is(err, join.ErrMismatch):
		return m, err
	}
	pins, err := open()
	if err != nil {
		return join.Matched{}, fmt.Errorf("the code that differed could not be counted, so nothing was approved: %w", err)
	}
	n, err := pins.Miss(id)
	switch {
	case err != nil:
		return join.Matched{}, fmt.Errorf("the code that differed could not be counted, so nothing was approved: %w", err)
	case n >= join.MaxMisses:
		return join.Matched{}, cancel(ctx, join.ErrMismatch)
	}
	return join.Matched{}, &MismatchError{TriesLeft: join.MaxMisses - n}
}

// askCode asks for the code until the owner types it. A match cancels nothing, and any other end leaves the invite open, a
// decline in the helper's own window included, because that comes back as a helper error that a failure also gives.
func (r *Approval) askCode(ctx context.Context, expected *join.Expected) (join.Matched, error) {
	defer expected.Forget()
	for {
		if !r.p.Admin.Now().Before(r.expires) {
			return join.Matched{}, join.ErrExpired
		}
		say(r.p.Admin.Err, "Type the pairing code that Tilism Access shows on the agent's machine: ")
		typed, err := localstate.ReadCodeInput(r.in)
		if err != nil {
			return join.Matched{}, err
		}
		m, err := r.Check(ctx, expected, typed)
		var miss *MismatchError
		switch {
		case errors.Is(err, agentdoc.ErrTypo):
			sayNotACode(r.p.Admin.Err)
		case errors.As(err, &miss):
			sayCodeDiffers(r.p.Admin.Err, "the agent's machine", miss.TriesLeft)
		case err != nil:
			return join.Matched{}, err
		default:
			return m, nil
		}
	}
}

func sayNotACode(w io.Writer) {
	say(w, "That is not a pairing code, which is 8 letters and digits with a hyphen in the middle or none. It is not counted, so type it again.\n")
}

func sayCodeDiffers(w io.Writer, shows string, tries int) {
	say(w, "That is not the code that %s shows. This device takes %d more before it cancels the invite.\n", shows, tries)
}

// WaitJoined calls WaitInvite until the invite is joined, with no lock and no write, up to the earlier of until and the
// invite's end. That bound becomes a deadline once, when the wait starts, so a wall clock set back during a call that the
// service holds moves no deadline. At the bound an open invite gets [ErrStillWaiting], or [join.ErrExpired] when until is the
// invite's end plus [waitGrace] or later.
func (r *Approval) WaitJoined(ctx context.Context, until time.Time) (*ownerv1.StoredInvite, error) {
	w := r.rules.words
	end := r.expires.Add(waitGrace)
	bound := earliest(until, end)
	now := r.p.Admin.Now()
	deadline := now.Add(bound.Sub(now))
	was := ownerv1.InviteState_INVITE_STATE_OPEN
	for {
		started := r.p.Admin.Now()
		if !started.Before(deadline) {
			return nil, boundReached(bound, end)
		}
		call, stop := context.WithTimeout(ctx, deadline.Sub(started))
		stored, err := coordinator.WaitInvite(call, r.sess.service, r.sess.tenant, r.sess.read, r.id, &was)
		cut := err != nil && call.Err() != nil && ctx.Err() == nil
		stop()
		switch {
		case cut:
			continue
		case coordinator.Unauthenticated(err):
			return nil, coordinator.RefusedReadToken("the wait for the join", "The invite stays open until it ends", err)
		case err != nil:
			return nil, fmt.Errorf("the coordination service could not be asked whether the %s has joined: %w", w.party, err)
		}
		state := stored.GetState()
		//nolint:exhaustive // OPEN keeps waiting, and the wire client refuses an unspecified state
		switch state {
		case ownerv1.InviteState_INVITE_STATE_JOINED:
			return stored, nil
		case ownerv1.InviteState_INVITE_STATE_CANCELLED:
			r.ended = true
			return nil, fmt.Errorf("%w. Either its token was used twice, or you cancelled it, for example by running %s in another terminal. Run %s %s again and give the %s the new token", ErrInviteCancelled, w.cancel(canon.ShellWord(r.name)), w.add, canon.ShellWord(r.name), w.party)
		case ownerv1.InviteState_INVITE_STATE_EXPIRED:
			r.ended = true
			return nil, join.ErrExpired
		case ownerv1.InviteState_INVITE_STATE_APPROVED:
			return nil, fmt.Errorf("%[1]w, though this device has not approved it. Another of your devices may have, which is the usual reason. If none did, your policy may hold a key for %[2]s that you did not add: check that the key of %[2]s in your policy is the %[3]s's own, and run %[4]s %[2]s if it is not", ErrInviteApproved, r.name, w.party, w.revoke)
		}
		was = state
		if err := pause(ctx, waitGap-r.p.Admin.Now().Sub(started)); err != nil {
			return nil, err
		}
	}
}

// WaitProof waits, with no lock and until this device's clock reaches until, for the role swap's proof and returns the first
// proof that the invite holds. It returns no proof and no error at until or when the invite has left JOINED, and only
// [join.Expected.MatchProof] judges the proof.
func (r *Approval) WaitProof(ctx context.Context, until time.Time) ([]byte, error) {
	joined := ownerv1.InviteState_INVITE_STATE_JOINED
	for {
		started := r.p.Admin.Now()
		if !started.Before(until) {
			return nil, nil
		}
		call, stop := context.WithTimeout(ctx, until.Sub(started))
		stored, err := coordinator.WaitInvite(call, r.sess.service, r.sess.tenant, r.sess.read, r.id, &joined)
		cut := err != nil && call.Err() != nil && ctx.Err() == nil
		stop()
		switch {
		case cut:
			continue
		case coordinator.Unauthenticated(err):
			return nil, coordinator.RefusedReadToken("the wait for the new device's proof", "The invite stays open until it ends", err)
		case err != nil:
			return nil, fmt.Errorf("the coordination service could not be asked whether the new device has sent its proof: %w", err)
		case len(stored.GetProof()) > 0:
			return stored.GetProof(), nil
		case stored.GetState() != joined:
			return nil, nil
		}
		if err := pause(ctx, waitGap-r.p.Admin.Now().Sub(started)); err != nil {
			return nil, err
		}
	}
}

// boundReached ends a wait at bound, which is at most the invite's expires plus [waitGrace]: [ErrStillWaiting] before
// that end, because the invite may still join, and [join.ErrExpired] at it.
func boundReached(bound, end time.Time) error {
	if bound.Before(end) {
		return ErrStillWaiting
	}
	return join.ErrExpired
}

func pause(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// cancelAndGiveToken is the owner's next step after an invite that stays open or is refused. Its words follow "Run " or "or
// run ".
func (r *Approval) cancelAndGiveToken() string {
	w := r.rules.words
	return w.cancelOne(canon.ShellWord(r.name)) + ", and give the " + w.party + " the new token"
}

// cancelAfter cancels the invite with the reason MISMATCH. A cancel that fails is joined to cause and sent again by
// [Approval.Close] with the reason OWNER, because the invite must end after `Seal` and after the last miss. A cancel that the
// service answers with the invite approved is joined to cause as [ErrInviteApproved].
func (r *Approval) cancelAfter(ctx context.Context, cause error) error {
	w := r.rules.words
	state, err := r.cancel(ctx, ownerv1.CancelReason_CANCEL_REASON_MISMATCH)
	switch {
	case err != nil:
		r.cancelOnClose = true
		return oneLine(cause, fmt.Errorf("the invite could not be cancelled. This device approves it no more and tries the cancel again when this command ends. The invite ends at %s anyway: %w", Clock(r.expires), err))
	case state == ownerv1.InviteState_INVITE_STATE_APPROVED:
		return oneLine(cause, &approvedError{text: fmt.Sprintf("your policy holds that key already: run %s %s", w.revoke, r.name)})
	}
	return fmt.Errorf("%[1]w, so the invite for %[2]s is cancelled. Run %[3]s %[2]s for a new one, and give the %[4]s the new token", cause, canon.ShellWord(r.name), w.add, w.party)
}

// cancel is the 1 way that this run cancels its own invite. It records that the invite needs no cancel when the service took it.
func (r *Approval) cancel(ctx context.Context, reason ownerv1.CancelReason) (ownerv1.InviteState, error) {
	state, err := r.sess.cancel(ctx, r.id, reason)
	r.ended = r.ended || err == nil
	return state, err
}

// cancel sends the cancel of invite id under a call token of the read key, which needs no touch because a cancel can only end
// an invite. It is the 1 place that sends it.
func (s inviteSession) cancel(ctx context.Context, id string, reason ownerv1.CancelReason) (ownerv1.InviteState, error) {
	return coordinator.CancelInvite(ctx, s.service, s.tenant, s.call, id, reason)
}

func (s inviteSession) openRows(ctx context.Context, name string) ([]*ownerv1.InviteRow, error) {
	rows, err := s.namedRows(ctx, name)
	if err != nil {
		return nil, err
	}
	var open []*ownerv1.InviteRow
	for _, row := range rows {
		if openRow(row) {
			open = append(open, row)
		}
	}
	return open, nil
}

func (s inviteSession) namedRows(ctx context.Context, name string) ([]*ownerv1.InviteRow, error) {
	rows, err := s.allRows(ctx)
	if err != nil {
		return nil, err
	}
	var named []*ownerv1.InviteRow
	for _, row := range rows {
		if row.GetAgent() == name {
			named = append(named, row)
		}
	}
	return named, nil
}

// allRows is the 1 reader of `ListInvites`. The service holds at most [inviteRowsMax] rows, so a page with a next is an error
// and nothing is read past it.
func (s inviteSession) allRows(ctx context.Context) ([]*ownerv1.InviteRow, error) {
	resp, err := coordinator.ListInvites(ctx, s.service, s.tenant, s.read, nil)
	switch {
	case coordinator.Unauthenticated(err):
		return nil, coordinator.RefusedReadToken("the read of the invites", "Nothing was signed", err)
	case err != nil:
		return nil, fmt.Errorf("the invites could not be listed: %w", err)
	case resp.GetNext() != "" || len(resp.GetInvites()) > inviteRowsMax:
		return nil, fmt.Errorf("the coordination service lists more than the %d invites that it keeps, so nothing was asked or signed", inviteRowsMax)
	}
	return resp.GetInvites(), nil
}

func openRow(row *ownerv1.InviteRow) bool {
	state := row.GetState()
	return state == ownerv1.InviteState_INVITE_STATE_OPEN || state == ownerv1.InviteState_INVITE_STATE_JOINED
}

// AfterPublish reads the invite after the publish and says when the service does not show it approved. A cancelled invite is
// [ErrApprovedCancelled], whose key is in the policy anyway, any other state is a [LookError], and the invite is not cancelled
// after this.
func (r *Approval) AfterPublish(ctx context.Context) error {
	w := r.rules.words
	r.ended = true
	stored, err := coordinator.OwnerGetInvite(ctx, r.sess.service, r.sess.tenant, r.sess.read, r.id)
	switch state := stored.GetState(); {
	case err != nil:
		return &LookError{Text: fmt.Sprintf("The key of %s is in your policy. This device could not read the invite to check that the coordination service shows it approved: %v", r.name, err)}
	case state == ownerv1.InviteState_INVITE_STATE_APPROVED:
		return nil
	case state == ownerv1.InviteState_INVITE_STATE_CANCELLED:
		return fmt.Errorf("%w. The key of %s is in your policy from an invite that was cancelled, which the service does when a join token is used twice. Run %s %s unless you know that the %s joined", ErrApprovedCancelled, r.name, w.revoke, r.name, w.party)
	default:
		return &LookError{Text: fmt.Sprintf("The key of %s is in your policy, and the coordination service does not show its invite approved yet, only %s. Run tlmaccess status to check", r.name, state)}
	}
}

// Close is [Approval.Close], and it clears the invite secret. It is safe on a nil run.
func (r *InviteRun) Close() error {
	if r == nil {
		return nil
	}
	defer r.pending.Forget()
	return r.Approval.Close()
}

// Close cancels the invite with the reason OWNER only on the ends that [Approval.AwaitJoin] names for it, and on no other end, which another run or device of the owner may still finish. An invite whose key the head
// holds is left as it is, so a publish that got through is never undone, and Close returns [ErrInviteApproved] for it.
func (r *Approval) Close() error {
	if r == nil || r.ended || !r.cancelOnClose {
		return nil
	}
	// The run's own context may have ended already, by its deadline or its caller, and the cancel is for exactly that run.
	ctx, stop := context.WithTimeout(context.Background(), closeLife)
	defer stop()
	state, err := r.cancel(ctx, ownerv1.CancelReason_CANCEL_REASON_OWNER)
	switch {
	case err != nil:
		return fmt.Errorf("the invite for %s could not be cancelled, and it ends at %s: %w", r.name, Clock(r.expires), err)
	case state == ownerv1.InviteState_INVITE_STATE_APPROVED:
		return fmt.Errorf("%w, so the invite for %s is not cancelled", ErrInviteApproved, r.name)
	}
	return nil
}
