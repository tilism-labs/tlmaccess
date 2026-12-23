// Package publish is `tlmaccess publish`: it checks policy.yaml, has an admin key sign what it compiles to, and sends that to
// the coordination service. Every signature goes through the gate of internal/client/gate.
package publish

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/changes"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/gate"
	"github.com/tilism-labs/tlmaccess/internal/client/hostjoin"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/client/relaypin"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
	"github.com/tilism-labs/tlmaccess/pkg/svc/dial"
)

const (
	DefaultLife = 365 * 24 * time.Hour
	// MinLife is the shortest policy that publish makes. An expired pair can't be replaced without resetting a helper's
	// baseline, so the floor is 1 day, which leaves time to notice a failed upload and send it again.
	MinLife = 24 * time.Hour
)

var ErrLife = fmt.Errorf("--policy-life takes a duration of at least %.0fh, such as 8760h, because a policy that expires before a failed upload is sent again can't be signed again without resetting a helper's baseline", MinLife.Hours())

// ParseLife reads the value of `--policy-life`, and returns [ErrLife] for a value below [MinLife] or one that is no
// duration.
func ParseLife(s string) (time.Duration, error) {
	d, _ := time.ParseDuration(s)
	return d, checkLife(d)
}

func checkLife(d time.Duration) error {
	if d < MinLife {
		return ErrLife
	}
	return nil
}

// Publisher is `tlmaccess publish`. Life must be at least [MinLife], Republish signs an unchanged policy as a new version for
// a new expiry, and a nil Verifier means the one [sshsig.NewOpenSSHVerifier] makes from ssh-keygen on the PATH.
type Publisher struct {
	Admin       keys.Admin
	Life        time.Duration
	Republish   bool
	DropRefused bool
	Verifier    sigdoc.Verifier
	// RelayPins is the table of vendor relay keys of the release ([relaypin.Release]). The zero table pins nothing, so a
	// Publisher that sets none binds no hosted CA.
	RelayPins relaypin.Table
	// hostedByDefault gives a later publish whose head names no routine CA to the hosted CA in the same approval. Only
	// [Publisher.publishAgent] sets it, because `tlmaccess agent add` is the 1 place besides `tlmaccess ca managed` where a binding may
	// run.
	hostedByDefault bool
	// Methods sends the removals of sign-in methods that a recovery drops. A recovery whose owner picks a method to drop
	// stops before it signs while it is nil.
	Methods MethodRemover
	// RecoveryKey is the phone's recovery key file that a call passes to the app form's first publish, which signs the first key
	// list with it. Every other run has the zero key.
	RecoveryKey keys.CallRecoveryKey
	// Exe is the tlmaccess program that the owner's ssh config runs as `ensure`. Only the commands that run ssh to an enrolled
	// server as the owner need it.
	Exe string
	// PushOver sends a server what this device holds for it over an open session ([push.Pusher.Over]). An account on no
	// service has no sync to fetch a policy, so host add pushes with it where it would ask the server to pull.
	PushOver func(ctx context.Context, session *enrol.Session, server string) error
	// onlyHead is the hash of the one head that a later publish may follow, and empty for any. A head that moved is
	// [ErrHeadMoved].
	onlyHead string
	// removing is the host this publish may drop from the policy, or empty for none. Only [Publisher.RemoveHost] sets it,
	// once the host confirmed its rollback or the owner forced the removal, which forceRemove records.
	removing          string
	forceRemove       bool
	countLifeOverride time.Duration
	listCapOverride   int
	// buildCertsOverride replaces [hosts.BuildCerts] when it is not nil. Only a test sets it, because no real input makes the
	// builder certify a key other than the pinned one.
	buildCertsOverride      func(hosts.Hosts, policydoc.Doc, time.Time) (map[string]*ssh.Certificate, error)
	maxChangeOverride       int64
	maxLinesOverride        int
	maxAfterPairOverride    int
	reportWaitOverride      time.Duration
	joinCoordinatorOverride hostjoin.Coordinator
	sleepOverride           func(context.Context, time.Duration) error
	// report collects the servers that the grants documents of a [Publisher.PublishApp] run reached or were refused by, and is
	// nil for every other publish. It is a pointer so that every copy of the Publisher shares it.
	report                    *appReport
	retireRecordsOverride     int
	owedFileOverride          int
	afterClassifyOverride     func()
	swapInOverride            func(p localstate.Paths, recovering string) (retired string, err error)
	afterRetiredCheckOverride func(dir string)
}

func (p Publisher) waiter() coordinator.Waiter {
	return coordinator.Waiter{Sleep: p.sleepOverride, Out: p.Admin.Err}
}

const (
	nameFirst = "the first policy"
	nameLater = "this policy"
)

// plan is what differs between the first policy and a later one. [Publisher] runs its steps in the order that keeps the
// key closed until the owner has confirmed what it signs.
type plan struct {
	name string
	// compile reads policy.yaml, shows what it changes, asks the owner to confirm it and returns what is signed. It signs
	// nothing, and opens an admin key only to ask its signer helper for the seal key with `seal-pub`, which signs nothing
	// either.
	compile func() (compiled, error)
	sign    func(g *gate.Gate, c compiled) (signatures, error)
	// trusted are the keys whose signatures a kept change may carry and still be this device's, and nil means g's key alone.
	trusted  []ssh.PublicKey
	recovery []ssh.PublicKey
	// complete gives a change the signatures it lacks, by asking the keys that have not signed, keeps what they signed before
	// one that fails, and writes it back to file before anything is sent. It never signs the policy again with the device's
	// key.
	complete func(ctx context.Context, file string, kept changes.Change) (changes.Change, error)
	check    func(ctx context.Context, kept changes.Change) error
	// missing is how many more of the head's admin keys the change to doc needs once signers signed all of it and
	// policySigners its policy, and the labels of those that have not. When that is none, it also returns the owner's words
	// for the key still asked for, or "". The first policy needs 1 key and has none.
	missing   func(doc policydoc.Doc, grants int, signers, policySigners []ssh.PublicKey) (int, []string, string)
	threshold uint64
	// checkForeign holds a kept change that another key signed to what stays true on any device: it still follows the head and
	// has not expired. It skips [Publisher.checkDropped] because the building device ran it.
	checkForeign func(ctx context.Context, kept changes.Change) error
	resign       func(id string) string
	invalidWay   func(id string) string
	// refusalsFinal takes every refusal of the policy as final, whatever [finalRefusal] says, because a record kept across a
	// refusal an honest coordinator gives every time would strand the owner. Its refusal is then [refusedForGood].
	refusalsFinal bool
	// call signs every call token of the plan's publish with no touch, because each upload carries its own signatures. It is this device's
	// read key, and never nil, so the gate signs no call token.
	call         coordinator.Signer
	read         coordinator.Signer
	tokenRefused string
	keptInRecord *recordWords
	enrolling    *enrolling
	head         policydoc.Parsed
	expired      bool
	ownerChange  string
	revoke       policydoc.Entry[policydoc.Agent]
}

type recordWords struct {
	notSent string
	kept    string
	again   string
	final   string
}

func (pl plan) wayOn(r ownerv1.Refusal, id string) string {
	if r == ownerv1.Refusal_REFUSAL_INVALID && pl.invalidWay != nil {
		return pl.invalidWay(id)
	}
	return pl.resign(id)
}

func (pl plan) callFailed(file string) string {
	if pl.keptInRecord != nil {
		return pl.keptInRecord.notSent
	}
	return fmt.Sprintf("the policy could not be sent to the coordination service. It is kept in %s, and tlmaccess publish sends it again", file)
}

func (pl plan) keptWhere(file string) string {
	if pl.keptInRecord != nil {
		return pl.keptInRecord.kept
	}
	return "The signed pair is kept in " + file
}

func (pl plan) keptForRetry(file, id string) string {
	const accepted = ", which a coordination service that takes it will accept"
	if pl.keptInRecord != nil {
		return pl.keptInRecord.kept + ", and " + pl.keptInRecord.again + accepted
	}
	return fmt.Sprintf("%s, and tlmaccess publish sends it again%s. If this coordination service keeps refusing it, run tlmaccess change cancel %s to drop it", pl.keptWhere(file), accepted, id)
}

func (pl plan) keptForGood(file string) string {
	if pl.keptInRecord != nil {
		return pl.keptInRecord.final
	}
	return pl.keptWhere(file) + ", and sending it again is refused the same way"
}

func (pl plan) unrecorded(version uint64) string {
	if pl.keptInRecord != nil {
		return fmt.Sprintf("the coordination service holds version %d of your policy, and this device could not record it. %s, and %s", version, pl.keptInRecord.kept, pl.keptInRecord.again)
	}
	return fmt.Sprintf("the coordination service holds version %d of your policy, and this device could not record it. Nothing was recorded, and tlmaccess publish reads the service again", version)
}

func (pl plan) before() policydoc.Doc {
	if pl.name == nameFirst {
		return policydoc.Doc{}
	}
	return pl.head.Doc()
}

// compiled is what a plan has the owner confirm and the gate sign. The grants have no host certificate yet, because a
// certificate is made after the owner confirms the policy ([Publisher.signLater]).
type compiled struct {
	policy, keyList []byte
	doc             policydoc.Doc
	grants          []policy.HostGrants
	bases           baseChains
	stuck           unfollowed
	overCap         bool
	ask             func() error
	carry           *carry
	records         [][]byte
}

type signatures struct {
	policy, keyList []byte
	grants          []signedGrants
	hostKeys        []signedKeyDoc
	records         [][]byte
	declined        bool
}

// errNothing is a later publish that changes nothing, which is no failure and sends nothing.
var errNothing = errors.New("publish: nothing to publish")

// Publish publishes the policy that policy.yaml compiles to under the owner lock. The first is refused with [keys.ErrBackupWaiting] until the backup key
// exists, because no command adds it after a publish. A change that needs more of the head's admin keys than this device signs with is kept, sends nothing,
// and ends every run with [ErrChangeWaits] while it waits.
func (p Publisher) Publish(ctx context.Context) error {
	_, err := p.PublishWithHashes(ctx)
	return err
}

// PublishWithHashes is [Publisher.Publish] that also returns the hash of the grants document that the coordination service
// took for each server. A server whose document did not go has no entry, and the error says so.
func (p Publisher) PublishWithHashes(ctx context.Context) (hashes map[string]string, err error) {
	if err := checkLife(p.Life); err != nil {
		return nil, err
	}
	err = p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var approved map[string]bool
		var err error
		if hashes, approved, err = p.publishUnderLock(ctx, paths, s); err != nil {
			return err
		}
		p.retireDropped(ctx, paths, s, approved)
		return nil
	})
	return hashes, err
}

func (p Publisher) publishUnderLock(ctx context.Context, paths localstate.Paths, s *keys.State) (hashes map[string]string, approved map[string]bool, err error) {
	service, err := s.Service()
	if err != nil {
		return nil, nil, err
	}
	later, err := laterState(*s)
	if err != nil {
		return nil, nil, err
	}
	pl, adopted, err := p.readyPlan(ctx, paths, service, s, later)
	if err != nil || adopted {
		return nil, nil, err
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	pub, err := p.pair(ctx, paths, file, s, pl)
	if errors.Is(err, errNothing) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	hashes, err = p.send(ctx, service, paths, s, file, pub, pl)
	return hashes, pub.approved, err
}

// errJoinUnfinished is what a publish says on a device that holds an account it did not make and no head of it. `init
// owner`, which [keys.ErrNoAccount] names, would make another account there.
var errJoinUnfinished = errors.New("this device is joining an account and has not recorded its first head. Run tlmaccess init --device-token-file again, which finishes the join or says why it can't")

func laterState(s keys.State) (later bool, err error) {
	switch {
	case s.Published && s.Head != nil:
		return true, nil
	case s.Published || s.Head != nil:
		return false, errors.New("this device records a published policy with no head, or a head with no published policy, which it can't follow, and no command repairs that yet")
	case s.JoinsAnAccount():
		return false, errJoinUnfinished
	case !s.NewAccount:
		return false, keys.ErrNoAccount
	case s.WaitsForBackup():
		return false, keys.ErrBackupWaiting
	}
	return false, s.CheckRecoveryKeys()
}

// readyPlan runs before anything is compiled: a later publish keeps for status the records that the keep queue holds, posts the
// revocations that the service has no verdict on, follows the head and sends the held documents, and a first publish makes its plan,
// which no post comes before. adopted is a policy that was the head, which is recorded, and the publish is over.
func (p Publisher) readyPlan(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, later bool) (pl plan, adopted bool, err error) {
	if !later {
		return p.readyFirst(ctx, paths, service, s)
	}
	p.keepQueued(paths.Owner, s.Tenant)
	if err = p.postUnposted(ctx, paths, service, s); err != nil {
		return plan{}, false, err
	}
	if pl, adopted, err = p.laterPlan(ctx, paths, service, s, nil, nil, nil); err != nil || adopted {
		return plan{}, adopted, err
	}
	return pl, false, p.sendHeld(ctx, service, paths, s, pl.read, pl.call)
}

// send uploads pub's policy and then its grants documents, and returns the hash that the service took each document as.
// Every grants upload of a publish goes through here except `host add`'s, which has the host's key document go between the
// 2.
func (p Publisher) send(ctx context.Context, service *svc.Service, paths localstate.Paths, s *keys.State, file string, pub publication, pl plan) (map[string]string, error) {
	doc, err := p.sendPolicy(ctx, service, paths, s, file, pub, pl)
	if err != nil {
		return nil, err
	}
	return p.sendGrants(ctx, service, paths, s, doc, pub, pl.call)
}

// sendPolicy records the policy as the head ([keys.State.Accepted]) only once the coordination service has it. The records that
// the pair signs again are posted first ([Publisher.postCarried]), so that no server enrolled under the policy misses them, and
// the policy is not sent until each has a verdict of stored or duplicate or the owner chose to publish without the refused
// ones.
func (p Publisher) sendPolicy(ctx context.Context, service *svc.Service, paths localstate.Paths, s *keys.State, file string, pub publication, pl plan) (policydoc.Doc, error) {
	object := pub.pair.GetPolicy().GetObject()
	draft, err := policydoc.ParseDraft(object)
	if err != nil {
		return policydoc.Doc{}, err
	}
	doc := draft.DraftDoc()
	if err := p.postCarried(ctx, service, paths, s, file, pub, pl); err != nil {
		return doc, err
	}
	resp, err := coordinator.PublishPolicy(ctx, p.waiter(), service, s.Tenant, pl.call, pub.pair)
	switch {
	case coordinator.Unauthenticated(err):
		return doc, coordinator.RefusedToken("the policy's upload", pl.tokenRefused, err)
	case err == nil && resp.GetVerdict() != ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED && resp.GetVersion() == doc.Version:
		return doc, p.landed(ctx, paths, s, file, doc, pub, pl)
	}
	return doc, p.notHeld(ctx, service, paths, s, file, pub, pl, doc, resp, err)
}

func (p Publisher) landed(ctx context.Context, paths localstate.Paths, s *keys.State, file string, doc policydoc.Doc, pub publication, pl plan) error {
	if err := p.record(ctx, paths, s, file, doc, pub.pair.GetPolicy(), pl); err != nil {
		return err
	}
	say(p.Admin.Out, "Published your policy.\n")
	if doc.Version == 1 {
		for _, notice := range keys.FirstPublishNotices(*s) {
			say(p.Admin.Out, "%s\n", notice)
		}
	}
	return nil
}

// notHeld keeps a pair whose refusal is not final for its bytes ([finalRefusal]) for the next run, and removes a finally
// refused one only when the owner's signer can sign it again ([publication.signsAgain]). A signer that keeps a baseline signs
// that version no second time, so its pair is kept and the owner is told the way on ([plan.resign]).
func (p Publisher) notHeld(ctx context.Context, service *svc.Service, paths localstate.Paths, s *keys.State, file string, pub publication, pl plan, doc policydoc.Doc, resp *ownerv1.PublishPolicyResponse, callErr error) error {
	keptInFile := file != ""
	var followErr error
	if keptInFile && p.appForm() && doc.Version > 1 {
		fate, head, err := p.fateAfterFollow(ctx, service, paths, s, pl.read, pub.pair)
		switch {
		case err != nil:
			followErr = err
		case fate == pairLanded:
			return p.landed(ctx, paths, s, file, doc, pub, pl)
		case fate == pairMoved:
			if err := p.dropDeadPair(paths, file, pub.grants); err != nil {
				return err
			}
			return &deadPair{head: head}
		}
	}
	var failure error
	switch {
	case callErr != nil:
		failure = &uploadFailed{err: fmt.Errorf("%s: %w", pl.callFailed(file), callErr)}
	case resp.GetVerdict() != ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
		failure = fmt.Errorf("the coordination service answered version %d to a policy of version %d, and nothing is recorded. %s", resp.GetVersion(), doc.Version, pl.keptWhere(file))
	case followErr != nil:
		failure = fmt.Errorf("%s. %s", refusedPolicy(resp, doc.Version), pl.keptWhere(file))
	case !pl.refusalsFinal && !finalRefusal(resp.GetRefusal()):
		failure = fmt.Errorf("%s. %s", refusedPolicy(resp, doc.Version), pl.keptForRetry(file, changes.ID(pub.pair.GetPolicy().GetObject())))
	case keptInFile && doc.Version > 1 && pub.signsAgain():
		if err := p.dropDeadPair(paths, file, pub.grants); err != nil {
			return err
		}
		return fmt.Errorf("%s. The signed pair is dropped, because sending it again is refused the same way and your signer keeps no baseline, so the rerun asks it again", refusedPolicy(resp, doc.Version))
	default:
		p.dropGrants(paths, pub.grants)
		failure = &refusedForGood{msg: fmt.Sprintf("%s. %s. %s", refusedPolicy(resp, doc.Version), pl.keptForGood(file), pl.wayOn(resp.GetRefusal(), changes.ID(pub.pair.GetPolicy().GetObject())))}
	}
	if callErr == nil && keptInFile && resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED {
		failure = recordRefusal(ctx, file, resp.GetRefusal(), failure)
	}
	if followErr != nil {
		return fmt.Errorf("%w. The head could not be followed again, so nothing was dropped: %w", failure, followErr)
	}
	return failure
}

// record makes signed the head that this device follows and drops the saved pair in file, and a failed save leaves the pair
// for the next run's follow. The review owed to the keys that doc drops ([recordDrops]) is written before the state is saved,
// so that a run that stops between the 2 leaves the drop to the follow that records it.
func (p Publisher) record(ctx context.Context, paths localstate.Paths, s *keys.State, file string, doc policydoc.Doc, signed *commonv1.Entry, pl plan) error {
	s.Accepted(doc, signed.GetObject())
	err := recordDrops(paths.Owner, p.maxOwed(), pl.before(), doc)
	if err == nil {
		err = keys.Saved(p.Admin.Err, keys.Save(paths.Owner, *s))
	}
	err = causedBy(stopState, err)
	switch {
	case err != nil && file == "":
		return fmt.Errorf("%s: %w", pl.unrecorded(doc.Version), err)
	case err != nil:
		return fmt.Errorf("the coordination service holds the policy, and this device could not record it. The signed pair is kept in %s, and tlmaccess publish records it from there: %w", file, err)
	}
	if file != "" {
		if err := os.Remove(file); err != nil {
			say(p.Admin.Err, "The policy is published, and %s could not be removed: %v\n", file, err)
		}
	}
	if err := p.storeOwnHead(ctx, paths, *s, policydoc.Signed{Doc: signed.GetObject(), Sigs: signed.GetSigs()}); err != nil {
		say(p.Admin.Err, "This device could not store version %d as its verified head (%v), so signing without the coordination service refuses until a command that reads it runs, such as tlmaccess login.\n", doc.Version, err)
	}
	return nil
}

// finalRefusal is whether every coordination service would refuse the same bytes again for r: the chain, the signatures and
// the shape of the pair's own bytes. A refusal that depends on the service, or a value that this build does not know, is not
// final.
func finalRefusal(r ownerv1.Refusal) bool { return slices.Contains(finalRefusals, r) }

// refusedForGood is a final refusal of a pair that [Publisher.notHeld] does not drop. A caller whose record keeps the pair
// tells it from every other answer of the send with errors.As, and lets go of the pair.
type refusedForGood struct{ msg string }

func (e *refusedForGood) Error() string { return e.msg }

// uploadFailed is an upload of the pair that failed as a call, so that the service gave no verdict on it and may hold it all
// the same. A caller whose record keeps the pair tells it with errors.As from an answer of the service and from a failure on
// this device after the service stored the pair.
type uploadFailed struct{ err error }

func (e *uploadFailed) Error() string { return e.err.Error() }

func (e *uploadFailed) Unwrap() error { return e.err }

var finalRefusals = []ownerv1.Refusal{
	ownerv1.Refusal_REFUSAL_NOT_CANONICAL, ownerv1.Refusal_REFUSAL_DUPLICATE_KEY, ownerv1.Refusal_REFUSAL_MISSING_FIELD,
	ownerv1.Refusal_REFUSAL_FIELD_TYPE, ownerv1.Refusal_REFUSAL_NAME, ownerv1.Refusal_REFUSAL_KEY, ownerv1.Refusal_REFUSAL_INVALID,
	ownerv1.Refusal_REFUSAL_SCOPE, ownerv1.Refusal_REFUSAL_QUORUM, ownerv1.Refusal_REFUSAL_CHAIN, ownerv1.Refusal_REFUSAL_STEP,
	ownerv1.Refusal_REFUSAL_EXPIRED, ownerv1.Refusal_REFUSAL_UNTRUSTED_KEY, ownerv1.Refusal_REFUSAL_BAD_SIGNATURE,
}

func refusedPolicy(resp *ownerv1.PublishPolicyResponse, version uint64) string {
	what := "policy"
	if resp.GetKeylistRefused() {
		what = "key list"
	}
	return fmt.Sprintf("the coordination service refused the version %d %s: %s", version, what, resp.GetRefusal())
}

type publication struct {
	pair     *ownerv1.PublishPolicyRequest
	grants   []signedGrants
	hostKeys []signedKeyDoc
	declined bool
	stuck    unfollowed
	// records are the owner records that the pair's change signs again for the keys that it drops. [Publisher.sendPolicy] posts
	// them before the policy, and a kept change holds them, so that a retry signs none.
	records       []changes.Record
	keepsBaseline func() bool
	own           ssh.PublicKey
	resend        string
	approved      map[string]bool
}

// signsAgain is whether a rerun asks for the pair's version again: no other key signed the pair, and this device's signer
// keeps no baseline. A signature that doesn't verify under this device's key counts as another key's, which keeps the pair.
func (pub publication) signsAgain() bool {
	return !coSigned(pub.pair, pub.own) && !pub.keepsBaseline()
}

func coSigned(pair *ownerv1.PublishPolicyRequest, own ssh.PublicKey) bool {
	object := pair.GetPolicy().GetObject()
	return slices.ContainsFunc(pair.GetPolicy().GetSigs(), func(sig []byte) bool {
		_, err := sshsig.Verify([]ssh.PublicKey{own}, policydoc.Namespace, object, sig)
		return err != nil
	})
}

// pair returns the signed change to send. A new change is compiled, shown and confirmed before the key is opened to sign it,
// and is saved before it is returned so that no network call comes before the save. A change that still needs more of the
// head's admin keys is saved and never returned: its error is [ErrChangeWaits].
func (p Publisher) pair(ctx context.Context, paths localstate.Paths, file string, s *keys.State, pl plan) (publication, error) {
	kept, err := changes.Read(ctx, file)
	switch {
	case err == nil:
		removal, err := p.settleOwed(ctx, paths, s, file, &kept)
		if err != nil {
			return publication{}, err
		}
		removal.tell(p.Admin.Err)
		return p.keptChange(ctx, file, *s, pl, kept)
	case !errors.Is(err, fs.ErrNotExist):
		return publication{}, err
	}
	return p.newChange(ctx, paths, file, *s, pl)
}

// keptChange sends again, without signing, a kept change that needs no more keys, because a signer that keeps a baseline
// would refuse the version a second time. A change that another key signed is held only to the chain and its expiry. A
// change that still owes a revocation ([Publisher.settleOwed]) is refused, so that a caller that skips the payment sends
// nothing.
func (p Publisher) keptChange(ctx context.Context, file string, s keys.State, pl plan, kept changes.Change) (publication, error) {
	if kept.Revoke != "" {
		return publication{}, owedKept(file, kept, errOwedAtSend)
	}
	g, err := p.Admin.SigningGate(ctx, s)
	if err != nil {
		return publication{}, err
	}
	signers := []ssh.PublicKey{g.PublicKey()}
	doc, err := kept.Doc()
	var policySigners []ssh.PublicKey
	if err == nil {
		policySigners, err = pl.classify(kept, doc, g.PublicKey())
	}
	foreign := errors.Is(err, changes.ErrForeign) && pl.checkForeign != nil
	switch {
	case foreign:
		err = pl.checkForeign(ctx, kept)
	case err == nil:
		err = pl.check(ctx, kept)
	}
	switch {
	case err != nil && foreign:
		return publication{}, fmt.Errorf("the change in %s, which another of your admin keys signed, can't be completed: %w. Run tlmaccess change cancel %s to drop it", file, err, kept.ID())
	case err != nil:
		return publication{}, fmt.Errorf("the policy that you signed earlier, in %s, can't be sent: %w. %s", file, err, pl.resign(kept.ID()))
	case foreign:
		return publication{}, p.waitsFor(kept.ID(), doc)
	}
	if err := p.incomplete(pl, kept.ID(), doc, len(kept.Grants), signers, policySigners); err != nil {
		return publication{}, err
	}
	if pl.complete != nil {
		if kept, err = pl.complete(ctx, file, kept); err != nil {
			return publication{}, err
		}
	}
	grants, err := keptGrants(kept)
	if err != nil {
		return publication{}, err
	}
	say(p.Admin.Out, "Sending the policy that you signed earlier, which the coordination service has not accepted.\n")
	return publication{pair: kept.Pair, grants: grants, records: kept.Records, stuck: unkept(doc, grants), keepsBaseline: g.KeepsBaseline, own: g.PublicKey()}, nil
}

func (pl plan) classify(kept changes.Change, doc policydoc.Doc, own ssh.PublicKey) ([]ssh.PublicKey, error) {
	trusted := []ssh.PublicKey{own}
	if pl.trusted != nil {
		trusted = pl.trusted
	}
	return changes.Classify(kept, doc, trusted, pl.recovery)
}

// completeFirst asks the recovery keys that have not signed a first pair's key list and writes their signatures back before
// anything is sent, even when a later key fails, so that a rerun asks only the rest. The policy is not signed again, because a
// signer app that keeps a baseline would refuse version 1 a second time.
func (p Publisher) completeFirst(ctx context.Context, file string, s keys.State, signers []ssh.PublicKey, kept changes.Change) (changes.Change, error) {
	list := kept.Pair.GetKeylist()
	if list == nil {
		return changes.Change{}, fmt.Errorf("the key list in %s is missing", file)
	}
	var have []ssh.PublicKey
	for _, sig := range list.GetSigs() {
		key, err := sshsig.Verify(signers, policydoc.KeyListNamespace, list.GetObject(), sig)
		if err != nil {
			return changes.Change{}, fmt.Errorf("the key list in %s: %w", file, err)
		}
		have = append(have, key)
	}
	if len(have) >= len(signers) {
		return kept, nil
	}
	say(p.Admin.Out, "The key list of the first policy is not signed by every admin key yet, which a recovery needs. The keys that have not are asked now, and the policy is not signed again.\n")
	more, signErr := p.Admin.SignKeyList(ctx, s, list.GetObject(), have...)
	if len(more) > 0 {
		list.Sigs = append(list.Sigs, more...)
		// The bytes of the pair changed, so a refusal of the old bytes says nothing of these.
		kept.Refused = changes.NotRefused
		if err := writeChange(ctx, file, kept); err != nil {
			// 1 sentence, because the owner's line after "tlmaccess:" is 1, and the refusal of signErr says that the pair keeps the
			// signatures, which the new ones are not.
			return changes.Change{}, fmt.Errorf("the key list signatures just made were not kept, because %s could not be written: %w", file, err)
		}
	}
	switch {
	case keys.KeyListKeyGone(signErr):
		return changes.Change{}, fmt.Errorf("%w. If you can't get it back, this pair can't be finished. %s", signErr, firstResign(kept.ID()))
	case signErr != nil:
		return changes.Change{}, signErr
	}
	return kept, nil
}

func writeChange(ctx context.Context, file string, c changes.Change) error {
	raw, err := changes.Encode(ctx, c)
	if err != nil {
		return err
	}
	return localstate.WriteFile(file, raw)
}

func unkept(doc policydoc.Doc, kept []signedGrants) unfollowed {
	has := make(map[string]bool, len(kept))
	for _, g := range kept {
		has[g.server] = true
	}
	out := unfollowed{}
	for _, server := range hostNames(doc) {
		if !has[server] {
			out[server] = fmt.Sprintf(keptNoDocument, server)
		}
	}
	return out
}

// newChange compiles policy.yaml, has the owner confirm it, signs it and keeps the signed change and its records in file before anything is sent, so a retry posts what was signed and signs no others. The cap is
// held before the owner confirms and only takes the grants documents out, so it never blocks a change. It compiles nothing while the state holds a removal whose pair is not kept ([removalUnkept]).
func (p Publisher) newChange(ctx context.Context, paths localstate.Paths, file string, s keys.State, pl plan) (publication, error) {
	if err := removalUnkept(s); err != nil {
		return publication{}, err
	}
	c, err := pl.compile()
	if err != nil {
		return publication{}, err
	}
	g, err := p.Admin.SigningGate(ctx, s)
	if err != nil {
		return publication{}, err
	}
	touch := func() { say(p.Admin.Err, "%s\n", g.Asking(pl.name)) }
	if c.ask == nil {
		touch()
	} else {
		// A helper that has the batch asks in its own window, and one that has none is asked about at the terminal first, so
		// the owner is told to touch only after a yes.
		g.WithConfirm(func() error {
			if err := c.ask(); err != nil {
				return err
			}
			touch()
			return nil
		})
	}
	sigs, signErr := pl.sign(g, c)
	if signErr != nil && sigs.policy == nil {
		return publication{}, fmt.Errorf("signing %s: %w", pl.name, signErr)
	}
	req := &ownerv1.PublishPolicyRequest{
		Policy:  &commonv1.Entry{Object: c.policy, Sigs: [][]byte{sigs.policy}},
		Keylist: &commonv1.Entry{Object: c.keyList, Sigs: [][]byte{sigs.keyList}},
	}
	kept := changes.Change{Pair: req, OwnerChange: pl.ownerChange, Revoke: pl.revoke.Name, RevokeKey: pl.revoke.Value.Key}
	if signErr == nil {
		kept.Records = keptRecords(c.records, sigs.records)
	}
	if !c.overCap {
		kept.Grants = keptOf(sigs.grants)
	}
	if err := writeChange(ctx, file, kept); err != nil {
		return publication{}, err
	}
	p.keepGrants(paths, c.doc, sigs.grants)
	if signErr != nil {
		// A pair that a baseline helper signed can't be signed again, so it is kept even though a record failed after it, and
		// the rerun sends it and signs nothing new.
		return publication{}, fmt.Errorf("signing %s: %w, and the signed policy is kept in %s, which tlmaccess publish sends without the revocations that it would sign again, so those lapse", pl.name, signErr, file)
	}
	// The pair is kept before the other keys are asked, so that a key that does not sign leaves the device's signature, which a
	// signer that keeps a baseline can't give again, in the file. What the change still needs is counted after, over the
	// policy's signers that complete gave it.
	signers := []ssh.PublicKey{g.PublicKey()}
	policySigners := signers
	if pl.complete != nil {
		done, err := pl.complete(ctx, file, kept)
		if err != nil {
			return publication{}, err
		}
		doc, err := done.Doc()
		if err != nil {
			return publication{}, err
		}
		if policySigners, err = pl.classify(done, doc, g.PublicKey()); err != nil {
			return publication{}, err
		}
		req = done.Pair
	}
	if err := p.incomplete(pl, changes.ID(c.policy), c.doc, len(sigs.grants), signers, policySigners); err != nil {
		return publication{}, err
	}
	return publication{pair: req, grants: sigs.grants, records: kept.Records, hostKeys: sigs.hostKeys, declined: sigs.declined, stuck: c.stuck, keepsBaseline: g.KeepsBaseline, own: g.PublicKey(), approved: approvedByChange(c.carry)}, nil
}

// holdToCap is c held to the cap of a file that keeps a change, with the sentence that tells the owner what that does, or ""
// when c fits. The cap never blocks a change, so it takes the grants documents out of what is kept. It runs before the owner
// is shown how many keys the change needs, because the count of a change without its documents is the one that holds.
func (p Publisher) holdToCap(head policydoc.Doc, c compiled) (compiled, string) {
	if p.fits(c.keptSizes()...) == nil {
		return c, ""
	}
	c.overCap = true
	if changes.Need(head, c.doc, len(c.grants)) <= 1 {
		return c, grantsNotKept
	}
	stuck := unfollowed{}
	for _, server := range hostNames(c.doc) {
		stuck[server] = fmt.Sprintf(grantsTooLarge, server)
	}
	maps.Copy(stuck, c.stuck)
	c.grants, c.stuck = nil, stuck
	note := "The access rules of this policy need more of your admin keys than this device signs with, and are too large to keep until the others have signed them, so this change is made without them, and no server gets its access rules with it."
	if changes.Need(head, c.doc, 0) <= 1 {
		return c, note + " The policy is sent at once, so a removal in it does not reach its hosts: revoke for anything urgent."
	}
	return c, note + " The policy is kept on this device until the others have signed it."
}

const grantsNotKept = "The access rules of this policy are too large to keep, so only the policy is kept. If the upload fails, tlmaccess publish sends the policy again, and tlmaccess publish --republish sends the access rules after it."

const grantsNotKeptBeside = "The access rules of this policy are too large to keep beside every revocation offered below. If you keep them all, only the policy is kept, and if the upload fails, tlmaccess publish sends the policy again and tlmaccess publish --republish sends the access rules after it."

// ErrChangeWaits is a publish that kept a change and sent nothing, because the change needs more of the head's admin keys
// than this device signs with, or because another key signed the kept change. `tlmaccess publish` exits 4 for it.
var ErrChangeWaits = errors.New("the change waits for more of your admin keys, and nothing was sent")

func (p Publisher) fits(objects ...int) error {
	return changes.Fits(cmp.Or(p.maxChangeOverride, changes.MaxBytes), objects...)
}

func (c compiled) keptSizes() []int {
	sizes := []int{len(c.policy), len(c.keyList)}
	if c.overCap {
		return sizes
	}
	for _, g := range c.grants {
		sizes = append(sizes, len(g.Raw))
	}
	return sizes
}

func (p Publisher) waits(id string, doc policydoc.Doc, missing int, unsigned []string, then string) error {
	return p.keptFor(id, doc, fmt.Sprintf("needs %d more of your admin keys. Admin keys that have not signed it: %s", missing, strings.Join(unsigned, ", ")),
		"This release can't carry the change to another device to sign.", then)
}

// incomplete tells the owner what the change id waits for and returns the error that ends the publish when what signers
// signed of all of it, and policySigners of its policy, is not enough to send it ([plan.missing]). It is nil for a change
// that has every signature that it needs.
func (p Publisher) incomplete(pl plan, id string, doc policydoc.Doc, grants int, signers, policySigners []ssh.PublicKey) error {
	switch missing, unsigned, awaits := pl.missing(doc, grants, signers, policySigners); {
	case missing > 0:
		return p.waits(id, doc, missing, unsigned, pl.takeBack(doc))
	case awaits != "":
		return p.keptFor(id, doc, awaits, "No command adds that key's signature to a kept change yet, so the change waits for it here.", pl.takeBack(doc))
	}
	return nil
}

// takeBack is what the owner runs after tlmaccess change cancel when the change to doc carries a threshold that is not the
// head's, whether it raises or lowers it, because the threshold is saved apart from the change and outlives the cancel. It is
// "" for a change at the head's threshold.
func (pl plan) takeBack(doc policydoc.Doc) string {
	if pl.threshold == 0 || doc.AdminThreshold == pl.threshold {
		return ""
	}
	return fmt.Sprintf(", and then run tlmaccess key require %d to take back the change of the threshold, which every later publish carries until then", pl.threshold)
}

func (p Publisher) keptFor(id string, doc policydoc.Doc, why, next, then string) error {
	say(p.Admin.Out, "Change %s %s.\n", id, why)
	say(p.Admin.Out, "It is kept on this device and nothing was sent. It ends when another change is published first, or at its expiry, %s.\n", expiryOf(doc))
	say(p.Admin.Out, "%s To drop it, run tlmaccess change cancel %s%s.\n", next, id, then)
	return waitsError(id)
}

func (p Publisher) waitsFor(id string, doc policydoc.Doc) error {
	say(p.Admin.Out, "Change %s was signed by another of your admin keys, and nothing was sent. It waits for tlmaccess approve %s, which is not built yet. It ends when another change is published first, or at its expiry, %s. To drop it, run tlmaccess change cancel %s.\n",
		id, id, expiryOf(doc), id)
	return waitsError(id)
}

func waitsError(id string) error { return fmt.Errorf("%s: %w", id, ErrChangeWaits) }

func keptOf(grants []signedGrants) []changes.Grants {
	out := make([]changes.Grants, len(grants))
	for i, g := range grants {
		out[i] = changes.Grants{Server: g.server, Request: g.req}
	}
	return out
}

type inputs func(servers []string) (policy.Sources, map[string]policy.Head, error)

// compileFile reads policy.yaml once, compiles it, shows its findings, and refuses a file that is missing or has an error
// finding. The servers are asked before the compile, because a file that names servers needs the coordinator's keys to
// compile at all.
func (p Publisher) compileFile(paths localstate.Paths, in inputs) (policy.Compiled, error) {
	hidden, err := policy.LoadDismissals(paths.Owner)
	if err != nil {
		return policy.Compiled{}, err
	}
	data, err := policy.ReadFile(filepath.Join(paths.Owner, policy.FileName))
	if err != nil {
		return policy.Compiled{}, refuseFile(paths, err)
	}
	var servers []string
	if f, found := policy.Decode(data); len(found) == 0 {
		for h := range f.Hosts.All() {
			servers = append(servers, h.Name)
		}
	}
	src, heads, err := in(servers)
	if err != nil {
		return policy.Compiled{}, fmt.Errorf("nothing was signed, because %w", err)
	}
	out, found, err := policy.CompileData(data, src, heads, hidden)
	for _, f := range found {
		if !f.Dismissed {
			say(p.Admin.Out, "%s\n", f)
		}
	}
	if errors.Is(err, policy.ErrRefused) {
		return policy.Compiled{}, fmt.Errorf("nothing was signed, because %w. Fix them and run tlmaccess publish again", err)
	}
	return out, err
}

func refuseFile(paths localstate.Paths, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("there is no %s in %s. Make it with the line hosts: {}, which is a policy with no servers, and run tlmaccess publish again", policy.FileName, paths.Owner)
	}
	return err
}

var ErrNeedsTerminal = errors.New("this asks you to confirm it, which needs a terminal")

// needTerminal is the refusal of a command that has to ask the owner to confirm what it publishes but has no terminal. A
// caller that can know before it does anything that its publish will ask calls it first, so that it is refused before it
// has changed anything.
func (p Publisher) needTerminal(what, command string) error {
	if p.Admin.Terminal {
		return nil
	}
	return fmt.Errorf("%w: %s. Run %s in one", ErrNeedsTerminal, what, command)
}

// confirm prints what show writes to the questions stream and has the owner answer y, and without a terminal the question is
// the refusal of [Publisher.needTerminal]. When byHelper is set, the helper's window is the owner's confirmation, so the
// question is returned for the gate to put only if the helper answers `unknown command`. Nothing is signed before the owner
// has answered.
func (p Publisher) confirm(what string, byHelper bool, show func(io.Writer) error) (ask func() error, err error) {
	ask = p.askToSign
	if refused := p.needTerminal("publishing "+what, "tlmaccess publish"); refused != nil {
		if !byHelper {
			return nil, refused
		}
		ask = func() error { return refused }
	}
	if err := show(p.Admin.Err); err != nil {
		return nil, err
	}
	if byHelper {
		return ask, nil
	}
	return nil, ask()
}

func (p Publisher) askToSign() error {
	switch yes, err := p.Admin.Confirm(bufio.NewReader(p.Admin.In), "Sign and publish this?"); {
	case err != nil:
		return err
	case !yes:
		return errNotConfirmed
	}
	return nil
}

// errNotConfirmed is the owner's no to `tlmaccess`'s own question before a publish signs, after which nothing is signed. It is
// the 1 failure of a publish that [Approval.PublishAgent] reads as the owner's decision.
var errNotConfirmed = errors.New("not confirmed, so nothing was signed")

func say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }

// readyFirst is [Publisher.readyPlan] for the account's first publish. A kept pair goes first and nothing is asked before it,
// because a pair that the service refused must stay on record until the owner cancels it. A CA pin's root comes from 1
// handshake before the read key is opened, and a service that cannot be reached or whose chain the pin refuses ends the run
// before a key is opened.
func (p Publisher) readyFirst(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State) (pl plan, adopted bool, err error) {
	var root dial.VerifiedRoot
	if service.RootFromHandshake() {
		if root, err = dial.HandshakeRoot(ctx, service); err != nil {
			return plan{}, false, fmt.Errorf("nothing was signed or sent, and a pair kept from an earlier run is still kept, because the coordination service's root could not be read from its handshake: %w", err)
		}
	}
	readKey, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return plan{}, false, err
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	if _, kept := changes.Read(ctx, file); errors.Is(kept, fs.ErrNotExist) {
		if adopted, err = p.recordServedFirst(ctx, paths, service, s, readKey); err != nil || adopted {
			return plan{}, adopted, err
		}
	}
	pl, err = p.firstPlan(ctx, paths, s, file, root, readKey)
	return pl, false, err
}

// recordServedFirst records the version 1 that the coordination service holds as the head of a device that has recorded none
// and keeps no pair, and signs and sends nothing. It is false with a nil error only for a service that holds no version 1, and
// any other answer that is not an unexpired version 1 of this device's keys is an error that records nothing.
func (p Publisher) recordServedFirst(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, readKey *keys.ReadKey) (bool, error) {
	first, err := p.firstOnService(ctx, paths, service, *s, readKey.Read)
	switch {
	case err != nil:
		return false, err
	case coordinator.Unauthenticated(first.callErr):
		return false, coordinator.RefusedReadToken("the read of version 1", anchorAdvice(*s)+". Nothing was signed", first.callErr)
	case first.unlearned != nil:
		return false, errors.New(first.unlearned.Reason)
	case first.entry == nil:
		return false, nil
	}
	if err := p.record(ctx, paths, s, "", first.head.Doc(), first.entry, plan{name: nameFirst}); err != nil {
		return false, err
	}
	say(p.Admin.Out, "The coordination service already holds version 1 of your policy (%s), which this device had not recorded. It is recorded as the head, and nothing was signed or sent. Run tlmaccess publish again to publish a change of policy.yaml.\n", first.head.Hash())
	for _, notice := range keys.FirstPublishNotices(*s) {
		say(p.Admin.Out, "%s\n", notice)
	}
	return true, nil
}

// firstPlan is the plan of the account's first policy: policy.yaml as it compiles with no server, and the pair in the 1
// approval of `sign-first-publish`. On a device whose seal key is its signer's, the signer's answer is recorded in s, the
// caller's state and no copy, and in state.json before anything is shown or signed ([keys.Admin.EnsureSealKey]).
func (p Publisher) firstPlan(ctx context.Context, paths localstate.Paths, s *keys.State, file string, root dial.VerifiedRoot, readKey *keys.ReadKey) (plan, error) {
	signers, err := s.KeyListSigners()
	if err != nil {
		return plan{}, err
	}
	return plan{
		name: nameFirst,
		compile: func() (compiled, error) {
			if s.SealKeyBySigner() {
				_, err := p.Admin.EnsureSealKey(ctx, paths.Owner, s, nil)
				if err := keys.Saved(p.Admin.Err, err); err != nil {
					return compiled{}, fmt.Errorf("nothing was signed, because %w", err)
				}
			}
			return p.compileFirst(paths, *s, root)
		},
		sign:    signFirst,
		trusted: signers,
		complete: func(ctx context.Context, at string, kept changes.Change) (changes.Change, error) {
			return p.completeFirst(ctx, at, *s, signers, kept)
		},
		check:        func(_ context.Context, kept changes.Change) error { return p.checkSavedFirst(kept.Pair, *s, root) },
		missing:      func(policydoc.Doc, int, []ssh.PublicKey, []ssh.PublicKey) (int, []string, string) { return 0, nil, "" },
		resign:       firstResign,
		invalidWay:   replacedKeysAdvice(*s),
		call:         readKey.Call,
		tokenRefused: firstTokenRefused(*s, file),
	}, nil
}

// firstResign is the way to a new first pair when the saved pair id can't be sent or waits for a recovery key that is gone for
// good. The pair is dropped and the signer app forgets the refused version, because its baseline refuses version 1 a second
// time.
func firstResign(id string) string {
	return "A signer app that keeps a baseline refuses to sign version 1 a second time. Ask it to forget the refused version 1 with its forget-first-publish command, or make a new device key if it has none. Then run tlmaccess change cancel " + id + " to drop the saved pair, and run tlmaccess publish again to sign a new first policy"
}

func firstTokenRefused(s keys.State, file string) string {
	return fmt.Sprintf("%s. The signed pair is kept in %s", anchorAdvice(s), file)
}

// anchorAdvice is what the owner does when the coordinator refuses a token of this device's read key before any policy is
// published: the anchor lacks this device's read key, and the flags that make a tenant whose anchor names it are given here
// ([tenantAgain]).
func anchorAdvice(s keys.State) string {
	return "The coordinator refused this device's read key, so the tenant's anchor must name it. " + tenantAgain(s)
}

// replacedKeysAdvice is the way on when the coordinator refuses the first policy on a device that replaced its recovery keys
// before it had an account, which only a new tenant mends. The pair is cancelled first, because `init owner --drop-account`
// refuses while a pair is kept, and the signer app forgets the refused version 1 before the new tenant's first publish. It is
// nil for a device that replaced none.
func replacedKeysAdvice(s keys.State) func(id string) string {
	if !s.RecoveryReplaced {
		return nil
	}
	return func(id string) string {
		return "The tenant's anchor may name the recovery keys from before this device replaced them, and a coordinator refuses a first policy that lacks a recovery key of its anchor. " +
			"To use a new tenant, run tlmaccess change cancel " + id + " to drop the saved pair, and ask a signer app that keeps a baseline to forget the refused version 1 with its forget-first-publish command. " +
			"Then run tlmaccess init owner with --drop-account to drop the old tenant's account. " + tenantAgain(s) + ". Then import the token of that tenant"
	}
}

// tenantAgain is the owner's request to the operator for a tenant whose anchor names this device's keys, with the flags from
// [keys.AnchorFlags]. A state whose anchor that builder refuses gets its error in their place, which names the next step.
func tenantAgain(s keys.State) string {
	flags, err := keys.AnchorFlags(s)
	if err != nil {
		flags = "(none can be made: " + err.Error() + ")"
	}
	return "Ask your operator to run tlmaccess-coordinator tenant create again with these flags: " + flags
}

// checkSavedFirst holds a pair that an earlier run saved to s to being the first policy that s makes ([policy.CheckFirst])
// and not expired. root is this run's and the pair's root is never read back out of it, so a pair signed with another root is
// not current.
func (p Publisher) checkSavedFirst(req *ownerv1.PublishPolicyRequest, s keys.State, root dial.VerifiedRoot) error {
	object := req.GetPolicy().GetObject()
	draft, err := policydoc.ParseDraft(object)
	if err != nil {
		return err
	}
	doc, now := draft.DraftDoc(), p.Admin.Now()
	// FirstSources sets the expiry from its life, and CheckFirst leaves the expiry out, which is checked here.
	if err := policy.CheckFirst(doc, object, policy.FirstSources(s, root, now, 0)); err != nil {
		return err
	}
	if doc.Expires <= now.Unix() {
		return fmt.Errorf("it expired at %s", time.Unix(doc.Expires, 0).UTC().Format(time.RFC3339))
	}
	return nil
}

// signFirst has the gate sign the first policy and its key list under 1 approval and opens no other key, so that the owner
// approves the first policy before a recovery key is asked for a passphrase. The keys that sign the key list after it
// ([Publisher.completeFirst]) then have the device's signature in the kept pair, which a signer app that keeps a baseline could
// not give a second time.
func signFirst(g *gate.Gate, c compiled) (signatures, error) {
	policySig, keyListSig, err := g.SignFirstPublish(c.policy, c.keyList)
	return signatures{policy: policySig, keyList: keyListSig}, err
}

// compileFirst reads policy.yaml with the owner state's sources alone ([policy.FirstSources]), refuses it if it has errors or
// names a server, and shows the policy and its key list in full. An exec helper that has the batch shows the pair in its own
// window before any recovery key signs, so no question is put here. With any other signer the owner is asked here, or the run is
// refused for want of a terminal, before any key opens.
func (p Publisher) compileFirst(paths localstate.Paths, s keys.State, root dial.VerifiedRoot) (compiled, error) {
	sources := policy.FirstSources(s, root, p.Admin.Now(), p.Life)
	out, err := p.compileFile(paths, func([]string) (policy.Sources, map[string]policy.Head, error) { return sources, nil, nil })
	if err != nil {
		return compiled{}, err
	}
	if err := policy.CheckFirst(out.Doc, out.Raw, sources); err != nil {
		return compiled{}, fmt.Errorf("nothing was signed, because %w", err)
	}
	keyList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(out.Doc, policydoc.Hash(out.Raw)))
	if err != nil {
		return compiled{}, err
	}
	ask, err := p.confirm(nameFirst, s.HelperSignsAlone(), func(w io.Writer) error { return showFirst(w, out.Raw, keyList) })
	return compiled{policy: out.Raw, keyList: keyList, ask: ask}, err
}

func showFirst(w io.Writer, policyJSON, keyListJSON []byte) error {
	for _, d := range []struct {
		title string
		doc   []byte
	}{{"policy", policyJSON}, {"key list", keyListJSON}} {
		var shown bytes.Buffer
		if err := json.Indent(&shown, d.doc, "", "  "); err != nil {
			return err
		}
		say(w, "The first %s:\n%s\n", d.title, shown.String())
	}
	return nil
}
