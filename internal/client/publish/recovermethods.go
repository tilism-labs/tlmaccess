package publish

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/gate"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// MethodRemover builds and sends the removal of 1 sign-in method that ListSignInMethods listed. cmd/tlmaccess wires
// signin.BuildRemove and signin.Apply into the [Publisher], because package signin imports this one.
type MethodRemover interface {
	BuildRemove(m *ownerv1.SignInMethod, aud string, now time.Time) (readauth.MethodChange, error)
	Apply(ctx context.Context, s MethodSender, doc, sig []byte) error
}

type MethodSender interface {
	Account() keys.Account
	Call(aud, proc string, body []byte) (string, error)
}

// Ends of the drops of sign-in methods: none repeats a value of what the coordination service listed, and none holds a
// signature or a document.
var (
	// errRecoverMethodsUnlisted is a list of the sign-in methods that could not be read, which is never a list with nothing to
	// drop, because a recovery is done only once every pick is gone from it.
	errRecoverMethodsUnlisted = errors.New("the coordination service didn't list your account's sign-in methods, so no method was removed and the recovery is not finished. Run the same command again")
	// errRecoverMethodNotRemoved is a removal that [MethodRemover.Apply] didn't end with an apply, or 1 that the list still holds
	// after the service applied it. The recorded choice and removal stay, so the rerun goes on from them.
	errRecoverMethodNotRemoved = errors.New("the coordination service didn't remove a sign-in method that you chose to drop, so the recovery is not finished")
	errRecoverNoRemover        = errors.New("this Tilism Access can't remove sign-in methods, so nothing was signed and the recovery is not finished")
	// errRecoverRemovalSigner is a removal whose signature doesn't verify under the recovery key, which alone signs one.
	errRecoverRemovalSigner = errors.New("the removal of a sign-in method was not signed by this recovery's recovery key, so it was not sent and the recovery is not finished")
)

// errRecoverMethodNotListed is a --drop-method that names no method that the coordination service lists, which exits 2
// before anything is signed, because a removal is built from the listed method alone.
var errRecoverMethodNotListed = machine.Usage("a --drop-method names no sign-in method that the coordination service lists on your account, so nothing was signed. Run the command with no --drop-method to see the list")

// errRecoverMethodChanged is a pick that the coordination service lists with other attributes than the owner was shown, because
// the recovery key signs only a removal of what the owner saw. The terminal's run ends with it at exit 2 after the choice is
// let go, so the rerun shows the list again.
var errRecoverMethodChanged = machine.Usage("the coordination service lists a sign-in method that you chose to drop with other details than you were shown, so nothing more was signed and the recovery is not finished. Run the same command again to see the sign-in methods and choose again")

const appRecoverWaitMethods = "sign-in-methods"

// Every attribute shown is the coordination service's word, and a removal that the recovery signs starts with no device
// of the account.
const (
	methodVerified = "The coordination service says the provider verified this."
	methodStarted  = "This recovery started this removal."
	methodKept     = "A removal with the recovery key can't hold this method, so it is kept."
)

type methodChooser interface {
	// chooseMethods is the methods of listed that the owner picks to drop, each as the owner was shown it ([shownOf]). A nil
	// answer keeps every method.
	chooseMethods(ctx context.Context, s keys.State, listed []*ownerv1.SignInMethod) ([]keys.ShownMethod, error)
	// holdRecorded refuses a run whose own answer names another choice than recorded, which no run changes.
	holdRecorded(recorded keys.RecordedMethods) error
	// changedPick ends a run whose recorded choice the list contradicts, after the choice was let go and nothing more
	// signed. It is never nil, because the run ends and the owner chooses again on the next.
	changedPick(s keys.State, listed []*ownerv1.SignInMethod) error
}

type methodDrops struct {
	paths    localstate.Paths
	service  *svc.Service
	acct     keys.Account
	tokens   *keys.ReadKey
	recovery ssh.PublicKey
	gate     func(context.Context) (*gate.Gate, error)
	chooser  methodChooser
}

type methodSender struct {
	acct keys.Account
	*keys.ReadKey
}

func (s methodSender) Account() keys.Account { return s.acct }

// dropMethods removes the sign-in methods that the owner picks, 1 at a time, and returns nil only when the list holds no pick. A pick that this run removed and the list still holds is
// [errRecoverMethodNotRemoved], so a service that never drops one can't keep the run going. The caller holds the owner lock, and s is the state that it holds.
func (p Publisher) dropMethods(ctx context.Context, d methodDrops, s *keys.State) error {
	listed, err := d.list(ctx)
	if err != nil {
		return err
	}
	picks, err := p.recordChoice(ctx, d, s, listed)
	if err != nil {
		return err
	}
	removed := map[string]bool{}
	for {
		pick, err := nextPick(listed, picks)
		switch {
		case errors.Is(err, errRecoverMethodChanged):
			return p.letGoChangedChoice(d, s, listed)
		case err != nil:
			return err
		case pick == nil:
			return nil
		case removed[pick.ID]:
			return fmt.Errorf("%w: the coordination service still lists the %s it took the removal of", errRecoverMethodNotRemoved, methodName(*pick))
		}
		if err := p.removeMethod(ctx, d, s, *pick); err != nil {
			return err
		}
		removed[pick.ID] = true
		if listed, err = d.list(ctx); err != nil {
			return err
		}
	}
}

// recordChoice is step 2 of the drops, and returns the picks of the recorded choice: while the record of s holds no choice,
// it records the chooser's picks among listed, and otherwise the run's own answer is held to the recorded choice.
func (p Publisher) recordChoice(ctx context.Context, d methodDrops, s *keys.State, listed []*ownerv1.SignInMethod) ([]keys.ShownMethod, error) {
	if recorded := s.RecordedMethods(); recorded != nil {
		return recorded.Picks, d.chooser.holdRecorded(*recorded)
	}
	picks, err := d.chooser.chooseMethods(ctx, *s, listed)
	if err != nil {
		return nil, err
	}
	if err := s.RecordMethods(picks); err != nil {
		return nil, err
	}
	return picks, keys.Saved(p.Admin.Err, keys.Save(d.paths.Owner, *s))
}

// letGoChangedChoice lets go of the recorded choice and its removal, saves that, and ends the run as the chooser's form ends it.
// Keeping the choice would end every rerun here again, and the old --confirm-methods hash covers other attributes, so nothing is
// signed until the owner agrees to the new hash.
func (p Publisher) letGoChangedChoice(d methodDrops, s *keys.State, listed []*ownerv1.SignInMethod) error {
	s.LetGoMethods()
	if err := keys.Saved(p.Admin.Err, keys.Save(d.paths.Owner, *s)); err != nil {
		return err
	}
	return d.chooser.changedPick(*s, listed)
}

func (d methodDrops) audience() (string, error) { return readauth.Audience(d.acct.Tenant, d.service) }

// list is the account's sign-in methods as the coordination service lists them. A read that fails is
// [errRecoverMethodsUnlisted].
func (d methodDrops) list(ctx context.Context) ([]*ownerv1.SignInMethod, error) {
	resp, err := coordinator.ListSignInMethods(ctx, d.service, d.acct.Tenant, d.tokens.Read)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRecoverMethodsUnlisted, err)
	}
	return resp.GetMethods(), nil
}

// nextPick is the first pick, in the order of listed, that listed still holds, and nil when it holds none. listed decides
// only which picks are left and never what a removal holds: a held pick with any attribute other than the owner was shown
// is [errRecoverMethodChanged].
func nextPick(listed []*ownerv1.SignInMethod, picks []keys.ShownMethod) (*keys.ShownMethod, error) {
	var next *keys.ShownMethod
	for _, m := range listed {
		i := slices.IndexFunc(picks, func(p keys.ShownMethod) bool { return p.ID == m.GetId() })
		switch {
		case i < 0:
			continue
		case shownOf(m) != picks[i]:
			return nil, errRecoverMethodChanged
		case next == nil:
			next = &picks[i]
		}
	}
	return next, nil
}

func shownOf(m *ownerv1.SignInMethod) keys.ShownMethod {
	return keys.ShownMethod{
		ID: m.GetId(), Kind: m.GetKind(), Email: m.GetEmail(), Login: m.GetLogin(), PasskeyLabel: m.GetPasskeyLabel(),
		Subject: m.GetSubject(), Credential: m.GetCredential(), KeyHash: m.GetKeyHash(),
	}
}

// listedFrom is the listed method that a removal of pick is built from, which holds pick's own attributes and nothing that a
// later list gives.
func listedFrom(pick keys.ShownMethod) *ownerv1.SignInMethod {
	return &ownerv1.SignInMethod{
		Id: pick.ID, Kind: pick.Kind, Email: optional(pick.Email), Login: optional(pick.Login), PasskeyLabel: optional(pick.PasskeyLabel),
		Subject: optional(pick.Subject), Credential: optional(pick.Credential), KeyHash: optional(pick.KeyHash),
	}
}

func optional(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

// removeMethod sends the removal that the record keeps for pick while its `exp` is ahead, or a new one
// ([Publisher.signRemoval]), by [MethodRemover.Apply], taking its verdict as given. A removal that didn't apply is
// [errRecoverMethodNotRemoved] with the method named, and the record keeps it.
func (p Publisher) removeMethod(ctx context.Context, d methodDrops, s *keys.State, pick keys.ShownMethod) error {
	remover, err := p.remover()
	if err != nil {
		return err
	}
	r, err := p.signedRemoval(ctx, d, s, pick)
	if err != nil {
		return err
	}
	if err := remover.Apply(ctx, methodSender{acct: d.acct, ReadKey: d.tokens}, r.Doc, r.Sig); err != nil {
		return fmt.Errorf("%w: the %s: %w", errRecoverMethodNotRemoved, methodName(pick), err)
	}
	return nil
}

func (p Publisher) remover() (MethodRemover, error) {
	if p.Methods == nil {
		return nil, errRecoverNoRemover
	}
	return p.Methods, nil
}

func (p Publisher) buildRemoval(m *ownerv1.SignInMethod, aud string) (readauth.MethodChange, error) {
	remover, err := p.remover()
	if err != nil {
		return readauth.MethodChange{}, err
	}
	return remover.BuildRemove(m, aud, p.Admin.Now())
}

// signedRemoval is the removal of pick that the record of s keeps while its `exp` is ahead of this device's clock, sent
// again as it is once it verifies under the recovery key ([verifyRemoval]), so that no change ID is signed twice. Any other
// is replaced by a new removal built from pick alone, which the record keeps before it is sent.
func (p Publisher) signedRemoval(ctx context.Context, d methodDrops, s *keys.State, pick keys.ShownMethod) (keys.RecordedRemoval, error) {
	if held := s.RecordedMethods(); held != nil && held.Removal != nil && held.Removal.Method == pick.ID {
		r := *held.Removal
		if c, err := readauth.ParseMethodChange(r.Doc); err == nil && p.Admin.Now().Unix() < c.Exp {
			return r, verifyRemoval(d.recovery, r.Doc, r.Sig)
		}
	}
	aud, err := d.audience()
	if err != nil {
		return keys.RecordedRemoval{}, err
	}
	c, err := p.buildRemoval(listedFrom(pick), aud)
	if err != nil {
		return keys.RecordedRemoval{}, err
	}
	g, err := d.gate(ctx)
	if err != nil {
		return keys.RecordedRemoval{}, err
	}
	doc, sig, err := signRemoval(g, d.recovery, c)
	if err != nil {
		return keys.RecordedRemoval{}, err
	}
	r := keys.RecordedRemoval{Method: pick.ID, Doc: doc, Sig: sig}
	if err := s.RecordRemoval(r); err != nil {
		return keys.RecordedRemoval{}, err
	}
	return r, keys.Saved(p.Admin.Err, keys.Save(d.paths.Owner, *s))
}

// signRemoval signs c's document by the signer behind g and verifies it under recovery, the recovery key, before it is
// returned, so a signature of any other key is [errRecoverRemovalSigner] and is never kept or sent.
func signRemoval(g *gate.Gate, recovery ssh.PublicKey, c readauth.MethodChange) (doc, sig []byte, err error) {
	if doc, err = c.Encode(); err != nil {
		return nil, nil, err
	}
	if err := g.Register(readauth.SignInMethodNamespace, doc); err != nil {
		return nil, nil, err
	}
	if sig, err = sshsig.Sign(g, readauth.SignInMethodNamespace, doc); err != nil {
		return nil, nil, err
	}
	if err := verifyRemoval(recovery, doc, sig); err != nil {
		return nil, nil, err
	}
	return doc, sig, nil
}

// verifyRemoval holds doc and sig to the recovery key recovery in [readauth.SignInMethodNamespace], before either is kept
// or sent, and is [errRecoverRemovalSigner] when they don't verify.
func verifyRemoval(recovery ssh.PublicKey, doc, sig []byte) error {
	if _, err := sshsig.Verify([]ssh.PublicKey{recovery}, readauth.SignInMethodNamespace, doc, sig); err != nil {
		return fmt.Errorf("%w: %w", errRecoverRemovalSigner, err)
	}
	return nil
}

func methodName(m keys.ShownMethod) string {
	return "sign-in method " + m.ID + " (" + m.Kind + ")"
}

type recoverAppMethod struct {
	keys.ShownMethod
	Dropped bool `json:"dropped"`
}

func methodDocsOf(listed []*ownerv1.SignInMethod, drop []string) []recoverAppMethod {
	out := make([]recoverAppMethod, 0, len(listed))
	for _, m := range listed {
		out = append(out, recoverAppMethod{ShownMethod: shownOf(m), Dropped: slices.Contains(drop, m.GetId())})
	}
	return out
}

// methodsHash is `confirm_methods`: `sha256:` and the lower-case hex SHA-256 of the JSON of the dropped methods of shown, so
// a --confirm-methods agrees only to the methods that the owner saw. HTML escaping is off, because with it on `&`, `<` and
// `>` would be written as `&`, `<` and `>`.
func methodsHash(shown []recoverAppMethod) (string, error) {
	picked := slices.DeleteFunc(slices.Clone(shown), func(m recoverAppMethod) bool { return !m.Dropped })
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(picked); err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// chooseMethods is the app's answer from the run's flags. The picks are taken only when --confirm-methods is the hash of the
// picked methods as the list gives them now ([methodsHash]), and otherwise the run ends at the wait again with that hash,
// signing nothing.
func (f appFront) chooseMethods(_ context.Context, s keys.State, listed []*ownerv1.SignInMethod) ([]keys.ShownMethod, error) {
	drop := f.answer.DropMethods
	switch {
	case f.answer.KeepMethods:
		return nil, nil
	case len(drop) == 0 && len(listed) == 0:
		return nil, nil
	case len(drop) == 0:
		return nil, f.waitForMethods(s, methodDocsOf(listed, nil), nil)
	}
	for _, id := range drop {
		if !slices.ContainsFunc(listed, func(m *ownerv1.SignInMethod) bool { return m.GetId() == id }) {
			return nil, errRecoverMethodNotListed
		}
	}
	shown := methodDocsOf(listed, drop)
	hash, err := methodsHash(shown)
	if err != nil {
		return nil, err
	}
	if f.answer.ConfirmMethods != hash {
		return nil, f.waitForMethods(s, shown, &hash)
	}
	var picks []keys.ShownMethod
	for _, m := range shown {
		if m.Dropped {
			picks = append(picks, m.ShownMethod)
		}
	}
	return picks, nil
}

// holdRecorded refuses, before anything is signed, a run whose --drop-method or --keep-methods names another set of
// methods than the recorded choice, because some of its removals may have been applied and a new choice can't undo them.
func (f appFront) holdRecorded(recorded keys.RecordedMethods) error {
	if !f.answer.KeepMethods && len(f.answer.DropMethods) == 0 {
		return nil
	}
	ids := recorded.IDs()
	if slices.Equal(slices.Sorted(slices.Values(f.answer.DropMethods)), slices.Sorted(slices.Values(ids))) {
		return nil
	}
	chose := "to keep every sign-in method"
	if len(ids) > 0 {
		chose = "to drop the sign-in methods " + strings.Join(ids, ", ")
	}
	return machine.Usage("a --drop-method or --keep-methods names other sign-in methods than an earlier run of this recovery chose, and a recorded choice is not changed, because some of its removals may have been applied, so nothing was signed. That run chose " + chose + ". Run the command again with its flags, or with neither flag")
}

// changedPick ends the run at the `sign-in-methods` wait over listed, with no method dropped and no `confirm_methods`, so the
// app shows the list again and asks anew.
func (f appFront) changedPick(s keys.State, listed []*ownerv1.SignInMethod) error {
	return f.waitForMethods(s, methodDocsOf(listed, nil), nil)
}

func (f appFront) waitForMethods(s keys.State, shown []recoverAppMethod, hash *string) error {
	wait := appRecoverDocOf(f.app, f.acct, s)
	wait.Methods, wait.ConfirmMethods, wait.WaitingFor = shown, hash, []string{appRecoverWaitMethods}
	if err := writeRecoverAppDoc(f.out, wait); err != nil {
		return err
	}
	return machine.ErrSetupWaiting
}

func (p Publisher) appMethodDrops(run appRecoverRun, s keys.State, chooser methodChooser) (methodDrops, error) {
	service, err := s.Service()
	if err != nil {
		return methodDrops{}, err
	}
	return methodDrops{
		paths: run.paths, service: service, acct: run.acct, tokens: run.tokens, recovery: run.backup, chooser: chooser,
		gate: func(ctx context.Context) (*gate.Gate, error) { return p.Admin.AppRecoveryGate(ctx, run.key) },
	}, nil
}

// terminalMethods is the terminal's chooser: it asks of each listed method whether to drop it, with no as the default, because
// a recovery after a lost device is not always a theft. A method that build refuses is shown and kept with no question,
// because no removal can drop it.
type terminalMethods struct {
	a     keys.Admin
	in    *bufio.Reader
	build func(*ownerv1.SignInMethod) (readauth.MethodChange, error)
}

func (t terminalMethods) chooseMethods(_ context.Context, _ keys.State, listed []*ownerv1.SignInMethod) ([]keys.ShownMethod, error) {
	if len(listed) == 0 {
		return nil, nil
	}
	say(t.a.Err, "The coordination service lists %d sign-in methods on your account. What it shows of each is its word, and each method that you drop is removed with your recovery key, which ends its sessions.\n", len(listed))
	var picks []keys.ShownMethod
	for _, m := range listed {
		c, err := t.build(m)
		if errors.Is(err, errRecoverNoRemover) {
			return nil, err
		}
		if err != nil {
			say(t.a.Err, "%s", methodScreen(screenedListing(m), methodKept))
			continue
		}
		say(t.a.Err, "%s", methodScreen(screenedRemoval(c, m.GetPasskeyLabel()), methodVerified, methodStarted))
		yes, err := t.a.Confirm(t.in, "Drop this sign-in method?")
		if err != nil {
			return nil, err
		}
		if yes {
			picks = append(picks, shownOf(m))
		}
	}
	return picks, nil
}

func (terminalMethods) holdRecorded(keys.RecordedMethods) error { return nil }

// changedPick ends the terminal's run at exit 2 with [errRecoverMethodChanged], whose line says to run the command again.
func (terminalMethods) changedPick(keys.State, []*ownerv1.SignInMethod) error {
	return errRecoverMethodChanged
}

type screenedMethod struct{ Kind, Subject, Credential, KeyHash, Email, Login, Label string }

// screenedRemoval is what the screen shows of c, the removal as the recovery key would sign it, with label. c is shown and
// not the listed method, because a removal drops what its grammar refuses, such as an email outside [readauth.MethodEmail].
func screenedRemoval(c readauth.MethodChange, label string) screenedMethod {
	return screenedMethod{Kind: c.Provider, Subject: c.Subject, Credential: c.Credential, KeyHash: c.KeyHash, Email: c.Email, Login: c.Login, Label: label}
}

func screenedListing(m *ownerv1.SignInMethod) screenedMethod {
	return screenedMethod{
		Kind: m.GetKind(), Subject: m.GetSubject(), Credential: m.GetCredential(), KeyHash: m.GetKeyHash(), Email: m.GetEmail(),
		Login: m.GetLogin(), Label: m.GetPasskeyLabel(),
	}
}

// methodScreen is what the terminal shows of a method before it asks. Each value is the coordination service's word, so it
// is Go-quoted, and a value that holds a newline can't draw a line of its own.
func methodScreen(m screenedMethod, closing ...string) string {
	var b strings.Builder
	b.WriteString("  Sign-in method: " + methodKindName(m.Kind) + "\n")
	for _, a := range []struct{ name, value string }{
		{"Subject", m.Subject}, {"Credential ID", m.Credential}, {"Key hash", m.KeyHash}, {"Email", m.Email},
		{"GitHub login", m.Login}, {"Passkey label", m.Label},
	} {
		if a.value != "" {
			b.WriteString("    " + a.name + ": " + strconv.Quote(a.value) + "\n")
		}
	}
	for _, line := range closing {
		b.WriteString("    " + line + "\n")
	}
	return b.String()
}

// methodKindName is a method's kind in prose, and the Go-quoted kind for one that this client doesn't know, which is the
// service's word and may hold a newline.
func methodKindName(kind string) string {
	switch kind {
	case names.MethodApple:
		return "Apple"
	case names.MethodGitHub:
		return "GitHub"
	case names.MethodGoogle:
		return "Google"
	case names.MethodPasskey:
		return "passkey"
	}
	return strconv.Quote(kind)
}

// terminalDropMethods drops sign-in methods after the recovery's publish put this device's read key in the head, whose tokens
// read the methods and carry the removals. The recovery key is asked for once for each removal.
func (p Publisher) terminalDropMethods(ctx context.Context, paths localstate.Paths, s *keys.State, recoveryKey keys.Key) error {
	acct, err := keys.StoredAccount(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
	if err != nil {
		return err
	}
	service, err := s.Service()
	if err != nil {
		return err
	}
	recovery, err := names.KeyLine(recoveryKey.Pub)
	if err != nil {
		return err
	}
	tokens, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return err
	}
	opened := *s
	d := methodDrops{
		paths: paths, service: service, acct: acct, tokens: tokens, recovery: recovery,
		gate: func(ctx context.Context) (*gate.Gate, error) { return p.Admin.SigningGate(ctx, opened) },
	}
	aud, err := d.audience()
	if err != nil {
		return err
	}
	d.chooser = terminalMethods{
		a: p.Admin, in: bufio.NewReader(p.Admin.In),
		build: func(m *ownerv1.SignInMethod) (readauth.MethodChange, error) { return p.buildRemoval(m, aud) },
	}
	return p.dropMethods(ctx, d, s)
}
