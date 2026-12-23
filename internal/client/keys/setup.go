package keys

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/gate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/client/secretstore"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

func (a Admin) errNoTerminal() error {
	return fmt.Errorf("making a key needs a terminal, to ask which key to use and to take your touch. Run %s in one", a.command)
}

func (a Admin) noAnswer(err error) error {
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("no answer was given. Run %s again", a.command)
	}
	return err
}

const keyQuestion = "How will this device hold your owner key?\n" +
	"  1  Security key  a FIDO key that you touch each time it signs\n" +
	"  2  Signer app    the Mac app's signer, or another signer command\n" +
	"  3  Key file      a private key file on this machine, under a passphrase that you type each time it signs, for a device with neither\n"

const keysDir = "keys"

// OwnerSetup is the owner part of `tlmaccess init`: the key step makes the device's first admin key and its read key, and the recovery step makes the 2
// recovery keys ([recoveryLabels]). A key enters state.json only after a key check verified it, and the caller holds the mode lock. A stopped recovery is
// refused with [errRecoveryUnfinished], and a call into the app that is not one of its sign-up forms with [errCallSetup].
func (a Admin) OwnerSetup(ctx context.Context, in machine.SetupInput) error {
	a.command = "tlmaccess init owner"
	if in.Owner.App && !signer.InProcess(ctx) {
		return errAppKeysOutsideCall
	}
	// The drop runs over a done owner and writes the mode file only after state.json, so it goes before the mark of every
	// other route.
	if in.DropAccount {
		return a.dropAccount(ctx, in)
	}
	if in.SignUp != nil && in.SignUp.Form != "" {
		return a.signUpForm(ctx, in)
	}
	input := bufio.NewReader(a.In)
	tok, given, err := a.readAccount(input, in.Token, in.TokenStdin, in.Confirmed)
	if err != nil {
		return err
	}
	var service *svc.Service
	if in.SignUp != nil {
		if service, err = a.confirmSignUp(input, *in.SignUp); err != nil {
			return err
		}
	}
	if err := machine.SetState(in.Paths.Mode, machine.Owner, machine.Started); err != nil {
		return err
	}
	lock, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	s, err := Load(in.Paths.Owner)
	if err != nil {
		return err
	}
	// Every route refuses a recovery that stopped part way with the same advice, before the key steps' own refusal of a
	// published state, which would send the owner away from the recovery.
	if s.Published && !s.ownFirstHead() {
		return errRecoveryUnfinished
	}
	switch {
	case in.Owner.App:
		return errCallSetup
	case in.Owner.ReplaceRecoveryKeys:
		return a.replaceRecoveryKeys(ctx, in, s)
	case in.Owner.SignerCmd != "":
		return a.deviceKeyStep(ctx, in, s)
	case in.Confirmed.Given():
		return a.importAccount(ctx, in, s, tok, input)
	}
	if given && s.changesConsole(tok) {
		return errConsoleSet
	}
	if service != nil {
		if err := s.refusesSignUp(service, in.SignUp.Console); err != nil {
			return err
		}
	}
	if s.waitsFor(waitBackup) {
		if err := a.completeKeys(ctx, input, in.Paths.Owner, s); err != nil {
			return err
		}
	}
	switch {
	case given:
		if err := recordAccount(in.Paths.Owner, tok); err != nil {
			return err
		}
	case service != nil && s.waitsFor(waitAccount):
		if err := a.signUp(ctx, in, input, service); err != nil {
			return err
		}
	case in.Local && s.waitsFor(waitAccount):
		if err := recordLocalAccount(in.Paths.Owner); err != nil {
			return err
		}
	case s.waitsFor(waitAccount):
		return a.waitForToken(in.Paths.Owner)
	}
	// An account that is recorded and a setup that is not done is a run that stopped between the 2, so it finishes here
	// and does not wait for a token that it already has.
	if err := machine.SetState(in.Paths.Mode, machine.Owner, machine.Done); err != nil {
		return err
	}
	return a.offerInclude(ctx, in, input)
}

// errRecoveryUnfinished refuses a published state whose setup is not done, which a recovery that stopped part way leaves. Only
// `tlmaccess init --recover` finishes it, because the rest of a recovery revokes the lost device and publishes this device's read
// key.
var errRecoveryUnfinished = errors.New("a recovery of this account stopped part way on this device, and init owner does not finish one. Run " +
	recoverCommand + " again with the same flags")

// ownFirstHead reports whether the head of s is version 1 as this device's own owner setup published it. A recovery fails it in
// each of its windows, so a stopped recovery stays started until `init --recover` finishes it.
func (s State) ownFirstHead() bool {
	return s.Head != nil && s.Head.Version == 1 && !s.ReadKeyStaged && len(s.RecoveryLost) == 0
}

// offerInclude offers to put tlmaccess's Include line at the top of ~/.ssh/config once an owner setup is done. It makes no
// offer with --json, because stdout then holds the app's document, and the setup stays done whatever the offer does.
func (a Admin) offerInclude(ctx context.Context, in machine.SetupInput, input *bufio.Reader) error {
	if in.JSON || a.SSHHome == nil {
		return nil
	}
	home, err := a.SSHHome()
	if err == nil {
		_, err = sshconfig.Offer(ctx, sshconfig.OfferInput{
			Home: home, EnvHome: a.Getenv("HOME"), State: in.Paths.Owner, Uid: os.Geteuid(), Terminal: a.Terminal, Out: a.Out,
			Ask: func(question string) (bool, error) { return a.Confirm(input, question) },
		})
	}
	if err != nil {
		return fmt.Errorf("your owner setup is done, but Tilism Access could not offer its Include line for ~/.ssh/config: %w", err)
	}
	return nil
}

// waitForToken ends a setup that was given no token and prints the flags that the operator makes the account from. The
// mode stays started, so that the run with the token resumes from the keys saved here.
func (a Admin) waitForToken(dir string) error {
	s, err := Load(dir)
	if err != nil {
		return err
	}
	flags, err := AnchorFlags(s)
	if err != nil {
		return err
	}
	a.say(a.Out, "Your keys are ready. To make your account, give your operator these flags for tlmaccess-coordinator tenant create:\n%s\n"+
		"The operator sends back an account token. Then run: tlmaccess init owner --token-file FILE\n", flags)
	return machine.ErrSetupWaiting
}

var errNoDeviceKey = errors.New("this device has no owner key yet, and an account is recorded after the key that makes it. Run tlmaccess init owner --signer-cmd CMD --read-signer-cmd CMD2 --label LABEL --pub FILE, or tlmaccess init owner in a terminal, first")

// importAccount records an account that the app confirmed and makes no key, leaving the recovery step for a terminal. It
// marks the setup done only when [State.SetupWaits] has nothing left, and otherwise stops with [machine.ErrSetupWaiting].
// The caller holds the owner lock.
func (a Admin) importAccount(ctx context.Context, in machine.SetupInput, s State, tok accountToken, input *bufio.Reader) error {
	if s.waitsFor(waitDeviceKey) {
		return errNoDeviceKey
	}
	if err := recordAccount(in.Paths.Owner, tok); err != nil {
		return err
	}
	s, err := Load(in.Paths.Owner)
	if err != nil {
		return err
	}
	waits := s.SetupWaits()
	if len(waits) == 0 {
		if err := machine.SetState(in.Paths.Mode, machine.Owner, machine.Done); err != nil {
			return err
		}
	}
	if err := a.printImported(in.JSON, s); err != nil {
		return err
	}
	if len(waits) > 0 {
		return machine.ErrSetupWaiting
	}
	return a.offerInclude(ctx, in, input)
}

func (a Admin) printImported(asJSON bool, s State) error {
	switch {
	case asJSON:
		return writeAccountDoc(a.Out, s)
	case s.WaitsForBackup():
		a.say(a.Out, "Your account is recorded. %s\n", machine.BackupWaiting)
	default:
		a.say(a.Out, "Your account is recorded, and your owner setup is done.\n")
	}
	return nil
}

const ownerKeySaved = "Your owner key %s works, and is saved on this device.\n"

var errOtherKey = errors.New("this device already has an owner key, and it is not this one, so a first key can't be added or replaced. Run tlmaccess key list to see it. Use another state directory (tlmaccess --state DIR) for a second owner key")

// errOtherRecoveryKeys refuses an app's key step on a device whose owner key matches but whose recovery keys do not,
// because a tenant designates its recovery keys in its first document. The 1 exception is --replace-recovery-keys before an
// account is recorded ([Admin.replaceRecoveryKeys]).
var errOtherRecoveryKeys = errors.New("this device already has its owner key with other recovery keys, or with none, and recovery keys can't be added or replaced. Give the recovery key files that this device was set up with, or use another state directory (tlmaccess --state DIR) to set up with these")

var errOtherReadKey = errors.New("this device already has a read key, and it is not the one that this read signer holds, so a setup never replaces it. Use another state directory (tlmaccess --state DIR) to set up with this helper")

// deviceKeyStep makes the device's first admin key the exec-signer key of the app's helper, pinned to the --pub key, its
// read key the key that CMD2 holds, and its recovery keys the app's 2 key files. The 4 are held to be 4 keys
// ([distinctAppKeys]) before the helper signs anything and are saved together once the key check passes. Any other key on
// the device, or a published policy, is refused.
func (a Admin) deviceKeyStep(ctx context.Context, in machine.SetupInput, s State) error {
	flags := in.Owner
	if err := a.checkLabel(flags.Label); err != nil {
		return err
	}
	if s.Published {
		return errPublished
	}
	pub, err := ReadKeyLine(flags.Pub)
	if err != nil {
		return err
	}
	recovery, err := a.appRecoveryKeys(flags.RecoveryPubs)
	if err != nil {
		return err
	}
	recoveryPubs, err := (&State{Keys: recovery}).PublicKeys()
	if err != nil {
		return err
	}
	read, err := a.PinReadHelper(ctx, flags.ReadSignerCmd)
	if err != nil {
		return err
	}
	if err := distinctAppKeys(appKeyRoles, append([]ssh.PublicKey{pub, read.Pub()}, recoveryPubs...)); err != nil {
		return err
	}
	k, resumed := s.keyOf(flags.Label, pub)
	switch {
	case resumed && s.holdsAppRecoveryKeys(recoveryPubs) && s.holdsReadHelper(read):
	case resumed && !s.holdsAppRecoveryKeys(recoveryPubs):
		return errOtherRecoveryKeys
	case resumed:
		return errOtherReadKey
	case !s.waitsFor(waitDeviceKey):
		return errOtherKey
	case s.ReadKey != "" && !s.holdsReadHelper(read):
		// A state can hold a read key before any admin key of this device. Saving would replace it and orphan its
		// sealed file.
		return errOtherReadKey
	default:
		if s, k, err = a.saveAppKey(ctx, in.Paths.Owner, flags, pub, read, recovery); err != nil {
			return err
		}
	}
	return a.keyStepDone(ctx, in, s, k)
}

// holdsReadHelper reports whether s records the key of h as its read key, held by a signer helper. A read key in a sealed
// file, or the app's, is never h's.
func (s State) holdsReadHelper(h ReadHelper) bool {
	return s.ReadKeyStore == helperReadKeyStore && sameKey(s.ReadKey, h.Pub())
}

func (a Admin) keyStepDone(ctx context.Context, in machine.SetupInput, s State, k Key) error {
	if in.JSON {
		if err := writeSetupDoc(a.Out, s, k); err != nil {
			return err
		}
		return machine.ErrSetupWaiting
	}
	a.say(a.Out, ownerKeySaved, k.Label)
	return a.waitForToken(in.Paths.Owner)
}

// saveAppKey saves the device's first state only after [Admin.checked] has the key sign a check. It makes no read key file
// and no seal key, because the helpers hold the keys.
func (a Admin) saveAppKey(ctx context.Context, dir string, flags machine.OwnerKey, pub ssh.PublicKey, read ReadHelper, recovery []Key) (State, Key, error) {
	cfg, err := a.pinSignerCmd(flags.SignerCmd, pub)
	if err != nil {
		return State{}, Key{}, err
	}
	k, err := a.checked(ctx, flags.Label, cfg, names.OwnerKeyFile)
	if err != nil {
		return State{}, Key{}, err
	}
	s, err := saveWithReadKey(dir, func(s *State) { s.SetReadHelper(read) }, nil, append([]Key{k}, recovery...)...)
	if errors.Is(err, errKeyHeld) {
		err = errSetupKeyHeld(err)
	}
	return s, k, err
}

// pinSignerCmd pins the exec signer of cmd to pub before the helper is first run, so that a helper that answers another key is
// refused by [signer.Load] and an owner key can't be a key that the app did not make. It runs nothing.
func (a Admin) pinSignerCmd(cmd string, pub ssh.PublicKey) (signer.Config, error) {
	cfg, err := a.execConfig(cmd)
	if err != nil {
		return signer.Config{}, err
	}
	if cfg.Pub, err = signer.Pin(pub); err != nil {
		return signer.Config{}, fmt.Errorf("--pub must hold an ECDSA P-256 key, which is what an app's signer holds: %w", err)
	}
	return cfg, nil
}

// completeKeys runs the key step and then the recovery step that s has not finished, each saving its keys before the next
// begins so that a stop resumes at the second. The caller runs it only before a policy is published, because a key that
// enters state.json then would sit outside the signed policy.
func (a Admin) completeKeys(ctx context.Context, in *bufio.Reader, dir string, s State) error {
	if !a.Terminal {
		return a.errNoTerminal()
	}
	if s.waitsFor(waitDeviceKey) {
		var err error
		if s, err = a.firstKey(ctx, in, dir, s); err != nil {
			return err
		}
		a.say(a.Out, ownerKeySaved, s.Keys[len(s.Keys)-1].Label)
	}
	return a.recoveryKeys(ctx, in, dir, s)
}

// FirstPublishNotices are what the owner is told once the first policy is published about where each recovery key file
// belongs. They wait for the first publish because it has each recovery key sign the key list and needs its file in place.
func FirstPublishNotices(s State) []string {
	var out []string
	for _, k := range s.Keys {
		if k.Kind == kindRecovery && k.Signer.Kind == signer.KindFile {
			out = append(out, fmt.Sprintf("Move the recovery key's file, %s, to somewhere offline, such as a USB stick that you keep in a safe. Move it and don't copy it, because the only copy online is then gone. tlmaccess key check passes it by from then on. To check it, put the file back and run tlmaccess key check %s.",
				k.Signer.Path, k.Label))
		}
	}
	return out
}

// firstKey makes the first admin key and the read key and saves them together, so that state.json exists only once it
// holds both. The read key's store is settled first, so a device that can't hold the read key stops before the person has
// chosen a key.
func (a Admin) firstKey(ctx context.Context, in *bufio.Reader, dir string, found State) (State, error) {
	store, err := a.readKeyStore(ctx, dir, found)
	if err != nil {
		return State{}, err
	}
	kind, err := a.askSignerKind(in, keyMenu)
	if err != nil {
		return State{}, err
	}
	label, err := a.askLabel(in)
	if err != nil {
		return State{}, err
	}
	k, err := a.newKey(ctx, in, dir, label, kind)
	if err != nil {
		return State{}, err
	}
	return a.saveFirstKey(ctx, dir, store, k)
}

// saveFirstKey never probes for a store, because the caller settled store before it made any key. The read key and the store
// that sealed it are saved by the same [Save], after the sealed file has opened back to the key that was made.
func (a Admin) saveFirstKey(ctx context.Context, dir string, store secretstore.Store, keys ...Key) (State, error) {
	// The passphrase is forgotten after a failure between the seal and the open-back too, which never reaches the store's Open.
	defer keepPassphrase(store)()
	readKey, err := ensureReadKey(ctx, dir, os.Geteuid(), store)
	if err != nil {
		return State{}, err
	}
	seal := func(s State) (string, error) {
		return a.ensureSealKey(ctx, dir, os.Geteuid(), store, sealKeyTaken(s, nil))
	}
	s, err := saveWithReadKey(dir, readKeyInStore(readKey, store.Name()), seal, keys...)
	if !errors.Is(err, errKeyHeld) {
		return s, err
	}
	for _, k := range keys {
		if secretID(k.Pub) != secretID(readKey) {
			continue
		}
		file := k.Signer.Path
		if file == "" {
			file = filepath.Join(dir, keysDir, k.Label)
		}
		return State{}, fmt.Errorf("the key %s is the device's read key, which signs without a touch and never becomes an admin key. Move %s away, and run %s again to make a new key",
			k.Label, file, a.command)
	}
	return State{}, errSetupKeyHeld(err)
}

const terminalJoinCommand = "tlmaccess init --token"

// JoinKeysSaver writes the keys of a device join into the owner state in dir once the invite's label is known.
type JoinKeysSaver func(ctx context.Context, dir string, key Key) error

// TerminalJoinKeys makes the admin key of a terminal device join, or takes helper, and returns the gate over its signer. The
// returned saver makes the read key and seal key, so that the state holds them only once the invite is known to be open.
func (a Admin) TerminalJoinKeys(ctx context.Context, in *bufio.Reader, helper *JoinHelper, acct Account, dir, label string, s State) (JoinKeys, *gate.Gate, JoinKeysSaver, error) {
	a.command = terminalJoinCommand
	if err := s.checkJoinAccount(acct); err != nil {
		return JoinKeys{}, nil, nil, err
	}
	store, err := a.readKeyStore(ctx, dir, s)
	if err != nil {
		return JoinKeys{}, nil, nil, err
	}
	var k JoinKeys
	var g *gate.Gate
	var checked int64
	if len(s.Keys) > 0 {
		k, g, err = a.heldJoinKeys(ctx, helper, s)
	} else {
		k, g, checked, err = a.newJoinKeys(ctx, in, helper, dir, label, s)
	}
	if err != nil {
		return JoinKeys{}, nil, nil, err
	}
	save := func(ctx context.Context, owner string, key Key) error {
		saved, err := Load(owner)
		if err != nil {
			return err
		}
		if saved.holdsJoinKeys(key.Label, k.AdminPub) {
			return nil
		}
		key.Checked = checked
		_, err = a.saveFirstKey(ctx, owner, store, key)
		return err
	}
	return k, g, save, nil
}

// JoinHelper is the helper of `--signer-cmd CMD --pub FILE` that the terminal's device join is given: its admin key,
// with no read key, and the gate over it.
type JoinHelper struct {
	Keys JoinKeys
	Gate *gate.Gate
}

// TerminalJoinHelper pins the helper of flags to the key of --pub before it first runs, and loads it. It reads no owner state
// and checks nothing of it, which [Admin.TerminalJoinKeys] does once the person has confirmed the account.
func (a Admin) TerminalJoinHelper(ctx context.Context, flags machine.OwnerKey) (JoinHelper, error) {
	a.command = terminalJoinCommand
	pub, err := ReadKeyLine(flags.Pub)
	if err != nil {
		return JoinHelper{}, err
	}
	cfg, err := a.pinSignerCmd(flags.SignerCmd, pub)
	if err != nil {
		return JoinHelper{}, err
	}
	g, err := a.load(ctx, cfg, nil)
	if err != nil {
		return JoinHelper{}, fmt.Errorf("the admin key's signer: %w", err)
	}
	return JoinHelper{Keys: JoinKeys{Admin: cfg, AdminPub: g.PublicKey()}, Gate: g}, nil
}

func (a Admin) heldJoinKeys(ctx context.Context, helper *JoinHelper, s State) (JoinKeys, *gate.Gate, error) {
	held := s.Keys[0]
	if len(s.Keys) != 1 || s.ReadKey == "" || !held.hasSigner() {
		return JoinKeys{}, nil, errOtherKey
	}
	if helper != nil {
		if !sameKey(held.Pub, helper.Keys.AdminPub) {
			return JoinKeys{}, nil, errOtherKey
		}
		return helper.Keys, helper.Gate, nil
	}
	g, pub, err := a.open(ctx, held)
	if err != nil {
		return JoinKeys{}, nil, err
	}
	return JoinKeys{Admin: held.Signer, AdminPub: pub}, g, nil
}

// newJoinKeys returns checked, the key check's time in Unix seconds, or 0 for a helper, whose key no check signs. The key is the
// gate's key too, so that a key file's passphrase is asked for once.
func (a Admin) newJoinKeys(ctx context.Context, in *bufio.Reader, helper *JoinHelper, dir, label string, s State) (k JoinKeys, g *gate.Gate, checked int64, err error) {
	if s.ReadKey != "" {
		// A read key with no admin key of this device is another device's, and saving would replace it and orphan its sealed file.
		return JoinKeys{}, nil, 0, errOtherReadKey
	}
	if helper != nil {
		return helper.Keys, helper.Gate, 0, nil
	}
	cfg, err := a.madeJoinKey(ctx, in, dir, label)
	if err != nil {
		return JoinKeys{}, nil, 0, err
	}
	if g, err = a.load(ctx, cfg, nil); err != nil {
		return JoinKeys{}, nil, 0, fmt.Errorf("the admin key's signer: %w", err)
	}
	key, err := a.checkedBy(ctx, g, label, cfg, names.OwnerKeyFile)
	if err != nil {
		return JoinKeys{}, nil, 0, err
	}
	return JoinKeys{Admin: cfg, AdminPub: g.PublicKey()}, g, key.Checked, nil
}

func (a Admin) madeJoinKey(ctx context.Context, in *bufio.Reader, dir, label string) (signer.Config, error) {
	if !a.Terminal {
		return signer.Config{}, a.errNoTerminal()
	}
	kind, err := a.askSignerKind(in, keyMenu)
	if err != nil {
		return signer.Config{}, err
	}
	return a.newKeyConfig(ctx, in, dir, label, kind)
}

func errSetupKeyHeld(err error) error {
	return fmt.Errorf("a key of this setup is one of this device's keys already, and a policy holds each key once: %w. Use another state directory (tlmaccess --state DIR)", err)
}

// sealer makes the device's seal key for the state about to be saved, whose keys it must not be the point of, and returns
// its public half.
type sealer func(s State) (string, error)

type readKeyRecorder func(s *State)

func readKeyInStore(readKey, storeName string) readKeyRecorder {
	return func(s *State) { s.ReadKey, s.ReadKeyStore = readKey, storeName }
}

// saveWithReadKey saves the read key, keys and the seal key by the same [Save]. It returns [errKeyHeld] unwrapped, before
// any seal key is made, and the state it could not save with the error of [Save]. The empty State comes with every other
// error.
func saveWithReadKey(dir string, record readKeyRecorder, seal sealer, keys ...Key) (State, error) {
	s, err := Load(dir)
	if err != nil {
		return State{}, err
	}
	record(&s)
	for _, k := range keys {
		if err := s.add(k); err != nil {
			return State{}, err
		}
	}
	if seal != nil && s.makesSealKey() {
		if s.SealKey, err = seal(s); err != nil {
			return State{}, err
		}
	}
	return s, Save(dir, s)
}

// newKey saves nothing, because the caller decides what else must hold before the key is kept. A key file is kept only
// if it asks for a passphrase, because the signer cannot tell an admin key from the read key and loads a plain file.
func (a Admin) newKey(ctx context.Context, in *bufio.Reader, dir, label, kind string) (Key, error) {
	cfg, err := a.newKeyConfig(ctx, in, dir, label, kind)
	if err != nil {
		return Key{}, err
	}
	return a.checked(ctx, label, cfg, names.OwnerKeyFile)
}

func (a Admin) newKeyConfig(ctx context.Context, in *bufio.Reader, dir, label, kind string) (signer.Config, error) {
	switch kind {
	case signer.KindSK:
		return a.keyHandle(ctx, dir, label, kind, nil)
	case signer.KindFile:
		return a.keyHandle(ctx, dir, label, kind, func() (string, error) {
			pass, err := a.askNewPassphrase(ctx, softwareNotice, keyFilePrompt, againPrompt)
			defer clear(pass)
			return string(pass), err
		})
	}
	return a.execHelper(in)
}

// checked loads the signer once and gives that gate to both steps, so that a key file asks for its passphrase once.
func (a Admin) checked(ctx context.Context, label string, cfg signer.Config, fileRole names.KeyRole) (Key, error) {
	g, err := a.load(ctx, cfg, nil)
	if err != nil {
		return Key{}, err
	}
	return a.checkedBy(ctx, g, label, cfg, fileRole)
}

func (a Admin) checkedBy(ctx context.Context, g *gate.Gate, label string, cfg signer.Config, fileRole names.KeyRole) (Key, error) {
	k, err := a.describe(ctx, label, cfg, g, fileRole)
	if err != nil {
		return Key{}, err
	}
	a.say(a.Err, "Checking the key. Touch it if it asks.\n")
	if err := keyChallenge(g, label, g.PublicKey()); err != nil {
		return Key{}, fmt.Errorf("the key did not pass its check, so nothing was saved: %w", err)
	}
	k.Checked = a.Now().Unix()
	return k, nil
}

type menu struct {
	question string
	options  []option
}

type option struct{ name, kind string }

func (m menu) hint() string {
	nums := make([]string, len(m.options))
	for i := range nums {
		nums[i] = strconv.Itoa(i + 1)
	}
	return "Type " + strings.Join(nums[:len(nums)-1], ", ") + " or " + nums[len(nums)-1] + ".\n"
}

var keyMenu = menu{keyQuestion, []option{{"security key", signer.KindSK}, {"signer app", signer.KindExec}, {"key file", signer.KindFile}}}

func (a Admin) askSignerKind(in *bufio.Reader, m menu) (string, error) {
	a.say(a.Err, "%s", m.question)
	for {
		a.say(a.Err, "> ")
		line, err := in.ReadString('\n')
		answer := strings.ToLower(strings.TrimSpace(line))
		for i, o := range m.options {
			if answer == strconv.Itoa(i+1) || answer == o.name {
				return o.kind, nil
			}
		}
		if err != nil {
			return "", a.noAnswer(err)
		}
		a.say(a.Err, "%s", m.hint())
	}
}

// checkLabel reserves the names of [recoveryLabels] for the recovery step, because a key of one of them would stand in
// for a recovery key.
func (a Admin) checkLabel(label string) error {
	switch {
	case LabelAllowed(label):
		return nil
	case isRecoveryLabel(label):
		return fmt.Errorf("%s is the name of one of your recovery keys, and this key needs another. Run %s again", label, a.command)
	}
	return fmt.Errorf("a key name starts with a lower-case letter or _ and has up to 32 letters, digits, - and _, and %q is not one. Run %s again", label, a.command)
}

// LabelAllowed reports whether label is a name that the person may give a key, the 1 rule of every command that takes
// one.
func LabelAllowed(label string) bool {
	return !isRecoveryLabel(label) && names.ValidAccount(label)
}

func isRecoveryLabel(label string) bool { return slices.Contains(recoveryLabels[:], label) }

// ReadPublicKeyFile reads the 1 public key that file holds: a regular file that is no link, with exactly 1 key line that a
// policy can hold. Its error names the path.
func ReadPublicKeyFile(file string) (ssh.PublicKey, error) {
	_, pub, err := readPublicFile(file)
	return pub, err
}

func (a Admin) askLabel(in *bufio.Reader) (string, error) {
	a.say(a.Err, "Name this key, for example after this device (lower-case letters, digits, - and _):\n> ")
	line, err := in.ReadString('\n')
	label := strings.TrimSpace(line)
	if label == "" && err != nil {
		return "", a.noAnswer(err)
	}
	return label, a.checkLabel(label)
}

// keyHandle uses a handle that is already there and never replaces it, and a public half with no handle blocks the
// label. passphrase runs only when a handle is made, and a handle that already exists must hold its key under a
// passphrase as well.
func (a Admin) keyHandle(ctx context.Context, dir, label, kind string, passphrase func() (string, error)) (signer.Config, error) {
	path := filepath.Join(dir, keysDir, label)
	hasHandle, err := exists(path)
	if err != nil {
		return signer.Config{}, err
	}
	if hasHandle {
		if mustBeEncrypted(kind, passphrase != nil) {
			switch err := requireEncrypted(path); {
			case errors.Is(err, errNotEncrypted):
				return signer.Config{}, fmt.Errorf("the key handle %s is not encrypted: %w. Move it away and run %s again", path, err, a.command)
			case err != nil:
				return signer.Config{}, fmt.Errorf("the key handle %s can't be read: %w. Fix it, or move it away, and run %s again", path, err, a.command)
			}
		}
		a.say(a.Err, "Using the key handle %s that an earlier run made.\n", path)
		return signer.Config{Kind: kind, Path: path}, nil
	}
	hasPub, err := exists(path + ".pub")
	if err != nil {
		return signer.Config{}, err
	}
	if hasPub {
		return signer.Config{}, fmt.Errorf("%s.pub is left from a setup that stopped before it made the key, and it has no handle. Move it away, or give this key another name, and run %s again", path, a.command)
	}
	var pass string
	if passphrase != nil {
		if pass, err = passphrase(); err != nil {
			return signer.Config{}, err
		}
	}
	if kind == signer.KindSK {
		a.say(a.Err, "Making the key. Insert your security key and touch it when it blinks.\n")
	} else {
		a.say(a.Err, "Making the key.\n")
	}
	if err := a.makeHandle(ctx, dir, label, kind, pass); err != nil {
		return signer.Config{}, err
	}
	return signer.Config{Kind: kind, Path: path}, nil
}

// exists reports whether something, a dangling link included, is at path.
func exists(path string) (bool, error) {
	_, err := os.Lstat(path) //nolint:gosec // G703: a name below the owner state directory, built from a label that names.ValidAccount held
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("keys: %w", err)
	}
	return true, nil
}

// execHelper asks for the helper command and returns the config that [Admin.execConfig] makes of it. It gives up at the end
// of input.
func (a Admin) execHelper(in *bufio.Reader) (signer.Config, error) {
	a.say(a.Err, "The signer command, as you would type it (no shell reads it):\n> ")
	line, err := in.ReadString('\n')
	if strings.TrimSpace(line) == "" && err != nil {
		return signer.Config{}, a.noAnswer(err)
	}
	return a.execConfig(line)
}

// execConfig splits line on spaces and never runs it through a shell. Its program is saved as the absolute path it
// resolves to now, because a program that shadows the bare name in PATH would see each request.
func (a Admin) execConfig(line string) (signer.Config, error) {
	cmd := strings.Fields(line)
	if len(cmd) == 0 {
		return signer.Config{}, fmt.Errorf("no signer command was given. Run %s again", a.command)
	}
	program, err := exec.LookPath(cmd[0])
	if err == nil {
		program, err = filepath.Abs(program)
	}
	if err != nil {
		return signer.Config{}, fmt.Errorf("the signer program %q can't be found or used: %w. Install it, or type its full path, and run %s again", cmd[0], err, a.command)
	}
	cmd[0] = program
	return signer.Config{Kind: signer.KindExec, Cmd: cmd, Presence: true}, nil
}

// describe pins an exec helper to the key that g holds, and [signer.Storage] runs the helper's `pub` once more and refuses a
// key other than the pinned one.
func (a Admin) describe(ctx context.Context, label string, cfg signer.Config, g *gate.Gate, fileRole names.KeyRole) (Key, error) {
	var err error
	pub := g.PublicKey()
	switch {
	case cfg.Kind == signer.KindSK && !names.OwnerSecurityKey.Allows(pub):
		return Key{}, fmt.Errorf("the key handle %s holds a %s key, and an owner key here is %s. Move the handle away, or give this key another name, and run %s again", cfg.Path, pub.Type(), names.OwnerSecurityKey.Wanted(), a.command)
	case cfg.Kind == signer.KindFile && !fileRole.Allows(pub):
		return Key{}, fmt.Errorf("the key file %s holds a %s key, and a key file here is %s. Move the file away, or give this key another name, and run %s again", cfg.Path, pub.Type(), fileRole.Wanted(), a.command)
	case cfg.Kind == signer.KindExec:
		if cfg.Pub, err = signer.Pin(pub); err != nil {
			return Key{}, err
		}
	}
	storage, err := signer.Storage(ctx, cfg)
	if err != nil {
		return Key{}, err
	}
	return Key{Label: label, Pub: keyLine(pub), Storage: storage, Kind: storage, Signer: cfg}, nil
}
