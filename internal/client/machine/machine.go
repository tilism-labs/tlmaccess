package machine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// Setup runs 1 mode's setup while the mode lock is held. It writes its own progress to the mode file, started first and
// done last.
type Setup func(ctx context.Context, in SetupInput) error

// ErrSetupWaiting is what a setup returns when it stopped on purpose, with its mode still started, because it needs
// something that the person has to fetch first. The setup has already said what to run next, so the caller prints
// nothing more and exits 3.
var ErrSetupWaiting = errors.New("setup is waiting for something the person has to fetch")

type SetupInput struct {
	// Lock is held by the caller, which releases it when the setup returns. A setup that changes owner state takes
	// Lock.LockOwner, and one that runs commands that take the mode lock themselves may release it first.
	Lock  *localstate.ModeLock
	Paths localstate.Paths
	Args  []string // the words after init as typed, which hold no token, only --token and --token-file FILE; none for mode add
	// Token reads the token that --token or --token-file named, and is nil when init was given none or the token belongs to
	// another mode. It reads each time it is called, so a setup that has no use for a token never asks for one.
	Token func() (string, error)
	// TokenStdin is set when Token reads standard input, which a setup that asks its questions there must refuse before
	// it calls Token, because the token has drained the stream. It is false when Token is nil.
	TokenStdin bool
	// TokenPrompt is set when Token asks the person to type the token. The terminal's device join then lets its helper read
	// the token first, so that the person gives it once.
	TokenPrompt bool
	// Owner holds the flags of an app's key, which init accepts only for an owner setup that is given no token, and Confirmed
	// holds the flags of the account that the app confirmed, accepted only with a token. All are the zero value for every
	// other run.
	Owner     OwnerKey
	Confirmed ConfirmedAccount
	JSON      bool
	// Recover is `init --recover`, which [Machine.Recover] runs in place of the owner setup, and RecoverKey is the file of the
	// backup key that --key named. Confirmed then names the account to recover, and no token is given.
	Recover    bool
	RecoverKey string
	// RecoverFrom is the backup that `init --recover --from` named, for an account with no service: it names the account in
	// place of Confirmed, which is then empty, and holds the store that a service would.
	RecoverFrom string
	// RecoverApp is set, with Recover, for the app's form of `init --recover` ([Machine.RecoverApp]), and nil for every other
	// run. The parser has held its flags to the flags' own rules, which need no file.
	RecoverApp *RecoverAppFlags
	// DeviceJoin is set for the device-token form (`init --device-token-file`) and its terminal form
	// ([DeviceJoinFlags.Terminal]), which run in place of the owner setup, and nil for every other run. The terminal's form has
	// no Confirmed, because the person confirms the account, and its token is Token.
	DeviceJoin *DeviceJoinFlags
	// DropAccount is `init owner --drop-account`, which the owner setup runs in place of its key step, with the key flags in
	// Owner and JSON beside it, and nothing else.
	DropAccount bool
	// Local is `init owner --local`: an account that runs with no service, which this device answers for itself.
	Local bool
	// SignUp is `init owner --service URL --pin PIN --console ORIGIN`, which signs up in the browser in place of waiting for
	// an account token, and nil for every other run.
	SignUp *SignUpFlags
	Net    SignUpNet
	// SigninJoin is the sign-in join's begin in a call or child process of the app (`init --join-signin --begin`), which runs
	// in place of the owner setup, and nil for every other run.
	SigninJoin *SigninJoinFlags
}

// SigninJoinFlags are the flags of the sign-in join's forms that no other form takes: --begin and the console's origin, or
// --finish and the code flag of its setting. A later finish may hand the run 1 input of the owner's: the confirmation code
// that the owner typed, or the bytes that the camera read.
type SigninJoinFlags struct {
	Begin, Finish bool
	Console       string
	AppCodeStdin  bool
	AppCodeFile   string
	CodeStdin     bool
	CodeFile      string
	ScanStdin     bool
	ScanFile      string
}

func (f SigninJoinFlags) Input() bool {
	return f.CodeStdin || f.CodeFile != "" || f.ScanStdin || f.ScanFile != ""
}

var SigninJoinConfirmFlags = localstate.CodeFlags{Stdin: "code-stdin", File: "code-file"}

// SignUpFlags are the flags of the sign-up's forms, as typed, which the parser has held to the form and the setting
// ([signUpFormRefusal]), each PATH absolute and unopened. Form is [SignUpBegin] or [SignUpFinish] for the app's forms, and
// "" for the terminal's. PassphraseFiles is every --recovery-passphrase-file PATH in the order given, kept whole so that the
// setup takes each file before it refuses a repeat.
type SignUpFlags struct {
	Service, Pin, Console string
	Form                  SignUpForm
	CodeStdin             bool
	CodeFile              string
	PassphraseFiles       []string
	KeyOut                string
	RecoveryKey           string
}

// appFlagsGiven is whether f holds a flag that only the app's forms take. SignUpFlags holds a slice, so it can't be
// compared with a struct literal.
func (f SignUpFlags) appFlagsGiven() bool {
	return f.CodeStdin || f.CodeFile != "" || len(f.PassphraseFiles) > 0 || f.KeyOut != "" || f.RecoveryKey != ""
}

type SignUpForm string

const (
	SignUpBegin  SignUpForm = "begin"
	SignUpFinish SignUpForm = "finish"
)

// SignUpNet is the network half of the sign-up. Its functions are nil in a build that wires none, which a sign-up
// refuses.
type SignUpNet struct {
	// HandOff runs 1 hand-off for a sign-up at the console's origin with the PKCE challenge, and calls use with what the
	// coordinator's redirect carried while the browser waits. A second code while use runs ends it with an error that
	// [ErrSecondCode] matches.
	HandOff func(ctx context.Context, console, challenge string, use func(ctx context.Context, got SignUpCode) error) error
	// Offer asks s how it makes accounts, with no token and no tenant; the caller checks the answer.
	Offer func(ctx context.Context, s *svc.Service) (*ownerv1.GetSignUpResponse, error)
	Call  func(ctx context.Context, s *svc.Service, req *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, SignUpFailure, error)
	// AppURL is the address of the console's hand-off page for a sign-up that the app opens in its own browser session, with
	// the PKCE challenge. Its client is the Mac app outside a call, and the iPhone app in one (inCall).
	AppURL func(console, challenge string, inCall bool) (string, error)
}

type SignUpCode struct{ Code, Provider, Identity string }

var ErrSecondCode = errors.New("a second code came for the same sign-in")

// SignUpFailure is how a SignUp call failed, so that the setup decides what each means with no network client linked.
type SignUpFailure int

const (
	SignUpAnswered  SignUpFailure = iota
	SignUpTransport               // the answer was lost on the way, and the service may have acted
	SignUpUnauthenticated
	SignUpExhausted
	SignUpUnavailable
	SignUpInvalid
	SignUpUnimplemented
	SignUpRefused
)

const PassphraseFileFlag = "recovery-passphrase-file"

func isSignUpFlag(name string) bool {
	return name == PassphraseFileFlag || (&SignUpFlags{}).flag(name) != nil
}

func (f *SignUpFlags) flag(name string) *string {
	switch name {
	case "service":
		return &f.Service
	case "pin":
		return &f.Pin
	case "console":
		return &f.Console
	case localstate.AppCodeFlags.File:
		return &f.CodeFile
	case "recovery-key-out":
		return &f.KeyOut
	case "recovery-key":
		return &f.RecoveryKey
	}
	return nil
}

// pathFlag is whether the sign-up flag name takes a PATH, which the parser holds to being absolute, because the app's
// working directory is not the run's.
func pathFlag(name string) bool { return name != "service" && name != "pin" && name != "console" }

// The bounds of --wait-s, in seconds, and its value when it is not given. A call into the app lasts at most 300 seconds, so
// 270 leaves it the time to print its document.
const (
	MinWaitS     = 1
	DefaultWaitS = 60
	MaxWaitS     = 270
)

// TerminalWaitS is the bound of each pass of the device join that a person runs in a terminal, which has no --wait-s. It is the
// app's default bound, so that a refusal that the join retries is told while it retries, and not only beside the invite's end.
const TerminalWaitS = DefaultWaitS

// DeviceJoinFlags are the flags that only the device-token form of init takes: File, the unopened path that --device-token-file
// names, and WaitS, from 1 to [MaxWaitS] and [DefaultWaitS] when it was not given. The terminal's form has no File, because its
// token is [SetupInput.Token], and its WaitS is [TerminalWaitS].
type DeviceJoinFlags struct {
	File      string
	WaitS     int
	ScanStdin bool
	ScanFile  string
}

// ScanSettingRefusal is the rule for the scan flags of every form that takes a scan: --scan-file PATH in a call into the app,
// which has no stdin, and --scan-stdin outside one.
func ScanSettingRefusal(scanStdin bool, scanFile string, inCall bool) error {
	switch {
	case scanStdin && inCall:
		return errors.New("--scan-stdin is for a run that has a stdin, and a call into the app has none. Pass the scan with --scan-file")
	case scanFile != "" && !inCall:
		return errors.New("--scan-file is for a call into the app, which has no stdin. A run outside one passes the scan with --scan-stdin")
	}
	return nil
}

func (f DeviceJoinFlags) Terminal() bool { return f.File == "" }

// RecoverAppFlags are the flags that only the app's form of `init --recover` takes. FreshState recovers into a new state directory
// that the run then puts in place of the one that holds another owner's state, and DropCarry never comes with ConfirmDrops.
type RecoverAppFlags struct {
	Lost           []string
	ConfirmDrops   string
	DropCarry      bool
	FreshState     bool
	DropMethods    []string
	KeepMethods    bool
	ConfirmMethods string
}

// Machine is what the mode commands work on. A command copies the Machine that New returns and fills in its own fields.
type Machine struct {
	Getenv         func(string) string
	Terminal       bool
	StdoutTerminal bool

	// Setups holds the setup of each built mode; a mode with none is refused before anything is written.
	Setups     map[Mode]Setup
	Recover    Setup
	RecoverApp Setup
	DeviceJoin Setup
	SigninJoin Setup

	State, AgentDir string
	In              io.Reader
	Out             io.Writer
	// IsAgentToken says whether text is an agent's join token, which routes `tlmaccess init --token` with no mode named to the
	// agent setup. The program sets it because the join token's decoder imports this package.
	IsAgentToken  func(text string) bool
	IsDeviceToken func(text string) bool
	// ReadSecret writes its prompt and reads 1 line from the person with no echo.
	ReadSecret func(prompt string) ([]byte, error)
	// SignUpNet is the network half of the sign-up, which the program sets so that this package and the setups that it
	// runs link no network client. Its zero value signs nobody up.
	SignUpNet SignUpNet
}

func New(getenv func(string) string) Machine {
	return Machine{Getenv: getenv, Setups: map[Mode]Setup{}}
}

func (m Machine) paths() (localstate.Paths, error) {
	return localstate.Resolve(m.Getenv, m.State, m.AgentDir)
}

// Stored returns the stored modes, which are none when the mode file can't be used. Help calls it and ignores the
// error, because a mode file must never break a command.
func (m Machine) Stored() (Stored, error) {
	p, err := m.paths()
	if err != nil {
		return nil, err
	}
	return Read(p.Mode)
}

func (m Machine) say(format string, a ...any) { _, _ = fmt.Fprintf(m.Out, format, a...) }

func (m Machine) Show() error {
	stored, err := m.Stored()
	if err != nil {
		return err
	}
	m.showModes(stored)
	return nil
}

func (m Machine) showModes(stored Stored) {
	var names []string
	for _, mode := range Modes() {
		if _, ok := stored[mode]; ok {
			names = append(names, string(mode))
		}
	}
	if len(names) == 0 {
		m.say("This machine has no modes yet. Run tlmaccess init to set it up.\n")
		return
	}
	m.say("This machine: %s\n", strings.Join(names, ", "))
}

// changing runs fn with the mode lock held and the stored modes read under it. It returns localstate.ErrBusy when
// another command holds the lock, and the reader's refusal when the mode file can't be used, because a command that
// writes must not replace a file it could not read.
func (m Machine) changing(fn func(l *localstate.ModeLock, p localstate.Paths, stored Stored) error) error {
	p, err := m.paths()
	if err != nil {
		return err
	}
	l, err := localstate.LockMode(p)
	if err != nil {
		return err
	}
	defer func() { _ = l.Release() }()
	stored, err := Read(p.Mode)
	if err != nil {
		return err
	}
	return fn(l, p, stored)
}

// ErrOwnerDone is the refusal of the flags of an app's key on a machine whose owner mode is done, because a done owner makes no
// key again. It is a usage error, which exits 2.
var ErrOwnerDone = Usage("this machine is already set up as owner, so its key flags were not used. " + SetUpAgain("to set it up again"))

// SetUpAgain is the advice, as a sentence that ends with purpose, for an owner who must set this machine up again. The
// owner's mode mark sits beside the default owner directory whatever --state names, so another state directory alone still
// reads a done owner.
func SetUpAgain(purpose string) string {
	return "Run tlmaccess mode remove owner, which leaves the owner files where they are, and then use another state directory" +
		" (tlmaccess --state DIR) " + purpose
}

// Add runs the setup of each of modes that isn't done, in the order owner, server, agent, and stops at the first that
// fails: `tlmaccess mode add MODE`.
func (m Machine) Add(ctx context.Context, modes ...Mode) error {
	return m.add(ctx, nil, modes, initFlags{})
}

// add never reruns a done mode, so a second `init owner` cannot make a second admin key, but the device-token form's setup,
// the app's form of --recover, the drop of an account and the app's forms of the sign-up run over a done owner, because each
// owns what a done owner is. A token for a done mode is refused before any setup runs. A mode with no setup built is refused
// before the lock is taken, which creates the config directory.
func (m Machine) add(ctx context.Context, args []string, modes []Mode, fl initFlags) error {
	asked := slices.DeleteFunc([]Mode{Owner, Server, Agent}, func(mode Mode) bool { return !slices.Contains(modes, mode) })
	for _, mode := range asked {
		if m.setupOf(mode, fl) == nil {
			return fmt.Errorf("%s setup is not built yet", mode)
		}
	}
	forToken := tokenMode(asked, fl.tok)
	stopsAtDone := fl.device == nil && fl.signin == nil && !fl.appRecover() && !fl.dropAccount && !fl.appSignUp()
	return m.changing(func(l *localstate.ModeLock, p localstate.Paths, stored Stored) error {
		if stopsAtDone && stored[forToken] == Done {
			return doneTokenRefusal(forToken)
		}
		// The key flags ask for a document with --json, and the line that a done mode prints is not one.
		if stopsAtDone && fl.key.set() > 0 && stored[Owner] == Done {
			return ErrOwnerDone
		}
		for _, mode := range asked {
			input := SetupInput{Lock: l, Paths: p, Args: args, Owner: fl.key, Confirmed: fl.confirm, JSON: fl.json, Recover: fl.recover, RecoverKey: fl.recoverKey, RecoverFrom: fl.recoverFrom, RecoverApp: fl.app, DeviceJoin: fl.device, DropAccount: fl.dropAccount, Local: fl.local, SignUp: fl.signUp, Net: m.SignUpNet, SigninJoin: fl.signin}
			if mode == forToken {
				input.Token, input.TokenStdin, input.TokenPrompt = m.tokenReader(fl.tok, mode), fl.tok.stdin(), fl.tok.prompt
			}
			if stopsAtDone && stored[mode] == Done {
				m.say("This machine is already set up as %s.\n", mode)
			} else if err := m.setupOf(mode, fl)(ctx, input); err != nil {
				return err
			}
		}
		return nil
	})
}

func doneTokenRefusal(mode Mode) error {
	return usageError(fmt.Sprintf("this machine is already set up as %s, so its token was not used. %s", mode, tokenAgain(mode)))
}

// tokenAgain is the way to run the token of mode again. The owner's is [SetUpAgain], because its mode mark outlives the state
// directory.
func tokenAgain(mode Mode) string {
	//nolint:exhaustive // a server's token needs only the remove, which the return below gives, and no call form takes a token
	switch mode {
	case Owner:
		return SetUpAgain("to set it up again from a token")
	case Agent:
		return removeThenRun(mode) + " A token of another owner's account needs another agent directory (tlmaccess --agent-dir DIR)."
	}
	return removeThenRun(mode)
}

func removeThenRun(mode Mode) string {
	return fmt.Sprintf("Run tlmaccess mode remove %s, and then run this again with the token.", mode)
}

// setupOf gives `--recover` the setup [Machine.Recover], or [Machine.RecoverApp] for the app's form, so that it never
// reaches the key step of the owner setup that makes a new account's keys. The device-token form's is
// [Machine.DeviceJoin] and the sign-in join's is [Machine.SigninJoin], for the same reason.
func (m Machine) setupOf(mode Mode, fl initFlags) Setup {
	switch {
	case fl.device != nil:
		return m.DeviceJoin
	case fl.signin != nil:
		return m.SigninJoin
	case fl.appRecover():
		return m.RecoverApp
	case fl.recover:
		return m.Recover
	}
	return m.Setups[mode]
}

var ErrNotStored = errors.New("this machine does not have that mode")

// Remove drops a mode from the mode file and deletes nothing else, and says what it left behind.
func (m Machine) Remove(mode Mode) error {
	p, _, err := m.RemoveIf(mode, func(localstate.Paths) (bool, error) { return true, nil })
	if errors.Is(err, ErrNotStored) {
		m.say("%s is not one of this machine's modes.\n", mode)
		return nil
	}
	if err != nil {
		return err
	}
	m.say("Removed %s from this machine's modes. %s\n", mode, wordsOf(p)[mode].left)
	return nil
}

// RemoveIf is the 1 place that drops a mode from the mode file, and it deletes nothing else and prints nothing. Under the mode
// lock it asks approve, given the machine's paths, whether to drop the mode, and a no or an error leaves the file as it was. It
// returns [ErrNotStored], without asking approve, for a mode that the file does not hold.
func (m Machine) RemoveIf(mode Mode, approve func(localstate.Paths) (bool, error)) (localstate.Paths, bool, error) {
	var (
		paths   localstate.Paths
		dropped bool
	)
	err := m.changing(func(_ *localstate.ModeLock, p localstate.Paths, stored Stored) error {
		paths = p
		if _, ok := stored[mode]; !ok {
			return ErrNotStored
		}
		yes, err := approve(p)
		if err != nil || !yes {
			return err
		}
		delete(stored, mode)
		if err := Write(p.Mode, stored); err != nil {
			return err
		}
		dropped = true
		return nil
	})
	return paths, dropped, err
}
