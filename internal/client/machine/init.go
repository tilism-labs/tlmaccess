package machine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/agentdoc"
	"github.com/tilism-labs/tlmaccess/pkg/names"
)

// ErrUsage marks a refusal that exits 2, because the command line or the answer was wrong and not the machine.
var ErrUsage = errors.New("usage error")

type usageError string

func (e usageError) Error() string      { return string(e) }
func (usageError) Is(target error) bool { return target == ErrUsage }

// Usage is a refusal of the command line that exits 2 ([ErrUsage]). msg repeats no value that was typed.
func Usage(msg string) error { return usageError(msg) }

// ErrNoTerminal is what init says when it has to ask and stdin is not a terminal. It is the whole message and already
// starts with the program's name, so the caller prints it as it is.
//
//nolint:staticcheck // ST1005: the closing full stop is part of cli.md's sentence
var ErrNoTerminal = errors.New("tlmaccess init needs to know what this machine does. Run it in a terminal, or name the modes:" +
	" tlmaccess init owner, tlmaccess init agent --token-file FILE, tlmaccess init server --token-file FILE" +
	" (combine them, e.g. tlmaccess init owner agent --token-file FILE).")

// errTokenArgument refuses a token on the command line. The argument list reaches shell history, process listings and
// agent transcripts, and a token carries an invite secret, so the refusal never holds what was typed.
var errTokenArgument = usageError("a token is never an argument, because a command line is kept in shell history and process listings." +
	" Run tlmaccess init --token to be asked for it, or tlmaccess init --token-file FILE to read it from a file (- for stdin)")

// errNotAMode refuses a word that is no mode, and never repeats it.
var errNotAMode = usageError("that word is not a mode, and the modes are owner, agent and server. If it was a token: " + string(errTokenArgument))

const (
	question = "What will this machine do? Pick all that apply, e.g. 1 2:\n" +
		"  1  Owner   approve access with your key: your laptop or desktop\n" +
		"  2  Agent   an AI agent or script here logs in to your servers\n" +
		"  3  Server  people and agents log in to this machine through Tilism Access\n"
	questionNote = "  A machine can be more than one: your laptop is often owner and agent."
	badAnswer    = "Type one or more numbers from 1 to 3, separated by spaces.\n"
)

// Init sets the machine up: `tlmaccess init`. With neither modes nor a token it prints the modes when the machine has some
// and otherwise asks, which it refuses to do when stdin is not a terminal, whatever stdout is.
func (m Machine) Init(ctx context.Context, args []string) error {
	modes, fl, err := parseInit(args, signer.InProcess(ctx))
	if err != nil {
		return err
	}
	switch {
	case fl.device != nil, fl.signin != nil:
		return m.add(ctx, args, []Mode{Owner}, fl)
	case len(modes) > 0:
		return m.add(ctx, args, modes, fl)
	case fl.tok.given():
		return m.addForToken(ctx, args, fl)
	}
	stored, err := m.Stored()
	if err != nil {
		return err
	}
	if len(stored) > 0 {
		m.showModes(stored)
		m.say("To add a mode, run: tlmaccess mode add MODE\n")
		return nil
	}
	if !m.Terminal {
		return ErrNoTerminal
	}
	if modes, err = m.ask(); err != nil {
		return err
	}
	return m.add(ctx, args, modes, fl)
}

// errTokenKindUnknown is `init` with a token alone whose kind has no setup to route to. It names the form of each mode that
// takes a token.
var errTokenKindUnknown = errors.New("init can't tell which mode this token is for. Run tlmaccess init agent --token-file FILE for an agent's join token, or tlmaccess init owner --token-file FILE for your account's token")

// addForToken reads the token once and sets up the mode it is for, so that the setup is given the very text that was classified
// and a token from standard input is not drained twice. Beside the helper's flags, a --token-file FILE that can't be read or
// holds no device token is refused before any helper runs.
func (m Machine) addForToken(ctx context.Context, args []string, fl initFlags) error {
	if m.IsAgentToken == nil && m.IsDeviceToken == nil {
		return errTokenKindUnknown
	}
	if fl.key.set() > 0 && fl.tok.prompt {
		return m.addForDeviceToken(ctx, args, fl, "")
	}
	text, err := m.tokenReader(fl.tok, "")()
	if err != nil {
		return err
	}
	switch {
	case m.IsDeviceToken != nil && m.IsDeviceToken(text):
		return m.addForDeviceToken(ctx, args, fl, text)
	case m.IsAgentToken == nil || !m.IsAgentToken(text):
		return errTokenKindUnknown
	case fl.key.set() > 0:
		return errHelperWithoutDeviceToken
	}
	fl.tok = tokenSource{text: text}
	return m.add(ctx, args, []Mode{Agent}, fl)
}

var (
	// errDeviceTokenOnStdin is a device token that came from standard input, where the y/N that confirms its account is read too.
	// It refuses before anything is asked or written.
	errDeviceTokenOnStdin       = usageError("a device token is confirmed with y/N, which is read from stdin, so the token can't come from stdin. Run tlmaccess init --token in a terminal, or tlmaccess init --token-file FILE")
	errHelperWithoutDeviceToken = usageError("--signer-cmd and --pub go with a device token alone. Run tlmaccess help init for the forms")
)

// addForDeviceToken is the terminal's device join, which asks the person to confirm the account. A token from stdin is
// refused, because that stream is the person's answer.
func (m Machine) addForDeviceToken(ctx context.Context, args []string, fl initFlags, text string) error {
	if fl.tok.stdin() {
		return errDeviceTokenOnStdin
	}
	if text != "" {
		fl.tok = tokenSource{text: text}
	}
	fl.device = &DeviceJoinFlags{WaitS: TerminalWaitS}
	return m.add(ctx, args, []Mode{Owner}, fl)
}

var errTokenFile = usageError("--token-file needs a file, or - for stdin. Run tlmaccess help init for the forms")

// SplitFlag cuts a flag word, "-name", "--name" or "--name=value", into its name, its value and whether it had a value.
// It is the 1 place that decides how many dashes a flag takes.
func SplitFlag(word string) (name, value string, hasValue bool) {
	return strings.Cut(strings.TrimPrefix(strings.TrimPrefix(word, "-"), "-"), "=")
}

// PassphraseFileArgs is the PATH of every --recovery-passphrase-file of args, in the order given, leaving out a value that
// is no absolute path. It judges no rule of the flag: [parseInit] holds those.
func PassphraseFileArgs(args []string) []string {
	var paths []string
	for i, a := range args {
		name, value, hasValue := SplitFlag(a)
		if name != PassphraseFileFlag || !strings.HasPrefix(a, "-") {
			continue
		}
		if !hasValue && i+1 < len(args) {
			value = args[i+1]
		}
		if filepath.IsAbs(value) {
			paths = append(paths, value)
		}
	}
	return paths
}

const maxFlagName = 20

// ShownFlag is the flag word that a refusal may repeat: "--name" when the name is a short run of lower-case letters and
// dashes, and "(not shown)" otherwise, so a token typed where a flag goes is never printed. What follows "=" is never
// shown.
func ShownFlag(word string) string {
	name, _, _ := SplitFlag(word)
	if name == "" || len(name) > maxFlagName || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz-") != "" {
		return "(not shown)"
	}
	return "--" + name
}

type tokenSource struct {
	prompt bool
	file   string
	text   string
}

func (t tokenSource) given() bool { return t.prompt || t.file != "" || t.text != "" }

// stdin is the 1 place that decides whether the token is read from standard input. A setup that also asks its questions
// there is told through [SetupInput].TokenStdin, so that it refuses before it reads.
func (t tokenSource) stdin() bool { return t.file == "-" }

// OwnerKey is the flags that make an owner's first keys from keys that an app made, with no terminal. The parser refuses some
// of them without the rest, so a setup that gets a SignerCmd gets the others as well, though it checks them anyway.
type OwnerKey struct {
	SignerCmd, ReadSignerCmd, Label, Pub string
	// RecoveryPubs are the 2 --recovery-pub files, in the order given, as an array so that the flags stay comparable.
	RecoveryPubs        [2]string
	App                 bool
	ReplaceRecoveryKeys bool
}

// errRepeatedConfirmDrops is a second --confirm-drops; the owner gives 1 yes to 1 policy.
var errRepeatedConfirmDrops = usageError("--confirm-drops comes once, with the hash of the 1 policy that the owner agrees to. Run tlmaccess help init for the forms")

// errRepeatedConfirmMethods is a second --confirm-methods; the owner gives 1 yes to 1 set of methods.
var errRepeatedConfirmMethods = usageError("--confirm-methods comes once, with the hash of the sign-in methods that the owner agrees to drop. Run tlmaccess help init for the forms")

var errThirdRecoveryPub = usageError("--recovery-pub comes exactly twice, once for each of the 2 recovery keys. Run tlmaccess help init for the forms")

// flag is the field that the flag called name sets. --recovery-pub sets the first of [OwnerKey.RecoveryPubs] that is empty,
// and the parser refuses a third before this.
func (k *OwnerKey) flag(name string) *string {
	switch name {
	case "signer-cmd":
		return &k.SignerCmd
	case "read-signer-cmd":
		return &k.ReadSignerCmd
	case "label":
		return &k.Label
	case "pub":
		return &k.Pub
	case "recovery-pub":
		if k.RecoveryPubs[0] == "" {
			return &k.RecoveryPubs[0]
		}
		return &k.RecoveryPubs[1]
	}
	return nil
}

func (k OwnerKey) set() int {
	return countGiven(k.SignerCmd, k.ReadSignerCmd, k.Label, k.Pub, k.RecoveryPubs[0], k.RecoveryPubs[1])
}

// ConfirmedAccount is the account that the owner confirmed in the app, passed by the 3 --confirm-* flags in place of the
// y/N. A setup checks the token against all 3, so that a value that is missing is a mismatch and never a wildcard.
type ConfirmedAccount struct{ Tenant, URL, Pin string }

func (c ConfirmedAccount) Given() bool { return c.set() > 0 }

func (c *ConfirmedAccount) flag(name string) *string {
	switch name {
	case "confirm-tenant":
		return &c.Tenant
	case "confirm-url":
		return &c.URL
	case "confirm-pin":
		return &c.Pin
	}
	return nil
}

func (c ConfirmedAccount) set() int { return countGiven(c.Tenant, c.URL, c.Pin) }

func countGiven(values ...string) int {
	n := 0
	for _, v := range values {
		if v != "" {
			n++
		}
	}
	return n
}

// app, device and signin are pointers so that initFlags stays comparable, which [callFormRefusal], [deviceFormRefusal],
// [signinJoinFormRefusal] and [dropFormRefusal] rely on to refuse any flag that they do not know.
type initFlags struct {
	tok         tokenSource
	key         OwnerKey
	confirm     ConfirmedAccount
	json        bool
	recover     bool
	recoverKey  string
	recoverFrom string
	app         *RecoverAppFlags
	device      *DeviceJoinFlags
	dropAccount bool
	local       bool
	signUp      *SignUpFlags
	signin      *SigninJoinFlags
}

func (f *initFlags) signinFlags() *SigninJoinFlags {
	if f.signin == nil {
		f.signin = &SigninJoinFlags{}
	}
	return f.signin
}

var errSigninJoinForm = usageError("--join-signin runs as --begin --label LABEL --confirm-url U --confirm-pin P --console ORIGIN --json, with" +
	" --signer-cmd, --read-signer-cmd and --pub outside a call, as --finish with --app-code-stdin outside a call or --app-code-file PATH" +
	" in one and --json, as --finish --confirm-tenant T --json, or as --finish --json with at most 1 of --code-stdin or --scan-stdin" +
	" outside a call and --code-file PATH or --scan-file PATH in one. Run tlmaccess help init for the forms")

// signinJoinFormRefusal is the rule for the sign-in join's forms, which only the app runs, each with --json. The begin takes
// no --confirm-tenant, because the sign-in names the tenant, and no recovery flag, and the finish takes either the code flag
// of its setting ([localstate.AppCodeFlags]) or --confirm-tenant and nothing else. Its messages repeat no value.
func signinJoinFormRefusal(modes []Mode, fl initFlags, inCall bool) error {
	f := *fl.signin
	if len(modes) > 0 || !fl.json || f.Begin == f.Finish {
		return errSigninJoinForm
	}
	if f.Finish {
		return signinJoinFinishRefusal(fl, inCall)
	}
	keys := OwnerKey{SignerCmd: fl.key.SignerCmd, ReadSignerCmd: fl.key.ReadSignerCmd, Pub: fl.key.Pub}
	begin := initFlags{key: OwnerKey{SignerCmd: keys.SignerCmd, ReadSignerCmd: keys.ReadSignerCmd, Pub: keys.Pub, Label: fl.key.Label},
		confirm: ConfirmedAccount{URL: fl.confirm.URL, Pin: fl.confirm.Pin}, json: fl.json,
		signin: &SigninJoinFlags{Begin: true, Console: f.Console}}
	switch {
	case !flagsEqual(fl, begin):
		return errSigninJoinForm
	case !names.ValidAccount(fl.key.Label):
		return usageError("--label names the new device by a label, which starts with a lower-case letter or _ and has up to 32 letters, digits, - and _. Run tlmaccess help init for the forms")
	case fl.confirm.URL == "" || fl.confirm.Pin == "" || f.Console == "":
		return usageError("--begin needs --confirm-url, --confirm-pin and --console together. Run tlmaccess help init for the forms")
	case inCall && keys.set() > 0, !inCall && keys.set() < 3:
		return errSigninJoinForm
	}
	return nil
}

func signinJoinFinishRefusal(fl initFlags, inCall bool) error {
	f := *fl.signin
	code := f.AppCodeStdin || f.AppCodeFile != ""
	if !code && fl.confirm.Tenant == "" {
		return signinJoinInputRefusal(fl, inCall)
	}
	finish := initFlags{json: true, signin: &SigninJoinFlags{Finish: true, AppCodeStdin: f.AppCodeStdin, AppCodeFile: f.AppCodeFile}}
	if !code {
		finish.confirm.Tenant = fl.confirm.Tenant
	}
	switch {
	case !flagsEqual(fl, finish) || code == (fl.confirm.Tenant != ""):
		return errSigninJoinForm
	case f.AppCodeStdin && f.AppCodeFile != "":
		return usageError("--finish takes 1 of --app-code-stdin and --app-code-file. Run tlmaccess help init for the forms")
	}
	if err := localstate.AppCodeFlags.Check(f.AppCodeStdin, f.AppCodeFile != "", inCall); err != nil {
		return usageError(err.Error())
	}
	return nil
}

// signinJoinInputRefusal is the rule for a finish after the request was sent, which takes at most 1 input: the typed
// confirmation by its code flag ([SigninJoinConfirmFlags]) or a scan ([ScanSettingRefusal]). The confirmation crosses only
// by typing or by the scan, so flags of compare and confirm or of the role swap's Approve are refused as unknown flags.
func signinJoinInputRefusal(fl initFlags, inCall bool) error {
	f := *fl.signin
	given := 0
	for _, set := range []bool{f.CodeStdin, f.CodeFile != "", f.ScanStdin, f.ScanFile != ""} {
		if set {
			given++
		}
	}
	later := initFlags{json: true, signin: &SigninJoinFlags{Finish: true, CodeStdin: f.CodeStdin, CodeFile: f.CodeFile, ScanStdin: f.ScanStdin, ScanFile: f.ScanFile}}
	switch {
	case !flagsEqual(fl, later):
		return errSigninJoinForm
	case given > 1:
		return usageError("--finish takes 1 input at a time: --code-stdin, --code-file, --scan-stdin or --scan-file. Run tlmaccess help init for the forms")
	}
	if err := SigninJoinConfirmFlags.Check(f.CodeStdin, f.CodeFile != "", inCall); err != nil {
		return usageError(err.Error())
	}
	if err := ScanSettingRefusal(f.ScanStdin, f.ScanFile, inCall); err != nil {
		return usageError(err.Error())
	}
	return nil
}

func flagsEqual(a, b initFlags) bool {
	as, bs := *a.signin, *b.signin
	a.signin, b.signin = nil, nil
	return a == b && as == bs
}

// takeSigninSignUpFlags moves the flags that the sign-in join shares with the sign-up's forms into the sign-in join's, and
// refuses the sign-up's other flags beside a sign-in join. The parser has already held each of them to its rule.
func (f *initFlags) takeSigninSignUpFlags() error {
	if f.signUp == nil {
		return nil
	}
	s := *f.signUp
	if s.Service != "" || s.Pin != "" || len(s.PassphraseFiles) > 0 || s.KeyOut != "" || s.RecoveryKey != "" {
		return errSigninJoinForm
	}
	f.signin.Begin, f.signin.Finish = s.Form == SignUpBegin, s.Form == SignUpFinish
	f.signin.Console, f.signin.AppCodeStdin, f.signin.AppCodeFile = s.Console, s.CodeStdin, s.CodeFile
	f.signUp = nil
	return nil
}

func (f *initFlags) takeSigninScan() error {
	if f.device == nil {
		return nil
	}
	if f.device.File != "" || f.device.WaitS != 0 {
		return errSigninJoinForm
	}
	f.signin.ScanStdin, f.signin.ScanFile, f.device = f.device.ScanStdin, f.device.ScanFile, nil
	return nil
}

func (f *initFlags) signUpFlags() *SignUpFlags {
	if f.signUp == nil {
		f.signUp = &SignUpFlags{}
	}
	return f.signUp
}

func (f initFlags) appSignUp() bool { return f.signUp != nil && f.signUp.Form != "" }

func (f *initFlags) deviceFlags() *DeviceJoinFlags {
	if f.device == nil {
		f.device = &DeviceJoinFlags{}
	}
	return f.device
}

var (
	errRepeatedDeviceFlag = usageError("--device-token-file, --wait-s and --scan-file each come once. Run tlmaccess help init for the forms")
	errWaitS              = usageError(fmt.Sprintf("--wait-s takes a whole number of seconds from %d to %d. Run tlmaccess help init for the forms", MinWaitS, MaxWaitS))
	errScanFileRelative   = usageError("--scan-file takes an absolute path. Run tlmaccess help init for the forms")
)

// deviceFlag reads --device-token-file, --scan-file or --wait-s at args[i] and returns the index of the last word that it
// used. Its refusals repeat no value.
func (f *initFlags) deviceFlag(args []string, i int, name, value string, hasValue bool) (int, error) {
	value, i, err := flagValue(args, i, value, hasValue, usageError("--"+name+" needs a value. Run tlmaccess help init for the forms"))
	if err != nil {
		return i, err
	}
	device := f.deviceFlags()
	switch name {
	case "device-token-file":
		if device.File != "" {
			return i, errRepeatedDeviceFlag
		}
		device.File = value
		return i, nil
	case "scan-file":
		switch {
		case device.ScanFile != "":
			return i, errRepeatedDeviceFlag
		case !filepath.IsAbs(value):
			// The app's working directory is not this run's, so a relative PATH would name another file.
			return i, errScanFileRelative
		}
		device.ScanFile = value
		return i, nil
	}
	if device.WaitS != 0 {
		return i, errRepeatedDeviceFlag
	}
	// ParseUint takes digits alone, so a sign, a fraction and a unit are refused along with numbers out of range.
	n, err := strconv.ParseUint(value, 10, 16)
	if err != nil || n < MinWaitS || n > MaxWaitS {
		return i, errWaitS
	}
	device.WaitS = int(n)
	return i, nil
}

var (
	errSignUpTwoForms     = usageError("init owner takes 1 of --begin and --finish. Run tlmaccess help init for the forms")
	errRepeatedSignUp     = usageError("each flag of the sign-up comes once. Run tlmaccess help init for the forms")
	errSignUpPathRelative = usageError("--app-code-file, --recovery-passphrase-file, --recovery-key-out and --recovery-key take an absolute path. Run tlmaccess help init for the forms")
)

// signUpFlag reads a sign-up flag that takes a value at args[i]. Each comes once but --recovery-passphrase-file, whose every
// PATH is kept in the order given, because the setup that takes the files refuses a repeat after it has removed each of them.
// A PATH is absolute, because the app's working directory is not this run's, and its refusals repeat no value.
func (f *initFlags) signUpFlag(args []string, i int, name, value string, hasValue bool) (int, error) {
	value, i, err := flagValue(args, i, value, hasValue, usageError("--"+name+" needs a value. Run tlmaccess help init for the forms"))
	if err != nil {
		return i, err
	}
	field := f.signUpFlags().flag(name)
	switch {
	case field == nil && name != PassphraseFileFlag:
		return i, usageError(fmt.Sprintf("unknown flag %s. Run tlmaccess help init to list the flags", ShownFlag("--"+name)))
	case field != nil && *field != "":
		return i, errRepeatedSignUp
	case pathFlag(name) && !filepath.IsAbs(value):
		return i, errSignUpPathRelative
	case field == nil:
		f.signUp.PassphraseFiles = append(f.signUp.PassphraseFiles, value)
		return i, nil
	}
	*field = value
	return i, nil
}

func (f *initFlags) appFlags() *RecoverAppFlags {
	if f.app == nil {
		f.app = &RecoverAppFlags{}
	}
	return f.app
}

// appRecover is whether the words ask for the app's form of --recover, which is a --recover with any flag that only that
// form takes. A --recover with none of them is the terminal's form, which [recoverRefusal] refuses with --json.
func (f initFlags) appRecover() bool {
	return f.recover && (f.key.set() > 0 || f.app != nil)
}

func (f *initFlags) valueFlag(name string) *string {
	switch name {
	case "key":
		return &f.recoverKey
	case "from":
		return &f.recoverFrom
	}
	if p := f.key.flag(name); p != nil {
		return p
	}
	return f.confirm.flag(name)
}

// flagValue is the value of the flag at args[i], written --name=value or --name value, and the index of the last word
// that it used. missing is the refusal for a flag with no value or an empty one, which never holds what was typed.
func flagValue(args []string, i int, value string, hasValue bool, missing error) (string, int, error) {
	if !hasValue {
		if i++; i == len(args) {
			return "", i, missing
		}
		value = args[i]
	}
	if value == "" {
		return "", i, missing
	}
	return value, i, nil
}

// parseInit reads the words after init but not the token itself. A word that is no mode is refused without being repeated, because it may be a token on the command line,
// and so is a value after --token. A recovering device is never given an account's token, because only the device that makes an account may sign its first policy.
func parseInit(args []string, inCall bool) (modes []Mode, fl initFlags, err error) {
	tokens := 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, value, hasValue := SplitFlag(a)
		valueFlag := fl.valueFlag(name)
		switch mode, isMode := ParseMode(a); {
		case isMode:
			modes = appendNew(modes, mode)
		case !strings.HasPrefix(a, "-"):
			return nil, initFlags{}, errNotAMode
		case name == "recover" && !hasValue:
			modes, fl.recover = appendNew(modes, Owner), true
		case name == "json" && !hasValue:
			fl.json = true
		case name == "drop-account" && !hasValue:
			fl.dropAccount = true
		case name == "local" && !hasValue:
			fl.local = true
		case name == "drop-carry" && !hasValue:
			fl.appFlags().DropCarry = true
		case name == "fresh-state" && !hasValue:
			fl.appFlags().FreshState = true
		case name == "keep-methods" && !hasValue:
			fl.appFlags().KeepMethods = true
		case name == "confirm-methods" && fl.app != nil && fl.app.ConfirmMethods != "":
			return nil, initFlags{}, errRepeatedConfirmMethods
		case name == "drop-method" || name == "confirm-methods":
			var v string
			missing := usageError("--" + name + " needs a value. Run tlmaccess help init for the forms")
			if v, i, err = flagValue(args, i, value, hasValue, missing); err != nil {
				return nil, initFlags{}, err
			}
			if name == "drop-method" {
				fl.appFlags().DropMethods = append(fl.appFlags().DropMethods, v)
			} else {
				fl.appFlags().ConfirmMethods = v
			}
		case name == "replace-recovery-keys" && !hasValue:
			fl.key.ReplaceRecoveryKeys = true
		case name == "token" && hasValue:
			return nil, initFlags{}, errTokenArgument
		case name == "token":
			tokens, fl.tok.prompt = tokens+1, true
		case name == "token-file":
			tokens++
			if fl.tok.file, i, err = flagValue(args, i, value, hasValue, errTokenFile); err != nil {
				return nil, initFlags{}, err
			}
		case name == "recovery-pub" && fl.key.RecoveryPubs[1] != "":
			return nil, initFlags{}, errThirdRecoveryPub
		case name == "confirm-drops" && fl.app != nil && fl.app.ConfirmDrops != "":
			return nil, initFlags{}, errRepeatedConfirmDrops
		case name == "lost" || name == "confirm-drops":
			var v string
			missing := usageError("--" + name + " needs a value. Run tlmaccess help init for the forms")
			if v, i, err = flagValue(args, i, value, hasValue, missing); err != nil {
				return nil, initFlags{}, err
			}
			if name == "lost" {
				fl.appFlags().Lost = append(fl.appFlags().Lost, v)
			} else {
				fl.appFlags().ConfirmDrops = v
			}
		case (name == string(SignUpBegin) || name == string(SignUpFinish)) && !hasValue:
			if fl.signUpFlags().Form != "" {
				return nil, initFlags{}, errSignUpTwoForms
			}
			fl.signUp.Form = SignUpForm(name)
		case name == localstate.AppCodeFlags.Stdin && !hasValue:
			fl.signUpFlags().CodeStdin = true
		case isSignUpFlag(name):
			if i, err = fl.signUpFlag(args, i, name, value, hasValue); err != nil {
				return nil, initFlags{}, err
			}
		case name == "join-signin" && !hasValue:
			fl.signinFlags()
		case name == "code-stdin" && !hasValue:
			fl.signinFlags().CodeStdin = true
		case name == "code-file":
			if fl.signinFlags().CodeFile, i, err = flagValue(args, i, value, hasValue, usageError("--code-file needs a value. Run tlmaccess help init for the forms")); err != nil {
				return nil, initFlags{}, err
			}
			if !filepath.IsAbs(fl.signin.CodeFile) {
				return nil, initFlags{}, usageError("--code-file takes an absolute path. Run tlmaccess help init for the forms")
			}
		case name == "scan-stdin" && !hasValue:
			fl.deviceFlags().ScanStdin = true
		case name == "device-token-file" || name == "wait-s" || name == "scan-file":
			if i, err = fl.deviceFlag(args, i, name, value, hasValue); err != nil {
				return nil, initFlags{}, err
			}
		case valueFlag != nil:
			missing := usageError("--" + name + " needs a value. Run tlmaccess help init for the forms")
			if *valueFlag, i, err = flagValue(args, i, value, hasValue, missing); err != nil {
				return nil, initFlags{}, err
			}
		default:
			return nil, initFlags{}, usageError(fmt.Sprintf("unknown flag %s. Run tlmaccess help init to list the flags", ShownFlag(a)))
		}
	}
	switch {
	case tokens > 1:
		return nil, initFlags{}, usageError("init takes 1 token. Run tlmaccess help init for the forms")
	case fl.recover && tokens > 0:
		return nil, initFlags{}, usageError("--recover takes no token. A token makes an account, and a recovering device joins one")
	}
	refusals := []error{keyFlagsRefusal(modes, fl, tokens), confirmFlagsRefusal(modes, fl, tokens), recoverRefusal(modes, fl), jsonRefusal(fl), appOnlyRefusal(fl)}
	switch {
	case fl.signin != nil:
		if err := fl.takeSigninSignUpFlags(); err != nil {
			return nil, initFlags{}, err
		}
		if err := fl.takeSigninScan(); err != nil {
			return nil, initFlags{}, err
		}
		refusals = []error{signinJoinFormRefusal(modes, fl, inCall)}
		fl.key.App = inCall
	case inCall:
		refusals = []error{callFormRefusal(modes, fl)}
		fl.key.App = true
	case fl.dropAccount:
		refusals = []error{dropFormRefusal(modes, fl)}
	case fl.local:
		if !slices.Equal(modes, []Mode{Owner}) || fl != (initFlags{local: true}) {
			refusals = []error{usageError("--local goes with owner and nothing else: tlmaccess init owner --local")}
		}
	case fl.signUp != nil:
		refusals = []error{signUpFormRefusal(modes, fl)}
	case fl.device != nil:
		refusals = []error{deviceFormRefusal(modes, fl, false)}
	case fl.appRecover():
		// SetupInput.RecoverApp carries the form's flags to its setup, so the form has them even with no --lost and no
		// --confirm-drops.
		fl.app = fl.appFlags()
		refusals = []error{appRecoverRefusal(modes, fl, *fl.app)}
	}
	for _, refusal := range refusals {
		if refusal != nil {
			return nil, initFlags{}, refusal
		}
	}
	if fl.device != nil && fl.device.WaitS == 0 {
		fl.device.WaitS = DefaultWaitS
	}
	return modes, fl, nil
}

var errCallForm = usageError("a call into the app runs init only as tlmaccess init owner --begin or --finish with --json," +
	" or as tlmaccess init --device-token-file FILE --confirm-tenant T --confirm-url U --confirm-pin P --json [--wait-s N] [--scan-file PATH], whose keys the app holds." +
	" Run the other forms of init in a terminal")

// callFormRefusal is the rule for init in a call into the app ([signer.InProcess]): its forms are the app's begin and finish
// of the sign-up ([appSignUpRefusal]) and the device-token form without its key flags ([deviceFormRefusal]). Everything else
// is refused before anything is read or written, because each reads a file that the app did not choose, or the process's
// terminal, PATH or executable. Its message repeats no value.
func callFormRefusal(modes []Mode, fl initFlags) error {
	switch {
	case fl.device != nil:
		return deviceFormRefusal(modes, fl, true)
	case fl.appSignUp():
		return appSignUpRefusal(modes, fl, true)
	}
	return errCallForm
}

// deviceFormRefusal is the rule for the device-token form: FILE, the 3 confirm flags and --json, and outside a call the 3 key
// flags with them. In a call the app's signer holds every key, so any key flag is refused, and everything else is refused because
// the form sets up an owner from the token alone. Its messages repeat no value.
func deviceFormRefusal(modes []Mode, fl initFlags, inCall bool) error {
	keys := OwnerKey{SignerCmd: fl.key.SignerCmd, ReadSignerCmd: fl.key.ReadSignerCmd, Pub: fl.key.Pub}
	switch {
	case fl.device.File == "":
		return usageError("--wait-s, --scan-stdin and --scan-file go with --device-token-file alone. Run tlmaccess help init for the forms")
	case inCall && keys.set() > 0:
		return errCallForm
	case len(modes) > 0 || fl != (initFlags{key: keys, confirm: fl.confirm, json: fl.json, device: fl.device}):
		return usageError("--device-token-file takes no mode, no --token or --token-file, no --recover, --label or --recovery-pub, and no flag of another form. Run tlmaccess help init for the forms")
	case fl.confirm.set() < 3:
		return usageError("--device-token-file needs --confirm-tenant, --confirm-url and --confirm-pin together. Run tlmaccess help init for the forms")
	case !fl.json:
		return usageError("--device-token-file needs --json, because only the app runs this form. Run tlmaccess help init for the forms")
	case !inCall && keys.set() < 3:
		return usageError("--device-token-file needs --signer-cmd, --read-signer-cmd and --pub together outside a call. Run tlmaccess help init for the forms")
	}
	if err := ScanSettingRefusal(fl.device.ScanStdin, fl.device.ScanFile, inCall); err != nil {
		return usageError(err.Error())
	}
	return nil
}

// signUpFormRefusal is the rule for the sign-up's forms, the terminal's and the app's begin and finish ([appSignUpRefusal]).
// The terminal's is owner and --service, --pin and --console together, and nothing else, because the sign-up makes the
// account that a token would name. Its messages repeat no value.
func signUpFormRefusal(modes []Mode, fl initFlags) error {
	f := *fl.signUp
	if f.Form != "" {
		return appSignUpRefusal(modes, fl, false)
	}
	switch {
	case f.appFlagsGiven():
		return usageError("--app-code-stdin, --app-code-file, --recovery-passphrase-file, --recovery-key-out and --recovery-key go with --begin or --finish. Run tlmaccess help init for the forms")
	case f.Service == "" || f.Pin == "" || f.Console == "":
		return usageError("--service, --pin and --console come together. Run tlmaccess help init for the forms")
	case fl.json:
		return usageError("--service prints no document, so --json is refused. Run tlmaccess help init for the forms")
	case !slices.Equal(modes, []Mode{Owner}) || fl != (initFlags{signUp: fl.signUp}):
		return usageError("--service, --pin and --console set up an owner alone, with no token, no key flag, no --recover and no other mode. Run tlmaccess help init for the forms")
	}
	return nil
}

// appSignUpRefusal is the rule for the app's 2 forms of the sign-up: the begin takes --service, --pin and --console together,
// and the finish none of them and exactly the 1 code flag of the setting. Outside a call neither takes a flag of the phone's
// recovery key, because a Mac anchors with its own recovery keys ([appPhoneRefusal]). Its messages repeat no value.
func appSignUpRefusal(modes []Mode, fl initFlags, inCall bool) error {
	f := *fl.signUp
	allowed := initFlags{signUp: fl.signUp, json: fl.json}
	if inCall && f.Form == SignUpBegin {
		allowed.key.Label = fl.key.Label
	}
	if !slices.Equal(modes, []Mode{Owner}) || fl != allowed {
		return usageError("init owner --begin and --finish take the owner mode and their own flags alone, with no token, no key flag and no --recover. Run tlmaccess help init for the forms")
	}
	if !fl.json {
		return usageError("init owner --begin and --finish need --json, because only the app runs them. Run tlmaccess help init for the forms")
	}
	if err := appPhoneRefusal(f, fl.key.Label != "", inCall); err != nil {
		return err
	}
	if f.Form == SignUpBegin {
		switch {
		case f.CodeStdin || f.CodeFile != "":
			return usageError("init owner --begin takes no code, which comes with --finish. Run tlmaccess help init for the forms")
		case f.Service == "" || f.Pin == "" || f.Console == "":
			return usageError("init owner --begin needs --service, --pin and --console together. Run tlmaccess help init for the forms")
		}
		return nil
	}
	if f.Service != "" || f.Pin != "" || f.Console != "" {
		return usageError("init owner --finish takes no --service, --pin or --console, because it finishes the sign-up that the begin started. Run tlmaccess help init for the forms")
	}
	return appCodeFlagRefusal(f, inCall)
}

// PhoneRecoveryFlagsRefusal is the 1 rule for the flags of the phone's software recovery key, which every command that takes
// them asks. Outside a call they are a usage error, because a Mac anchors with its own recovery keys.
func PhoneRecoveryFlagsRefusal(given, inCall bool) error {
	if given && !inCall {
		return usageError("--recovery-passphrase-file, --recovery-key-out and --recovery-key are the iPhone's, in a call from the app, because a Mac anchors with its own recovery keys")
	}
	return nil
}

// appPhoneRefusal is the rule for the flags of the phone's software recovery key: none outside a call, and in a call the
// begin's --label, --recovery-passphrase-file and --recovery-key-out together or none, and the finish's --recovery-key and
// --recovery-passphrase-file together.
func appPhoneRefusal(f SignUpFlags, label, inCall bool) error {
	passGiven := len(f.PassphraseFiles) > 0
	begin := countGiven(f.KeyOut)
	for _, given := range []bool{passGiven, label} {
		if given {
			begin++
		}
	}
	switch {
	case !inCall:
		return PhoneRecoveryFlagsRefusal(passGiven || f.KeyOut != "" || f.RecoveryKey != "", false)
	case f.Form == SignUpBegin && (f.RecoveryKey != "" || (begin != 0 && begin != 3)):
		return usageError("init owner --begin in a call takes --label, --recovery-passphrase-file and --recovery-key-out together, and a rerun takes none of them. Run tlmaccess help init for the forms")
	case f.Form == SignUpFinish && (f.KeyOut != "" || f.RecoveryKey == "" || !passGiven):
		return usageError("init owner --finish in a call takes --recovery-key FILE and --recovery-passphrase-file PATH, because the recovery key signs the sign-up. Run tlmaccess help init for the forms")
	}
	return nil
}

func appCodeFlagRefusal(f SignUpFlags, inCall bool) error {
	code := localstate.AppCodeFlags
	if err := code.Check(f.CodeStdin, f.CodeFile != "", inCall); err != nil {
		return usageError(err.Error() + ". Run tlmaccess help init for the forms")
	}
	if f.CodeStdin == (f.CodeFile != "") {
		return usageError(fmt.Sprintf("init owner --finish takes the code with --%s outside a call into the app and --%s in one. Run tlmaccess help init for the forms", code.Stdin, code.File))
	}
	return nil
}

var errDropAccountForm = usageError("--drop-account takes owner, --signer-cmd, --read-signer-cmd, --label and --pub together, and --json beside them," +
	" with no token, no --recovery-pub and no flag of another form. Run tlmaccess help init for the forms")

// dropFormRefusal is the rule for the drop of an account: the owner mode alone, the 4 key flags of the key step together, and --json, which may be left out. A token is
// refused, because the drop ends waiting for the token of an account that the operator has yet to make, so no token given beside it can be that one.
func dropFormRefusal(modes []Mode, fl initFlags) error {
	keys := OwnerKey{SignerCmd: fl.key.SignerCmd, ReadSignerCmd: fl.key.ReadSignerCmd, Label: fl.key.Label, Pub: fl.key.Pub}
	if !slices.Equal(modes, []Mode{Owner}) || keys.set() < 4 || fl != (initFlags{key: keys, json: fl.json, dropAccount: true}) {
		return errDropAccountForm
	}
	return nil
}

// keyFlagsRefusal is the rule for the flags of an app's key: the 4 key flags and the 2 --recovery-pub come together, and they
// set up an owner alone, with no token, no --recover and no other mode. --replace-recovery-keys comes with all 6 of them, and
// with the same limits. Its messages repeat no value.
func keyFlagsRefusal(modes []Mode, fl initFlags, tokens int) error {
	switch set := fl.key.set(); {
	case fl.key.ReplaceRecoveryKeys && set < 6:
		return usageError("--replace-recovery-keys goes with --signer-cmd, --read-signer-cmd, --label, --pub and --recovery-pub twice. Run tlmaccess help init for the forms")
	case set == 0, helperOfDeviceJoin(modes, fl, tokens):
		return nil
	case set < 6:
		return usageError("--signer-cmd, --read-signer-cmd, --label, --pub and --recovery-pub twice come together. Run tlmaccess help init for the forms")
	case tokens > 0 || fl.recover || !slices.Equal(modes, []Mode{Owner}):
		return usageError("--signer-cmd, --read-signer-cmd, --label, --pub and --recovery-pub set up an owner alone, with no token, no --recover and no other mode. Run tlmaccess help init for the forms")
	}
	return nil
}

// helperOfDeviceJoin is whether the words are a token with `--signer-cmd CMD --pub FILE` and nothing else. The parser does
// not read the token, so it lets the form through, and [Machine.addForToken] or the join refuses a token of any other kind.
func helperOfDeviceJoin(modes []Mode, fl initFlags, tokens int) bool {
	helper := OwnerKey{SignerCmd: fl.key.SignerCmd, Pub: fl.key.Pub}
	return tokens == 1 && len(modes) == 0 && helper.set() == 2 && fl == initFlags{tok: fl.tok, key: helper}
}

// confirmFlagsRefusal is the rule for the flags of a confirmed account: the 3 confirm flags come together and take the
// account token of an owner alone. A recovery takes the same flags with no token, and [recoverRefusal] holds the rest of
// its form.
func confirmFlagsRefusal(modes []Mode, fl initFlags, tokens int) error {
	switch set := fl.confirm.set(); {
	case set == 0, set == 3 && fl.recover:
		return nil
	case set < 3:
		return usageError("--confirm-tenant, --confirm-url and --confirm-pin come together. Run tlmaccess help init for the forms")
	case tokens == 0 || !slices.Equal(modes, []Mode{Owner}):
		return usageError("--confirm-tenant, --confirm-url and --confirm-pin go with the account token of an owner alone, given with --token or --token-file, and with no other mode. Run tlmaccess help init for the forms")
	}
	return nil
}

// recoverRefusal is the rule for --recover and --key: a recovery sets up an owner alone from the key file that --key names and
// the account that the 3 confirm flags name, and prints no document. --key means nothing without --recover. Its messages
// repeat no value.
func recoverRefusal(modes []Mode, fl initFlags) error {
	switch {
	case !fl.recover && (fl.recoverKey != "" || fl.recoverFrom != ""):
		return usageError("--key and --from go with --recover alone. Run tlmaccess help init for the forms")
	case !fl.recover:
		return nil
	case !slices.Equal(modes, []Mode{Owner}):
		return usageError("--recover sets up an owner alone, with no other mode. Run tlmaccess help init for the forms")
	case fl.recoverFrom != "" && (fl.recoverKey == "" || fl.confirm.set() > 0):
		return usageError("--recover --from BACKUP takes --key FILE, the recovery key's file, and no --confirm flag, because the backup names the account. Run tlmaccess help init for the forms")
	case fl.recoverFrom == "" && (fl.recoverKey == "" || fl.confirm.set() < 3):
		return usageError("--recover needs --key FILE, the backup key's file, and --confirm-tenant, --confirm-url and --confirm-pin, the account to recover. Run tlmaccess help init for the forms")
	case fl.json:
		return usageError("--recover prints no document without the app's flags, so --json is refused. Run tlmaccess help init for the forms")
	}
	return nil
}

var errAppRecoverForm = usageError("the app's form of --recover takes --key, --signer-cmd, --read-signer-cmd, --label, --pub, --confirm-tenant, --confirm-url, --confirm-pin and --json together, and --lost, --confirm-drops, --drop-carry, --fresh-state, --drop-method, --keep-methods and --confirm-methods beside them. Run tlmaccess help init for the forms")

// appRecoverRefusal is the rule for the app's form of --recover ([initFlags.appRecover]): it sets up an owner alone and
// takes no --recovery-pub and no --replace-recovery-keys, because the account has its recovery keys already. --drop-carry
// never comes with --confirm-drops, so that 1 run makes 1 choice. The rules of the files and of LABEL need the files, so
// the setup holds them.
func appRecoverRefusal(modes []Mode, fl initFlags, app RecoverAppFlags) error {
	switch {
	case !slices.Equal(modes, []Mode{Owner}):
		return usageError("--recover sets up an owner alone, with no other mode. Run tlmaccess help init for the forms")
	case fl.key.RecoveryPubs != [2]string{} || fl.key.ReplaceRecoveryKeys:
		return usageError("the app's form of --recover takes no --recovery-pub and no --replace-recovery-keys, because the account has its recovery keys already. Run tlmaccess help init for the forms")
	case countGiven(fl.recoverKey, fl.key.SignerCmd, fl.key.ReadSignerCmd, fl.key.Label, fl.key.Pub) < 5 || fl.confirm.set() < 3 || !fl.json:
		return errAppRecoverForm
	case slices.ContainsFunc(app.Lost, func(label string) bool { return !names.ValidAccount(label) }):
		return usageError("--lost names a device by its label, which starts with a lower-case letter or _ and has up to 32 letters, digits, - and _. Run tlmaccess help init for the forms")
	case len(slices.Compact(slices.Sorted(slices.Values(app.Lost)))) < len(app.Lost):
		return usageError("--lost names each device once. Run tlmaccess help init for the forms")
	case app.ConfirmDrops != "" && !names.ValidPreviousHash(app.ConfirmDrops):
		return usageError("--confirm-drops takes the hash of the drops' policy, which is sha256: and 64 lower-case hexadecimal digits. Run tlmaccess help init for the forms")
	case app.DropCarry && app.ConfirmDrops != "":
		return usageError("--drop-carry builds new drops and --confirm-drops signs the recorded ones, so a run takes 1 of them. Run tlmaccess help init for the forms")
	}
	return methodFlagsRefusal(app)
}

// methodFlagsRefusal is the rule for the flags that answer the wait `sign-in-methods`: --keep-methods comes with no
// --drop-method, and --confirm-methods agrees to the methods that the --drop-method flags name, so it comes only with them.
func methodFlagsRefusal(app RecoverAppFlags) error {
	switch {
	case slices.ContainsFunc(app.DropMethods, func(id string) bool { return !names.ValidHex16(id) }):
		return usageError("--drop-method takes the id of a sign-in method, which is 32 lower-case hexadecimal digits. Run tlmaccess help init for the forms")
	case len(slices.Compact(slices.Sorted(slices.Values(app.DropMethods)))) < len(app.DropMethods):
		return usageError("--drop-method names each sign-in method once. Run tlmaccess help init for the forms")
	case app.KeepMethods && len(app.DropMethods) > 0:
		return usageError("--keep-methods keeps every sign-in method and --drop-method drops one, so a run takes 1 of them. Run tlmaccess help init for the forms")
	case app.ConfirmMethods != "" && !names.ValidPreviousHash(app.ConfirmMethods):
		return usageError("--confirm-methods takes the hash of the sign-in methods to drop, which is sha256: and 64 lower-case hexadecimal digits. Run tlmaccess help init for the forms")
	case app.ConfirmMethods != "" && len(app.DropMethods) == 0:
		return usageError("--confirm-methods agrees to the sign-in methods that --drop-method names, so it comes with them. Run tlmaccess help init for the forms")
	}
	return nil
}

// appOnlyRefusal is the rule for the flags that only the app's form of --recover takes, on any other form. It repeats no
// value.
func appOnlyRefusal(fl initFlags) error {
	if fl.app != nil {
		return usageError("--lost, --confirm-drops, --drop-carry, --fresh-state, --drop-method, --keep-methods and --confirm-methods belong to the app's form of --recover alone. Run tlmaccess help init for the forms")
	}
	return nil
}

func jsonRefusal(fl initFlags) error {
	if fl.json && fl.key.set() == 0 && fl.confirm.set() == 0 {
		return usageError("--json goes with --signer-cmd, --read-signer-cmd, --label, --pub and --recovery-pub, or with --confirm-tenant, --confirm-url and --confirm-pin, because init prints no document without them. Run tlmaccess help init for the forms")
	}
	return nil
}

// MaxToken is the most that init reads as a token, far above the longest one, so that a file that is not a token is
// refused for its size and never read whole.
const MaxToken = agentdoc.MaxToken

// tokenMode is the 1 mode of asked that a token belongs to, or "" when init was given none. An agent's token and a
// server's outrank the account token, because `init owner agent --token-file F` carries the agent's join token.
func tokenMode(asked []Mode, src tokenSource) Mode {
	if !src.given() {
		return ""
	}
	for _, mode := range []Mode{Agent, Server, Owner} {
		if slices.Contains(asked, mode) {
			return mode
		}
	}
	return ""
}

// tokenReader reads the token of mode from src, or is nil when init was given none. A refusal never repeats what was read.
func (m Machine) tokenReader(src tokenSource, mode Mode) func() (string, error) {
	if !src.given() {
		return nil
	}
	return func() (string, error) {
		var raw []byte
		var err error
		switch {
		case src.text != "":
			return src.text, nil
		case src.prompt && !m.Terminal:
			return "", usageError("--token asks in a terminal, and this is not one. Put the token in a file and run " + tokenFileForm(mode))
		case src.prompt:
			raw, err = m.ReadSecret("Token: ")
		case src.stdin():
			raw, err = io.ReadAll(io.LimitReader(m.In, MaxToken+1))
		default:
			raw, err = readFileCapped(src.file)
		}
		if err != nil {
			return "", err
		}
		if len(raw) > MaxToken {
			return "", usageError(fmt.Sprintf("that is over %d bytes, which no token is", MaxToken))
		}
		return strings.TrimSpace(string(raw)), nil
	}
}

func tokenFileForm(mode Mode) string {
	if mode == "" {
		return "tlmaccess init agent --token-file FILE for an agent's join token, or tlmaccess init owner --token-file FILE for your account's token"
	}
	return fmt.Sprintf("tlmaccess init %s --token-file FILE", mode)
}

// readFileCapped reads at most MaxToken+1 bytes of path. Its error leaves out the path and the reason, because a token
// typed where a file goes would otherwise be repeated.
func readFileCapped(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the file the person named after --token-file
	if err != nil {
		return nil, errTokenUnreadable
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, MaxToken+1))
	if err != nil {
		return nil, errTokenUnreadable
	}
	return raw, nil
}

var errTokenUnreadable = usageError("the token file can't be read. Check its path and its permissions")

func ParseMode(word string) (Mode, bool) {
	mode := Mode(strings.ToLower(word))
	return mode, slices.Contains(Modes(), mode)
}

func appendNew(modes []Mode, mode Mode) []Mode {
	if slices.Contains(modes, mode) {
		return modes
	}
	return append(modes, mode)
}

// ask prints the question and reads answers until one is good, and gives up when stdin ends.
func (m Machine) ask() ([]Mode, error) {
	m.say("%s%s\n", question, m.muted(questionNote))
	in := bufio.NewReader(m.In)
	for {
		m.say("> ")
		line, err := in.ReadString('\n')
		if modes, ok := parseAnswer(line); ok {
			return modes, nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, usageError("no answer was given. Run tlmaccess init again")
			}
			return nil, err
		}
		m.say("%s", badAnswer)
	}
}

func parseAnswer(line string) ([]Mode, bool) {
	words := strings.Fields(line)
	var modes []Mode
	for _, w := range words {
		mode, isMode := ParseMode(w)
		if n := strings.Index("123", w); len(w) == 1 && n >= 0 {
			mode, isMode = Modes()[n], true
		}
		if !isMode {
			return nil, false
		}
		modes = appendNew(modes, mode)
	}
	return modes, len(words) > 0
}

// muted dims a line only when stdout is a terminal, so that `tlmaccess init | tee log` writes no escape codes into the
// pipe, and not when NO_COLOR asks for plain output.
func (m Machine) muted(s string) string {
	if !m.StdoutTerminal || m.Getenv("NO_COLOR") != "" || m.Getenv("TERM") == "dumb" {
		return s
	}
	return "\x1b[2m" + s + "\x1b[0m"
}
