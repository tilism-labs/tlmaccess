package machine

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/signer"
)

const recoverCall Mode = "recover"

type rig struct {
	m      Machine
	out    *strings.Builder
	calls  []Mode
	inputs []SetupInput
	paths  localstate.Paths
}

func newRig(t *testing.T, terminal bool, input string, stored Stored) *rig {
	t.Helper()
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	r := &rig{out: &strings.Builder{}, m: New(getenv)}
	r.m.Terminal = terminal
	r.m.In, r.m.Out = strings.NewReader(input), r.out
	for _, mode := range Modes() {
		r.m.Setups[mode] = func(_ context.Context, in SetupInput) error {
			r.calls = append(r.calls, mode)
			r.inputs = append(r.inputs, in)
			return nil
		}
	}
	r.m.Recover = func(_ context.Context, in SetupInput) error {
		r.calls = append(r.calls, recoverCall)
		r.inputs = append(r.inputs, in)
		return nil
	}
	var err error
	if r.paths, err = r.m.paths(); err != nil {
		t.Fatal(err)
	}
	if stored != nil {
		if err := Write(r.paths.Mode, stored); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

var appKeyFlags = []string{"--signer-cmd", "S", "--read-signer-cmd", "R", "--label", "mac", "--pub", "F", "--recovery-pub", "R1.pub", "--recovery-pub", "R2.pub"}

var dropFlags = append([]string{"owner", "--drop-account", "--json"}, appKeyFlags[:8]...)

var appBeginFlags = []string{"owner", "--begin", "--service", "U", "--pin", "P", "--console", "C"}

var phoneKeyFlags = []string{"--label", "phone", "--recovery-passphrase-file", "/p", "--recovery-key-out", "/k"}

var confirmFlags = []string{"--confirm-tenant", "T", "--confirm-url", "U", "--confirm-pin", "P"}

var recoverArgs = append([]string{"--recover", "--key", "F"}, confirmFlags...)

func TestInit(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		terminal bool
		input    string
		stored   Stored
		call     bool
		calls    []Mode
		says     string
		err      error
		errSays  string
	}{
		{name: "a named mode runs its setup", args: []string{"owner"}, calls: []Mode{Owner}},
		{name: "setups run owner, server, agent whatever the order given", args: []string{"agent", "--token-file", "-", "server", "owner"}, calls: []Mode{Owner, Server, Agent}},
		{name: "--recover runs the recovery and never the owner setup", args: recoverArgs, calls: []Mode{recoverCall}},
		{name: "numbers answer the question", terminal: true, input: "1 2\n", calls: []Mode{Owner, Agent}, says: "3  Server  people and agents log in to this machine through Tilism Access\n"},
		{name: "typed words answer it too", terminal: true, input: "Owner server\n", calls: []Mode{Owner, Server}},
		{name: "a bad answer is asked again", terminal: true, input: "9\nowner x\n\n3\n", calls: []Mode{Server},
			says: "Type one or more numbers from 1 to 3, separated by spaces.\n> "},
		{name: "plain init on a machine with modes prints them", stored: Stored{Owner: Done, Agent: Started}, says: "This machine: owner, agent\nTo add a mode, run: tlmaccess mode add MODE\n"},
		{name: "a done mode is not run again", args: []string{"owner"}, stored: Stored{Owner: Done}, says: "already set up as owner"},
		{name: "a done owner refuses the owner's token, which the device-token form's skip of done modes does not reach", args: []string{"owner", "--token-file", "F"}, stored: Stored{Owner: Done}, err: ErrUsage},
		{name: "a mode whose setup started runs again", args: []string{"owner"}, stored: Stored{Owner: Started}, calls: []Mode{Owner}},
		{name: "without a terminal init refuses to ask", err: ErrNoTerminal},
		{name: "an answer that never comes gives up", terminal: true, err: ErrUsage},
		{name: "a token goes with the owner mode", args: []string{"owner", "--token"}, calls: []Mode{Owner}},
		{name: "--local runs the owner setup", args: []string{"owner", "--local"}, calls: []Mode{Owner}},
		{name: "--local takes no token", args: []string{"owner", "--local", "--token"}, err: ErrUsage, errSays: "--local goes with owner and nothing else"},
		{name: "--local sets up no agent", args: []string{"agent", "--local"}, err: ErrUsage, errSays: "--local goes with owner and nothing else"},
		{name: "a recovering device takes no token", args: []string{"--recover", "--token-file", "F"}, err: ErrUsage},
		{name: "1 token only", args: []string{"agent", "--token", "--token-file", "F"}, err: ErrUsage},
		{name: "an unknown flag", args: []string{"--bogus"}, err: ErrUsage},
		{name: "the file after --token-file is a file even when it is named like a mode", args: []string{"agent", "--token-file", "owner"}, calls: []Mode{Agent}},
		{name: "--token-file needs a file", args: []string{"agent", "--token-file"}, err: ErrUsage},
		{name: "an app's key and --json set up an owner", args: append([]string{"owner", "--json"}, appKeyFlags...), calls: []Mode{Owner}},
		{name: "the app's key flags come together", args: []string{"owner", "--signer-cmd", "S", "--label", "mac"}, err: ErrUsage},
		{name: "the app's key flags need the recovery keys, which an app built before them leaves out", args: append([]string{"owner", "--json"}, appKeyFlags[:8]...),
			err: ErrUsage, errSays: "--recovery-pub twice come together"},
		{name: "--signer-cmd needs --read-signer-cmd, which an app built before it leaves out",
			args: []string{"owner", "--json", "--signer-cmd", "S", "--label", "mac", "--pub", "F", "--recovery-pub", "R1.pub", "--recovery-pub", "R2.pub"},
			err:  ErrUsage, errSays: "--read-signer-cmd"},
		{name: "--read-signer-cmd on the account token's form", args: append([]string{"owner", "--token-file", "F", "--read-signer-cmd", "R"}, confirmFlags...), err: ErrUsage},
		{name: "a third --recovery-pub", args: append([]string{"owner"}, append(appKeyFlags, "--recovery-pub", "R3.pub")...), err: errThirdRecoveryPub},
		{name: "a key flag needs a value", args: []string{"owner", "--signer-cmd", "S", "--label", "mac", "--pub"}, err: ErrUsage},
		{name: "the app's key flags take no token", args: append([]string{"owner", "--token-file", "F"}, appKeyFlags...), err: ErrUsage},
		{name: "the app's key flags set up no other mode", args: append([]string{"owner", "agent"}, appKeyFlags...), err: ErrUsage},
		{name: "the app's key flags need the owner named", args: appKeyFlags, err: ErrUsage},
		{name: "the app's key flags don't recover", args: append([]string{"--recover"}, appKeyFlags...), err: ErrUsage},
		{name: "--json has no document without the app's key", args: []string{"owner", "--json"}, err: ErrUsage},
		{name: "the drop of an account takes no token", args: append(slices.Clone(dropFlags), "--token-file", "F"), err: errDropAccountForm},
		{name: "the drop of an account takes no replacement of the recovery keys", args: append(slices.Clone(dropFlags), "--replace-recovery-keys"), err: errDropAccountForm},
		{name: "the sign-up runs the owner setup", args: []string{"owner", "--service", "U", "--pin", "P", "--console", "C"}, calls: []Mode{Owner}},
		{name: "the sign-up takes no token", args: []string{"owner", "--service", "U", "--pin", "P", "--console", "C", "--token-file", "F"}, err: ErrUsage, errSays: "--service, --pin and --console set up an owner alone"},
		{name: "a sign-up flag comes once", args: []string{"owner", "--service", "U", "--pin", "P", "--console", "C", "--pin", "Q"}, err: ErrUsage, errSays: "each flag of the sign-up comes once"},
		{name: "the app's begin runs the owner setup over a done owner", args: append(slices.Clone(appBeginFlags), "--json"), stored: Stored{Owner: Done}, calls: []Mode{Owner}},
		{name: "the app's begin takes no key flag", args: append(slices.Clone(appBeginFlags), "--json", "--signer-cmd", "S"), err: ErrUsage, errSays: "their own flags alone"},
		{name: "the app's finish names no service", args: []string{"owner", "--finish", "--service", "U", "--app-code-stdin", "--json"}, err: ErrUsage, errSays: "takes no --service"},
		{name: "the app's finish outside a call takes no code file", args: []string{"owner", "--finish", "--app-code-file", "/run/code", "--json"}, err: ErrUsage, errSays: "--app-code-file is for a call"},
		{name: "a call runs the phone's begin", args: append(slices.Clone(appBeginFlags), append(phoneKeyFlags, "--json")...), call: true, calls: []Mode{Owner}},
		{name: "a begin in a call refuses a repeated --recovery-passphrase-file whose 2nd PATH is relative", args: append(slices.Clone(appBeginFlags), append(slices.Clone(phoneKeyFlags), "--recovery-passphrase-file", "rel", "--json")...), call: true, err: ErrUsage, errSays: "take an absolute path"},
		{name: "a call's first begin needs the passphrase file", args: append(slices.Clone(appBeginFlags), "--label", "phone", "--recovery-key-out", "/k", "--json"), call: true, err: ErrUsage, errSays: "together"},
		{name: "a call's finish needs the recovery key file", args: []string{"owner", "--finish", "--app-code-file", "/c", "--recovery-passphrase-file", "/p", "--json"}, call: true, err: ErrUsage, errSays: "--recovery-key FILE"},
		{name: "the phone's flags are refused outside a call", args: append(slices.Clone(appBeginFlags), append(phoneKeyFlags[2:], "--json")...), err: ErrUsage, errSays: "are the iPhone's"},
		{name: "a call refuses the terminal's sign-up", args: []string{"owner", "--service", "U", "--pin", "P", "--console", "C"}, call: true, err: errCallForm},
		{name: "the replacement of the recovery keys runs the owner setup", args: append([]string{"owner", "--json", "--replace-recovery-keys"}, appKeyFlags...), calls: []Mode{Owner}},
		{name: "the replacement of the recovery keys needs the key flags", args: []string{"owner", "--json", "--replace-recovery-keys"}, err: ErrUsage, errSays: "--replace-recovery-keys goes with"},
		{name: "the app's key flags are refused by an owner that is done", args: append([]string{"owner"}, appKeyFlags...), stored: Stored{Owner: Done}, err: ErrUsage},
		{name: "the confirm flags come together", args: []string{"owner", "--token-file", "F", "--confirm-tenant", "T", "--confirm-url", "U"}, err: ErrUsage},
		{name: "the confirm flags need a token", args: append([]string{"owner"}, confirmFlags...), err: ErrUsage},
		{name: "the confirm flags set up no other mode", args: append([]string{"owner", "agent", "--token-file", "F"}, confirmFlags...), err: ErrUsage},
		{name: "a recovery needs the key's file", args: append([]string{"--recover"}, confirmFlags...), err: ErrUsage},
		{name: "a recovery needs the account", args: []string{"--recover", "--key", "F"}, err: ErrUsage},
		{name: "--from recovers from a backup in place of the account", args: []string{"--recover", "--key", "F", "--from", "B"}, calls: []Mode{recoverCall}},
		{name: "--from takes no --confirm flag", args: append([]string{"--recover", "--key", "F", "--from", "B"}, confirmFlags...), err: ErrUsage, errSays: "no --confirm flag"},
		{name: "--from needs the recovery key", args: []string{"--recover", "--from", "B"}, err: ErrUsage, errSays: "takes --key FILE"},
		{name: "--from goes with --recover", args: []string{"owner", "--from", "B"}, err: ErrUsage, errSays: "go with --recover alone"},
		{name: "a recovery takes the 3 confirm flags together", args: []string{"--recover", "--key", "F", "--confirm-tenant", "T", "--confirm-url", "U"}, err: ErrUsage},
		{name: "--key means nothing without --recover", args: []string{"owner", "--key", "F"}, err: ErrUsage},
		{name: "a recovery sets up no other mode", args: append([]string{"agent"}, recoverArgs...), err: ErrUsage},
		{name: "a recovery prints no document", args: append([]string{"--json"}, recoverArgs...), err: ErrUsage},
		{name: "a call runs no key step of its own", args: []string{"owner", "--label", "phone", "--json"}, call: true, err: errCallForm},
		{name: "a call takes no file or helper of an app's key", args: append([]string{"owner", "--json"}, appKeyFlags...), call: true, err: errCallForm},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, tc.terminal, tc.input, tc.stored)
			ctx := t.Context()
			if tc.call {
				ctx = signer.WithCallbacks(ctx, nil, nil)
			}
			err := r.m.Init(ctx, tc.args)
			wantErr := tc.err != nil || tc.errSays != ""
			if wantErr != (err != nil) || (tc.err != nil && !errors.Is(err, tc.err)) || (err != nil && !strings.Contains(err.Error(), tc.errSays)) {
				t.Fatalf("Init = %v, want %v, saying %q", err, tc.err, tc.errSays)
			}
			if !slices.Equal(r.calls, tc.calls) || !strings.Contains(r.out.String(), tc.says) {
				t.Errorf("setups ran %v and the output was %q; want %v and %q", r.calls, r.out.String(), tc.calls, tc.says)
			}
			if errors.Is(tc.err, ErrNoTerminal) && r.out.Len() != 0 {
				t.Errorf("init printed %q before refusing", r.out.String())
			}
		})
	}
}

func TestInitRefusesATokenOnTheCommandLineWithoutRepeatingIt(t *testing.T) {
	const secret = "SECRET-INVITE-123"
	tests := []struct {
		name string
		args []string
		next string
	}{
		{"a word that is no mode, which names the modes", []string{"agent", secret}, "the modes are owner, agent and server"},
		{"a value joined to --token", []string{"agent", "--token=" + secret}, "tlmaccess init --token to be asked"},
		{"a value joined to a flag that is no flag of init", []string{"--tokn=" + secret}, "unknown flag --tokn."},
		{"a token that starts with a dash, which has no flag's shape", []string{"-" + secret}, "unknown flag (not shown)."},
		{"a --token-file with an empty value joined to it", []string{"agent", "--token-file="}, "--token-file needs a file"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, true, "", nil)
			err := r.m.Init(t.Context(), tc.args)
			switch {
			case !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), tc.next):
				t.Errorf("Init = %v, want a usage error saying %q", err, tc.next)
			case strings.Contains(err.Error(), secret):
				t.Errorf("the refusal repeats the token: %v", err)
			case len(r.calls) != 0 || r.out.Len() != 0:
				t.Errorf("setups ran %v and the output was %q before the refusal", r.calls, r.out.String())
			}
		})
	}
}

// A refusal never repeats the token, or the name of a file that was a token typed in the wrong place.
func TestASetupReadsItsTokenFromWhereTheCommandLineSaid(t *testing.T) {
	const secret = "SECRET-INVITE-123"
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("  from a file \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(big, []byte(strings.Repeat("x", MaxToken+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		args     []string
		terminal bool
		stdin    string
		want     string
		refusal  string
	}{
		{"a file", []string{"owner", "--token-file", file}, false, "", "from a file", ""},
		{"stdin", []string{"owner", "--token-file", "-"}, false, "from stdin\n", "from stdin", ""},
		{"the terminal's no-echo prompt", []string{"owner", "--token"}, true, "", "typed", ""},
		{"the prompt with no terminal", []string{"owner", "--token"}, false, "", "", "this is not one. Put the token in a file and run tlmaccess init owner --token-file FILE"},
		{"a file over the cap", []string{"owner", "--token-file", big}, false, "", "", "no token is"},
		{"stdin over the cap", []string{"owner", "--token-file", "-"}, false, strings.Repeat("x", MaxToken+1), "", "no token is"},
		{"a file that is missing, named like a token", []string{"owner", "--token-file", secret}, false, "", "", "can't be read"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, tc.terminal, tc.stdin, nil)
			r.m.ReadSecret = func(string) ([]byte, error) { return []byte("typed\n"), nil }
			var got string
			var gotErr error
			r.m.Setups[Owner] = func(_ context.Context, in SetupInput) error {
				got, gotErr = in.Token()
				return nil
			}
			if err := r.m.Init(t.Context(), tc.args); err != nil {
				t.Fatal(err)
			}
			switch {
			case tc.refusal == "" && (gotErr != nil || got != tc.want):
				t.Errorf("the token is %q, %v, want %q", got, gotErr, tc.want)
			case tc.refusal != "" && (!errors.Is(gotErr, ErrUsage) || !strings.Contains(gotErr.Error(), tc.refusal)):
				t.Errorf("the token's error is %v, want a usage error saying %q", gotErr, tc.refusal)
			case gotErr != nil && strings.Contains(gotErr.Error(), secret):
				t.Errorf("the refusal repeats what was typed: %v", gotErr)
			}
		})
	}
}

func TestATokenGoesOnlyToTheModeItBelongsTo(t *testing.T) {
	tests := []struct {
		name   string
		stored Stored
		calls  []Mode
		reads  []Mode
	}{
		{"an owner that is not done gets no token", nil, []Mode{Owner, Agent}, []Mode{Agent}},
		{"a done owner doesn't refuse the agent's token", Stored{Owner: Done}, []Mode{Agent}, []Mode{Agent}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, false, "", tc.stored)
			var reads []Mode
			for _, mode := range Modes() {
				r.m.Setups[mode] = func(_ context.Context, in SetupInput) error {
					r.calls = append(r.calls, mode)
					if in.Token != nil {
						reads = append(reads, mode)
					}
					return nil
				}
			}
			if err := r.m.Init(t.Context(), []string{"owner", "agent", "--token-file", "F"}); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(r.calls, tc.calls) || !slices.Equal(reads, tc.reads) {
				t.Errorf("setups ran %v and %v were given a token, want %v and %v", r.calls, reads, tc.calls, tc.reads)
			}
		})
	}
}

func TestInitWithATokenAloneRunsTheSetupOfItsKind(t *testing.T) {
	const agentToken = "an agent's token"
	isAgent := func(text string) bool { return text == agentToken }
	tests := []struct {
		name     string
		args     []string
		stdin    string
		classify func(string) bool
		stored   Stored
		want     []Mode
		wantErr  string
	}{
		{"an agent's token from stdin", []string{"--token-file", "-"}, agentToken + "\n", isAgent, nil, []Mode{Agent}, ""},
		{"a token of another kind", []string{"--token-file", "-"}, "an account token\n", isAgent, nil, nil, "tlmaccess init owner --token-file FILE for your account's token"},
		{"a machine that knows no kinds", []string{"--token-file", "-"}, agentToken + "\n", nil, nil, nil, "init can't tell which mode this token is for"},
		{"a prompt with no terminal", []string{"--token"}, "", isAgent, nil, nil, "tlmaccess init agent --token-file FILE for an agent's join token, or tlmaccess init owner --token-file FILE"},
		{"an agent that is done takes no token", []string{"--token-file", "-"}, agentToken + "\n", isAgent, Stored{Agent: Done}, nil,
			"Run tlmaccess mode remove agent, and then run this again with the token. A token of another owner's account needs another agent directory (tlmaccess --agent-dir DIR)."},
		{"a token that is over its cap", []string{"--token-file", "-"}, strings.Repeat("x", MaxToken+1), isAgent, nil, nil, "no token is"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, false, tc.stdin, tc.stored)
			r.m.IsAgentToken = tc.classify
			var got string
			r.m.Setups[Agent] = func(_ context.Context, in SetupInput) error {
				r.calls = append(r.calls, Agent)
				var err error
				got, err = in.Token()
				return err
			}
			err := r.m.Init(t.Context(), tc.args)
			if (tc.wantErr == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("Init = %v, want %q", err, tc.wantErr)
			}
			if !slices.Equal(r.calls, tc.want) || (len(tc.want) > 0 && got != agentToken) {
				t.Errorf("setups ran %v with the token %q, want %v and the agent's token", r.calls, got, tc.want)
			}
		})
	}
}

func TestTheOwnerSetupIsGivenTheFlagsOfTheAppWrittenEitherWay(t *testing.T) {
	key := OwnerKey{SignerCmd: "S -x", ReadSignerCmd: "R --key read", Label: "mac", Pub: "F", RecoveryPubs: [2]string{"R1.pub", "R2.pub"}}
	confirmed := ConfirmedAccount{Tenant: "T", URL: "https://u.example.com", Pin: "sha256:P"}
	tests := []struct {
		name          string
		args          []string
		wantKey       OwnerKey
		wantConfirmed ConfirmedAccount
	}{
		{"a key value after the flag", []string{"owner", "--signer-cmd", "S -x", "--read-signer-cmd", "R --key read", "--label", "mac", "--pub", "F", "--recovery-pub", "R1.pub", "--recovery-pub", "R2.pub", "--json"}, key, ConfirmedAccount{}},
		{"a key value joined with =", []string{"owner", "--signer-cmd=S -x", "--read-signer-cmd=R --key read", "--label=mac", "--pub=F", "--recovery-pub=R1.pub", "--recovery-pub=R2.pub", "--json"}, key, ConfirmedAccount{}},
		{"a confirmed value after the flag", []string{"owner", "--token-file", "F", "--confirm-tenant", "T", "--confirm-url", "https://u.example.com",
			"--confirm-pin", "sha256:P", "--json"}, OwnerKey{}, confirmed},
		{"a confirmed value joined with =", []string{"owner", "--token-file", "F", "--confirm-tenant=T", "--confirm-url=https://u.example.com",
			"--confirm-pin=sha256:P", "--json"}, OwnerKey{}, confirmed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, false, "", nil)
			if err := r.m.Init(t.Context(), tc.args); err != nil {
				t.Fatal(err)
			}
			if len(r.inputs) != 1 || r.inputs[0].Owner != tc.wantKey || r.inputs[0].Confirmed != tc.wantConfirmed || !r.inputs[0].JSON {
				t.Errorf("the setup was given %+v, want the key flags %+v, the confirmed account %+v and --json", r.inputs, tc.wantKey, tc.wantConfirmed)
			}
		})
	}
}

func TestTheRecoveryIsGivenTheKeyFileAndTheAccountAndNoToken(t *testing.T) {
	r := newRig(t, false, "", nil)
	if err := r.m.Init(t.Context(), []string{"--recover", "--key=/media/backup-1", "--confirm-tenant=T", "--confirm-url", "U", "--confirm-pin", "P"}); err != nil {
		t.Fatal(err)
	}
	want := ConfirmedAccount{Tenant: "T", URL: "U", Pin: "P"}
	if len(r.inputs) != 1 || !r.inputs[0].Recover || r.inputs[0].RecoverKey != "/media/backup-1" || r.inputs[0].Confirmed != want || r.inputs[0].Token != nil {
		t.Errorf("the recovery was given %+v, want the key file /media/backup-1, the account %+v and no token", r.inputs, want)
	}
}

func TestSetupsThatAreNotBuiltSayWhichAndWriteNothing(t *testing.T) {
	for _, mode := range Modes() {
		t.Run(string(mode), func(t *testing.T) {
			r := newRig(t, false, "", nil)
			m := New(r.m.Getenv)
			m.Out = r.out
			err := m.Add(t.Context(), mode)
			if want := string(mode) + " setup is not built yet"; err == nil || err.Error() != want {
				t.Fatalf("Add(%s) = %v, want %q", mode, err, want)
			}
			if _, err := os.Stat(filepath.Dir(r.paths.Mode)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the config base exists after a setup that is not built: %v", err)
			}
		})
	}
}

func TestASetupIsGivenTheHeldLockThePathsAndTheWordsAfterInit(t *testing.T) {
	r := newRig(t, false, "", nil)
	var lockErr error
	r.m.Setups[Agent] = func(_ context.Context, in SetupInput) error {
		r.inputs = append(r.inputs, in)
		owner, err := in.Lock.LockOwner(in.Paths)
		if err == nil {
			err = owner.Release()
		}
		lockErr = err
		return nil
	}
	if err := r.m.Init(t.Context(), []string{"agent", "--token-file", "F"}); err != nil {
		t.Fatal(err)
	}
	if len(r.inputs) != 1 || r.inputs[0].Paths != r.paths || !slices.Equal(r.inputs[0].Args, []string{"agent", "--token-file", "F"}) || lockErr != nil {
		t.Errorf("the setup was given %+v, and taking the owner lock gave %v", r.inputs, lockErr)
	}
}

func TestTheQuestionsNoteIsMutedOnlyWhenStdoutIsATerminal(t *testing.T) {
	tests := []struct {
		name   string
		stdout bool
		want   string
	}{
		{"stdout is a terminal", true, "\x1b[2mnote\x1b[0m"},
		{"stdout is a pipe and stdin is a terminal", false, "note"},
	}
	for _, tc := range tests {
		m := Machine{Getenv: func(string) string { return "" }, Terminal: true, StdoutTerminal: tc.stdout}
		if got := m.muted("note"); got != tc.want {
			t.Errorf("%s: muted = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestTheAdviceOfADoneOwnerSetsTheMachineUpAgain(t *testing.T) {
	r := newRig(t, false, "", Stored{Owner: Done})
	r.m.State = filepath.Join(t.TempDir(), "again")
	args := []string{"owner", "--token-file", "F"}
	err := r.m.Init(t.Context(), args)
	if err == nil || !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "tlmaccess mode remove owner") || !strings.Contains(err.Error(), "tlmaccess --state DIR") {
		t.Fatalf("a token on a done owner in a new state directory = %v, want a usage error that says tlmaccess mode remove owner and tlmaccess --state DIR", err)
	}
	if err := r.m.Remove(Owner); err != nil {
		t.Fatal(err)
	}
	if err := r.m.Init(t.Context(), args); err != nil {
		t.Fatalf("the token in a new state directory after mode remove owner = %v, want it reached", err)
	}
	if !slices.Equal(r.calls, []Mode{Owner}) || len(r.inputs) != 1 || r.inputs[0].Token == nil {
		t.Errorf("setups ran %v with inputs %+v, want the owner setup given the token", r.calls, r.inputs)
		return
	}
	if p := r.inputs[0].Paths; p.Owner != r.m.State || p.Mode != r.paths.Mode {
		t.Errorf("the setup was given owner directory %q and mode file %q, want the new --state %q and the mode file %q", p.Owner, p.Mode, r.m.State, r.paths.Mode)
	}
}

func TestRemoveDropsTheModeAndDeletesNothing(t *testing.T) {
	r := newRig(t, false, "", Stored{Owner: Done, Agent: Done})
	key := filepath.Join(r.paths.Agent, "key")
	if err := os.MkdirAll(r.paths.Agent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := r.m.Remove(Agent); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Read(r.paths.Mode)
	if err != nil || !slices.Equal(modeNames(got), []string{"owner"}) {
		t.Errorf("modes after the removal = %v, %v", got, err)
	}
	if _, err := os.Stat(key); err != nil {
		t.Errorf("remove deleted the agent's key: %v", err)
	}
	const first = "Removed agent from this machine's modes. Its key and certificates are still in "
	if out := r.out.String(); strings.Count(out, "are still in") != 1 || !strings.Contains(out, first+r.paths.Agent) ||
		!strings.Contains(out, "agent is not one of this machine's modes.") {
		t.Errorf("remove printed %q", out)
	}
}

func modeNames(s Stored) []string {
	var names []string
	for _, m := range Modes() {
		if _, ok := s[m]; ok {
			names = append(names, string(m))
		}
	}
	return names
}

func TestShowListsTheModesOwnerFirst(t *testing.T) {
	tests := []struct {
		stored Stored
		want   string
	}{
		{nil, "This machine has no modes yet. Run tlmaccess init to set it up.\n"},
		{Stored{Server: Done, Owner: Started}, "This machine: owner, server\n"},
	}
	for _, tc := range tests {
		r := newRig(t, false, "", tc.stored)
		if err := r.m.Show(); err != nil || r.out.String() != tc.want {
			t.Errorf("Show of %v = %q, %v; want %q", tc.stored, r.out.String(), err, tc.want)
		}
	}
}

func TestACommandThatChangesTheMachineRefusesWhileAnotherHoldsTheLock(t *testing.T) {
	ops := map[string]func(*rig) error{
		"add":    func(r *rig) error { return r.m.Add(t.Context(), Owner) },
		"remove": func(r *rig) error { return r.m.Remove(Owner) },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, false, "", Stored{Owner: Done})
			held, err := localstate.LockMode(r.paths)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = held.Release() }()
			if err := op(r); !errors.Is(err, localstate.ErrBusy) || len(r.calls) != 0 {
				t.Errorf("%s = %v after running %v, want ErrBusy and no setup", name, err, r.calls)
			}
		})
	}
}

func TestACommandThatWritesNeverReplacesAModeFileItCannotUse(t *testing.T) {
	const damaged = `{"modes": {},"version":1}`
	ops := map[string]func(*rig) error{
		"add":    func(r *rig) error { return r.m.Add(t.Context(), Owner) },
		"remove": func(r *rig) error { return r.m.Remove(Owner) },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, true, "", nil)
			if err := os.MkdirAll(filepath.Dir(r.paths.Mode), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(r.paths.Mode, []byte(damaged), 0o600); err != nil {
				t.Fatal(err)
			}
			err := op(r)
			if raw, _ := os.ReadFile(r.paths.Mode); !errors.Is(err, ErrInvalid) || string(raw) != damaged || len(r.calls) != 0 {
				t.Errorf("%s = %v, the file now holds %q, setups ran %v", name, err, raw, r.calls)
			}
		})
	}
}
