package keys

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tlmaccess/internal/client/readagent"
	"github.com/tilism-labs/tlmaccess/internal/client/secretstore"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
)

func promptLoggingAskpass(t *testing.T, answer string, fail bool) (program, log string) {
	t.Helper()
	dir := t.TempDir()
	program, log = filepath.Join(dir, "askpass"), filepath.Join(dir, "prompts")
	script := "#!/bin/sh\nprintf '%s\\n---\\n' \"$1\" >> '" + log + "'\n"
	if fail {
		script += "exit 1\n"
	} else {
		script += "echo '" + answer + "'\n"
	}
	testexe.Write(t, program, script)
	return program, log
}

type unlockJSONCase struct {
	name    string
	answer  string
	cancel  bool
	noFile  bool
	holder  bool
	keyring bool
	noStart bool
	out     string
	stop    bool
	err     error
	asked   int
	doc     bool
}

var unlockJSONCases = []unlockJSONCase{
	{name: "unlocked", answer: "the right one", asked: 1, doc: true,
		out: `{"v":1,"outcome":"unlocked","until":"logout","stop":null}`},
	{name: "already", answer: "the right one", holder: true, doc: true,
		out: `{"v":1,"outcome":"already","until":"logout","stop":null}`},
	{name: "not-needed for a keyring's key", answer: "the right one", noFile: true, keyring: true, doc: true,
		out: `{"v":1,"outcome":"not-needed","until":null,"stop":null}`},
	{name: "a wrong passphrase 3 times", answer: "a wrong one", asked: 3, stop: true, err: ErrPassphraseWrong, doc: true,
		out: `{"v":1,"outcome":null,"until":null,"stop":"wrong-passphrase"}`},
	{name: "a cancelled askpass ends at the first try", cancel: true, asked: 1, stop: true, err: signer.ErrPassphraseAnswer,
		out: `{"v":1,"outcome":null,"until":null,"stop":"cancelled"}`},
	{name: "a holder that does not start", answer: "the right one", noStart: true, asked: 1, stop: true, err: ErrHolderFailed,
		out: `{"v":1,"outcome":null,"until":null,"stop":"holder-failed"}`},
	{name: "a missing key file is no stop", answer: "the right one", noFile: true},
}

func TestUnlockReadKeyJSON(t *testing.T) {
	priv, pub := newReadKeyPair(t)
	sealed, err := secretstore.EncryptKey(privateKeyFile(t, priv), []byte("the right one"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range unlockJSONCases {
		t.Run(tc.name, func(t *testing.T) {
			program, log := promptLoggingAskpass(t, tc.answer, tc.cancel)
			w := newPassphraseWorld(t, program)
			w.admin.Terminal = false
			state := passphraseDevice(pub)
			if tc.keyring {
				state.ReadKeyStore = w.stores.Name()
			}
			state.Keys = []Key{{Label: "mac"}}
			if err := os.MkdirAll(w.paths.Owner, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := Save(w.paths.Owner, state); err != nil {
				t.Fatal(err)
			}
			if !tc.noFile {
				if err := WriteNewKeyFile(filepath.Join(w.paths.Owner, SealedReadKeyFile), sealed); err != nil {
					t.Fatal(err)
				}
			}
			if tc.holder {
				if err := w.admin.StartReadAgent(t.Context(), w.admin.Getenv, w.paths.Owner, pub, privateKeyFile(t, priv)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.noStart {
				w.admin.StartReadAgent = func(context.Context, func(string) string, string, ssh.PublicKey, []byte) error {
					return errors.New("no holder here")
				}
			}
			err := w.admin.UnlockReadKeyJSON(t.Context())
			var stopped UnlockStopped
			switch {
			case errors.As(err, &stopped) != tc.stop:
				t.Errorf("UnlockReadKeyJSON = %v, want a stop = %v", err, tc.stop)
			case tc.err != nil && !errors.Is(err, tc.err):
				t.Errorf("UnlockReadKeyJSON = %v, want it to wrap %v", err, tc.err)
			case tc.out == "" && err == nil:
				t.Errorf("UnlockReadKeyJSON succeeded, want a failure that prints nothing")
			case tc.out != "" && !tc.stop && err != nil:
				t.Errorf("UnlockReadKeyJSON = %v, want none", err)
			}
			if got := strings.TrimSuffix(w.out.String(), "\n"); got != tc.out {
				t.Errorf("stdout = %q, want %q", got, tc.out)
			}
			prompts, _ := os.ReadFile(log) //nolint:gosec // G304: the file that the test's askpass program writes
			if n := strings.Count(string(prompts), "---\n"); n != tc.asked {
				t.Errorf("the askpass program ran %d times, want %d", n, tc.asked)
			}
			if n, want := strings.Count(string(prompts), readKeyRetryLine), max(tc.asked-1, 0); errors.Is(tc.err, ErrPassphraseWrong) && n != want {
				t.Errorf("%d prompts have the retry line, want %d", n, want)
			}
			wantHolder := tc.out != "" && !tc.stop && !tc.keyring
			if _, err := readagent.Dial(t.Context(), w.admin.Getenv, w.paths.Owner, pub); (err == nil) != wantHolder {
				t.Errorf("a holder answers = %v, want %v (%v)", err == nil, wantHolder, err)
			}
		})
	}
}

func TestUnlockJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	var want []string
	for _, tc := range unlockJSONCases {
		if tc.doc {
			want = append(want, tc.out+"\n")
		}
	}
	got := jsondoctest.Examples(t, "`tlmaccess key unlock --json`")
	if len(got) != len(want) {
		t.Fatalf("the section holds %d json examples, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("example %d is %q, and the form prints %q", i+1, got[i], want[i])
		}
	}
}
