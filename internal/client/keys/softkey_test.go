package keys

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/gate"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
	"github.com/tilism-labs/tlmaccess/pkg/names"
)

func TestNewPassphraseIsAskedAgainOnceAfterAShortOrDifferentAnswer(t *testing.T) {
	tests := []struct {
		name     string
		typed    []string
		want     string
		said     string
		wantLeft int
	}{
		{"2 answers that agree", []string{"a good one", "a good one"}, "a good one", "device's read key again: ", 0},
		{"an answer that is too short", []string{"abcd", "abcd", "a good one", "a good one"}, "a good one", "at least 5", 0},
		{"2 answers that differ", []string{"a good one", "another one", "a good one", "a good one"}, "a good one", "The 2 answers differ", 0},
		{"a second answer that is too short", []string{"abcd", "abcd", "abcd", "abcd", "a good one", "a good one"}, "", "at least 5", 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.typed = tc.typed
			got, err := w.admin.askNewPassphrase(t.Context(), softwareNotice, readKeyNewPrompt, readKeyAgainPrompt)
			if (tc.want == "") != (err != nil) || string(got) != tc.want || (err != nil && !errors.Is(err, errNewPassphrase)) {
				t.Fatalf("askNewPassphrase = %q, %v; want %q, and %v when that is empty", got, err, tc.want, errNewPassphrase)
			}
			if !strings.Contains(w.prompt.String(), tc.said) || len(w.typed) != tc.wantLeft {
				t.Errorf("the person saw %q with %d answers left, want %q and %d left", w.prompt, len(w.typed), tc.said, tc.wantLeft)
			}
		})
	}
}

func TestKeyStepAsksAKeyFilePassphraseOnce(t *testing.T) {
	w := newWorld(t, "", presence)
	w.admin.load = gate.LoadAsking
	handle, err := handleFile(false)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(w.paths.Owner, keysDir, "laptop")
	writeFile(t, path, string(handle))
	asked := filepath.Join(t.TempDir(), "asked")
	program := filepath.Join(t.TempDir(), "askpass")
	testexe.Write(t, program, "#!/bin/sh\necho asked >> '"+asked+"'\necho 'a passphrase'\n")
	t.Setenv("SSH_ASKPASS", program)
	t.Setenv("SSH_ASKPASS_REQUIRE", "")
	if _, err := w.admin.checked(t.Context(), "laptop", signer.Config{Kind: signer.KindFile, Path: path}, names.OwnerKeyFile); err != nil {
		t.Fatal(err)
	}
	log, err := os.ReadFile(asked) //nolint:gosec // G304: a file the test made
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(log), "\n"); n != 1 {
		t.Errorf("the passphrase was asked %d times, want 1", n)
	}
}

func TestKeyFileHandleMustBeEncryptedWhateverPassphraseFunctionIsGiven(t *testing.T) {
	tests := []struct {
		name     string
		left     bool
		wantText string
	}{
		{"a handle that an earlier run left in the clear", true, "is not encrypted"},
		{"a handle that ssh-keygen made in the clear", false, "did not put a passphrase on the key"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			if tc.left {
				handle, err := handleFile(true)
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(w.paths.Owner, keysDir, "laptop"), string(handle))
			}
			_, err := w.admin.keyHandle(t.Context(), w.paths.Owner, "laptop", signer.KindFile, nil)
			if err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("keyHandle = %v, want an error saying %q", err, tc.wantText)
			}
		})
	}
}

// TestOwnerSetupRefusesAFirstKeyThatIsTheReadKey puts an encrypted copy of the device's read key where the first key's
// handle goes. The read key signs without a touch, so it must not become an admin key by being encrypted.
func TestOwnerSetupRefusesAFirstKeyThatIsTheReadKey(t *testing.T) {
	w := newWorld(t, "3\nlaptop\n", presence)
	if _, err := ensureReadKey(t.Context(), w.paths.Owner, os.Geteuid(), w.stores); err != nil {
		t.Fatal(err)
	}
	var err error
	if w.soft, err = ssh.ParsePrivateKey(w.stores.Plain()); err != nil {
		t.Fatal(err)
	}
	handle, err := handleFile(false)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(w.paths.Owner, keysDir, "laptop"), string(handle))
	if err := w.initOwner(t); err == nil || !strings.Contains(err.Error(), "is the device's read key") {
		t.Fatalf("init owner = %v, want a refusal that names the read key", err)
	}
	if present, _ := localstate.OwnerStatePresent(w.paths.Owner); present {
		t.Error("state.json exists after a first key that is the read key")
	}
}

func TestKeyCheckRefusesAKeyFileThatIsNotAnEncryptedFile(t *testing.T) {
	tests := []struct {
		name     string
		replace  func(t *testing.T, path string)
		wantText string
		notText  string
	}{
		{"a key file that lost its passphrase", func(t *testing.T, path string) {
			plain, err := handleFile(true)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, path, string(plain))
		}, "must ask for a passphrase", ""},
		{"a key file that is gone", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}, "can't be read", "ssh-keygen -p"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			k := softKeyOf(w)
			k.Checked = 0
			w.saveWithReadKey(t, []Key{k})
			handle, err := handleFile(false)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, k.Signer.Path, string(handle))
			tc.replace(t, k.Signer.Path)
			err = w.admin.Check(t.Context(), "laptop")
			if err == nil || !strings.Contains(err.Error(), tc.wantText) || (tc.notText != "" && strings.Contains(err.Error(), tc.notText)) {
				t.Fatalf("Check = %v, want an error saying %q and not %q", err, tc.wantText, tc.notText)
			}
		})
	}
}
