package keys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// fakeKeygenScript is the ssh-keygen that [runFakeKeygen] puts on PATH. It is a script and not the test binary, because
// the environment that ssh-keygen gets holds nothing that could tell the test binary to act as one.
const fakeKeygenScript = "#!/bin/sh\n" +
	"while [ $# -gt 0 ]; do [ \"$1\" = -f ] && path=$2; shift; done\n" +
	"[ -n \"$path\" ] || exit 2\n" +
	"IFS= read -r stdin\n" +
	"echo 'fake keygen: made the key'\n" +
	"echo 'fake keygen: touch the key' >&2\n" +
	"put() { printf 'stdin=<%s> helper=<%s> askpass=<%s>' \"$stdin\" \"$SSH_SK_HELPER\" \"$SSH_ASKPASS_REQUIRE\" > \"$1\"; }\n" +
	"put \"$path\"\n" +
	"put \"$path.pub\"\n"

func runFakeKeygen(t *testing.T, input string) (handle, prompt string) {
	t.Helper()
	bin := t.TempDir()
	testexe.Write(t, filepath.Join(bin, "ssh-keygen"), fakeKeygenScript)
	t.Setenv("PATH", bin)
	var seen bytes.Buffer
	a := New(func(string) string { return "" })
	a.In, a.Err = strings.NewReader(input), &seen
	dir := t.TempDir()
	if err := a.makeHandle(t.Context(), dir, "laptop", signer.KindSK, ""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, keysDir, "laptop")) //nolint:gosec // G304: the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), seen.String()
}

func TestKeygenRunsOnTheStreamsMainSetsAfterNew(t *testing.T) {
	handle, prompt := runFakeKeygen(t, "the passphrase\n")
	if !strings.Contains(handle, "stdin=<the passphrase>") {
		t.Errorf("ssh-keygen read %q on stdin, want what the person typed", handle)
	}
	for _, want := range []string{"fake keygen: made the key", "fake keygen: touch the key"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("the person saw %q, which lacks %q from ssh-keygen", prompt, want)
		}
	}
}

// SSH_SK_HELPER stands for the whole class: a key made through a helper that only this shell names would be recorded as
// a hardware key without being one.
func TestKeygenGetsOnlyTheEnvironmentThatSignerOpenSSHEnvAllows(t *testing.T) {
	t.Setenv("SSH_SK_HELPER", "/somewhere/software-key-maker")
	t.Setenv("SSH_ASKPASS_REQUIRE", "force")
	handle, _ := runFakeKeygen(t, "")
	for _, want := range []string{"helper=<>", "askpass=<never>"} {
		if !strings.Contains(handle, want) {
			t.Errorf("ssh-keygen ran with %s, want %s", handle, want)
		}
	}
}

func TestAskpassGivesSSHKeygenThePassphraseThroughADescriptor(t *testing.T) {
	const pass = "abacus abdomen abdominal abide abiding"
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	cmd := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-t", "ed25519", "-C", "test", "-f", key) //nolint:gosec // G204: a fixed program and arguments, with a path in the test's temporary directory
	askpass, done, err := withPassphrase(cmd, dir, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	cmd.Env = signer.OpenSSHEnv([]string{"PATH=" + os.Getenv("PATH")}, askpass...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, out)
	}
	raw, err := os.ReadFile(key) //nolint:gosec // G304: the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.ParseRawPrivateKeyWithPassphrase(raw, []byte(pass)); err != nil {
		t.Errorf("the key does not open under the passphrase: %v", err)
	}
	if _, err := ssh.ParseRawPrivateKey(raw); !errors.As(err, new(*ssh.PassphraseMissingError)) {
		t.Errorf("the key opens without its passphrase: %v", err)
	}
	for _, s := range slices.Concat(cmd.Args, cmd.Env) {
		if strings.Contains(s, pass) {
			t.Errorf("the passphrase is in %q", s)
		}
	}
}

// ssh-keygen asks "Enter PIN for authenticator" through the same program for a FIDO2 key that has a PIN, and the
// passphrase must not reach the key as a PIN.
func TestAskpassAnswersOnlyAPassphrasePrompt(t *testing.T) {
	const pass = "abacus abdomen abdominal abide abiding"
	tests := []struct {
		name    string
		prompt  string
		want    string
		refused bool
	}{
		{"the passphrase question", "Enter passphrase (empty for no passphrase): ", pass + "\n", false},
		{"the PIN question of a FIDO2 key", "Enter PIN for authenticator: ", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.CommandContext(t.Context(), filepath.Join(dir, askpassFile), tc.prompt) //nolint:gosec // G204: the script that withPassphrase wrote in the test's temporary directory, and a fixed question
			cmd.Env = []string{}
			_, done, err := withPassphrase(cmd, dir, pass)
			if err != nil {
				t.Fatal(err)
			}
			defer done()
			out, err := cmd.Output()
			if refused := err != nil; refused != tc.refused || string(out) != tc.want {
				t.Errorf("askpass answered %q with error %v, want %q and refused = %v", out, err, tc.want, tc.refused)
			}
		})
	}
}

func TestMakeHandleNeverReplacesAHandle(t *testing.T) {
	w := newWorld(t, "", presence)
	handle := filepath.Join(w.paths.Owner, keysDir, "laptop")
	writeFile(t, handle, "the owner's handle")
	if err := w.admin.makeHandle(t.Context(), w.paths.Owner, "laptop", signer.KindSK, ""); err == nil {
		t.Fatal("makeHandle succeeded over an existing handle")
	}
	if got, _ := os.ReadFile(handle); string(got) != "the owner's handle" { //nolint:gosec // G304: the test's own temporary directory
		t.Errorf("the handle now holds %q", got)
	}
	if _, err := os.Stat(handle + ".pub"); err == nil {
		t.Error("a new public half was left beside the old handle")
	}
}

func TestTheReadKeyIsKeptAndNeverReplaced(t *testing.T) {
	dir, store := t.TempDir(), secretstoretest.New(t, "fake-store")
	first, err := ensureReadKey(t.Context(), dir, os.Geteuid(), store)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ensureReadKey(t.Context(), dir, os.Geteuid(), store)
	if err != nil || again != first {
		t.Errorf("a second call gave %q, %v; want the same key %q", again, err, first)
	}
}

func privateKeyFile(t *testing.T, key any) []byte {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

func sealedKeyFile(t *testing.T, store *secretstoretest.Fake, key any) []byte {
	t.Helper()
	sealed, err := store.Seal(t.Context(), privateKeyFile(t, key))
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func TestOpenReadKeySignsOnlyWithTheRecordedReadKey(t *testing.T) {
	service, err := svc.New("https://coordinator.example", svc.LeafPin([]byte("leaf")).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	aud, err := readauth.Audience("123e4567-e89b-42d3-a456-426614174000", service)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	recorded := keyLine(pub)
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := ssh.NewPublicKey(other.Public())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		place    bool
		recorded string
		wantText string
	}{
		{"the recorded key", true, recorded, ""},
		{"the recorded key, written with a comment", true, recorded + " laptop", ""},
		{"a file that holds another key", true, keyLine(otherPub), "is not the read key that state.json records"},
		{"a record that is no key", true, "ssh-ed25519 x", "is not a public key"},
		{"no file", false, recorded, "can't be opened"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir, store := t.TempDir(), secretstoretest.New(t, "fake-store")
			path := filepath.Join(dir, SealedReadKeyFile)
			if tc.place {
				writeFile(t, path, string(sealedKeyFile(t, store, key)))
			}
			a := Admin{Stores: store, Now: time.Now}
			k, err := a.OpenReadKey(t.Context(), dir, State{ReadKey: tc.recorded, ReadKeyStore: store.Name()})
			if tc.wantText != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantText) {
					t.Errorf("OpenReadKey = %v, want an error saying %q", err, tc.wantText)
				}
				if _, statErr := os.Stat(path); !tc.place && statErr == nil {
					t.Errorf("OpenReadKey made the key file %s", path)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			header, err := k.Read(aud, "/tilism.access.owner.v1.OwnerService/GetPolicy", nil)
			if err != nil {
				t.Fatal(err)
			}
			if tok, err := readauth.Parse(header); err != nil || tok.Claims().Key != ssh.FingerprintSHA256(pub) {
				t.Errorf("the token is %v, %v, want one that names the read key", tok, err)
			}
			call, err := k.Call(aud, "/tilism.access.owner.v1.OwnerService/ApproveRequest", []byte("body"))
			if err != nil {
				t.Fatal(err)
			}
			tok, err := readauth.ParseCall(call)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tok.CheckBody([]byte("body"), pub); err != nil {
				t.Errorf("the call token does not cover the body that it was made for: %v", err)
			}
			if _, err := tok.CheckBody([]byte("other"), pub); !errors.Is(err, readauth.ErrBody) {
				t.Errorf("the call token covers another body: %v", err)
			}
		})
	}
}

func TestTheReadKeyThatIsFoundIsKeptOnlyIfItIsWhatWeWouldHaveMade(t *testing.T) {
	goodKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		place     func(t *testing.T, path string, store *secretstoretest.Fake)
		euid      int
		wantOpens int
		wantText  string
	}{
		{"a link to a good key", func(t *testing.T, path string, store *secretstoretest.Fake) {
			target := path + ".target"
			writeFile(t, target, string(sealedKeyFile(t, store, goodKey)))
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}, os.Geteuid(), 0, "a link there is refused"},
		{"a good key that others can read", func(t *testing.T, path string, store *secretstoretest.Fake) {
			writeFile(t, path, string(sealedKeyFile(t, store, goodKey)))
			if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302: the mode the refusal is about
				t.Fatal(err)
			}
		}, os.Geteuid(), 0, "has mode 0644"},
		{"a good key that another user owns", func(t *testing.T, path string, store *secretstoretest.Fake) {
			writeFile(t, path, string(sealedKeyFile(t, store, goodKey)))
		}, os.Geteuid() + 1, 0, "is owned by uid"},
		{"a FIFO", func(t *testing.T, path string, _ *secretstoretest.Fake) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}, os.Geteuid(), 0, "is not a regular file"},
		{"a key of another type than the read key file's", func(t *testing.T, path string, store *secretstoretest.Fake) {
			writeFile(t, path, string(sealedKeyFile(t, store, ecKey)))
		}, os.Geteuid(), 1, "not " + names.ReadKeyFile.Wanted()},
		{"a plain key where the sealed one goes", func(t *testing.T, path string, _ *secretstoretest.Fake) {
			writeFile(t, path, string(privateKeyFile(t, goodKey)))
		}, os.Geteuid(), 0, "is a plain key that no store sealed"},
		{"a read key in a plain file, with no sealed file", func(t *testing.T, path string, _ *secretstoretest.Fake) {
			writeFile(t, filepath.Join(filepath.Dir(path), legacyReadKeyFile), string(privateKeyFile(t, goodKey)))
		}, os.Geteuid(), 0, "is a read key in a plain file"},
		{"the leftover temporary file of a plain read key", func(t *testing.T, path string, _ *secretstoretest.Fake) {
			writeFile(t, filepath.Join(filepath.Dir(path), TempKeyName(legacyReadKeyFile)), "half a key")
		}, os.Geteuid(), 0, "is a read key in a plain file"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir, store := t.TempDir(), secretstoretest.New(t, "fake-store")
			path := filepath.Join(dir, SealedReadKeyFile)
			tc.place(t, path, store)
			_, placed := os.Lstat(path)
			if _, err := ensureReadKey(t.Context(), dir, tc.euid, store); err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("ensureReadKey = %v, want an error saying %q", err, tc.wantText)
			}
			if _, now := os.Lstat(path); (placed == nil) != (now == nil) {
				t.Errorf("the sealed file was there before = %v and after = %v, want a refusal to change nothing", placed == nil, now == nil)
			}
			if got := store.Opens(); got != tc.wantOpens {
				t.Errorf("the store opened %d files, want %d", got, tc.wantOpens)
			}
		})
	}
}

// The Secret Service store writes the read key as an OpenSSH private key under a passphrase, which no other test hands
// refusePlainKey. A check widened to refuse every PEM would lock out every device with a keyring.
func TestRefusePlainKeyAcceptsAnOpenSSHEncryptedKey(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("a passphrase made for this test"))
	if err != nil {
		t.Fatal(err)
	}
	if err := refusePlainKey("read-key.sealed", readKeyKind(), pem.EncodeToMemory(block)); err != nil {
		t.Errorf("refusePlainKey refused a key that a passphrase protects: %v", err)
	}
}

// A key file over the cap is refused, and not read as its first MaxKeyFile bytes, which a parser could take for a key.
func TestReadKeyFileRefusesAFileOverTheCap(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	writeFile(t, p, strings.Repeat("x", MaxKeyFile+1))
	f, err := os.Open(p) //nolint:gosec // G304: a file in the test directory
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := ReadKeyFile(f); !errors.Is(err, localstate.ErrTooLarge) {
		t.Fatalf("ReadKeyFile = %v, want ErrTooLarge", err)
	}
}
