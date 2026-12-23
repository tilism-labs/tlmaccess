package keys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/readagent"
	"github.com/tilism-labs/tlmaccess/internal/client/secretstore"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
)

func serveHolder(t *testing.T) func(context.Context, func(string) string, string, ssh.PublicKey, []byte) error {
	t.Helper()
	var serving sync.WaitGroup
	t.Cleanup(serving.Wait)
	return func(_ context.Context, getenv func(string) string, ownerDir string, pub ssh.PublicKey, key []byte) error {
		sock, err := readagent.SocketPath(getenv, ownerDir, pub)
		if err != nil {
			return err
		}
		if err := os.Mkdir(filepath.Dir(sock), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
		if errors.Is(err, syscall.EADDRINUSE) {
			return readagent.ErrAlreadyRunning
		}
		if err != nil {
			return err
		}
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		if _, err := w.Write(key); err != nil {
			return err
		}
		_ = w.Close()
		serving.Go(func() {
			defer func() { _ = r.Close() }()
			if err := ServeReadKey(t.Context(), r, l, sock); err != nil {
				t.Errorf("ServeReadKey: %v", err)
			}
		})
		return nil
	}
}

// newPassphraseWorld puts its holders in a short session directory, because a unix socket's path is limited and
// t.TempDir() names the directory after the test.
func newPassphraseWorld(t *testing.T, askpass string) *world {
	t.Helper()
	w := newWorld(t, "", presence)
	w.stores.DetectErr = secretstore.ErrNoStore
	session, err := os.MkdirTemp("", "k") //nolint:usetesting // t.TempDir() can pass the socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(session) })
	base := w.admin.Getenv
	w.admin.Getenv = func(k string) string {
		switch k {
		case "XDG_RUNTIME_DIR":
			return session
		case "SSH_ASKPASS":
			return askpass
		}
		return base(k)
	}
	w.admin.Passphrase = nil
	w.admin.StartReadAgent = serveHolder(t)
	return w
}

func countingAskpass(t *testing.T, answer string) (program, runs string) {
	t.Helper()
	dir := t.TempDir()
	program, runs = filepath.Join(dir, "askpass"), filepath.Join(dir, "runs")
	testexe.Write(t, program, "#!/bin/sh\necho run >> '"+runs+"'\necho '"+answer+"'\n")
	return program, runs
}

func runsOf(t *testing.T, runs string) int {
	t.Helper()
	raw, err := os.ReadFile(runs) //nolint:gosec // G304: the file that the test's askpass program writes
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return bytes.Count(raw, []byte("\n"))
}

func passphraseDevice(pub ssh.PublicKey) State {
	return State{ReadKey: keyLine(pub), ReadKeyStore: passphraseStoreName}
}

func newLoginKeyPair(t *testing.T) (ed25519.PrivateKey, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return priv, k
}

func newReadKeyPair(t *testing.T) (*ecdsa.PrivateKey, ssh.PublicKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func TestOpenReadKeyRefusesAHolderWithAnotherKey(t *testing.T) {
	w := newPassphraseWorld(t, "")
	_, recorded := newReadKeyPair(t)
	other, _ := newReadKeyPair(t)
	var asked int
	w.admin.Passphrase = func(string) ([]byte, error) { asked++; return nil, io.EOF }
	if err := serveHolder(t)(t.Context(), w.admin.Getenv, w.paths.Owner, recorded, privateKeyFile(t, other)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, passphraseDevice(recorded)); !errors.Is(err, readagent.ErrNotTheHolder) {
		t.Fatalf("OpenReadKey = %v, want %v", err, readagent.ErrNotTheHolder)
	}
	if asked != 0 {
		t.Errorf("the passphrase was asked %d times, want none", asked)
	}
}

func TestOpenReadKeyWithNoTerminalAndNoAskpassIsLocked(t *testing.T) {
	w := newPassphraseWorld(t, "")
	w.admin.Terminal = false
	_, recorded := newReadKeyPair(t)
	if err := os.MkdirAll(w.paths.Owner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(w.paths.Owner, SealedReadKeyFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, passphraseDevice(recorded)); !errors.Is(err, ErrReadKeyLocked) {
		t.Errorf("OpenReadKey = %v, want %v", err, ErrReadKeyLocked)
	}
}

func eachStateFile(t *testing.T, root string, fn func(path string, raw []byte)) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && d.Name() == keysDir:
			return filepath.SkipDir
		case !d.Type().IsRegular():
			return nil
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a file that init just made in the test's own directory
		if err != nil {
			return err
		}
		fn(path, raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPassphraseTierWritesNoPassphraseAndNoPlainKey(t *testing.T) {
	const canary = "canary-passphrase-4c1d"
	program, runs := countingAskpass(t, canary)
	w := newPassphraseWorld(t, program)
	w.admin.Terminal = false
	s, err := w.admin.saveFirstKey(t.Context(), w.paths.Owner, &passphraseStore{a: w.admin, dir: w.paths.Owner}, skKey(w))
	if err != nil || s.ReadKeyStore != passphraseStoreName {
		t.Fatalf("saveFirstKey = %q, %v, want the read key in %q", s.ReadKeyStore, err, passphraseStoreName)
	}
	var sawSealed bool
	for _, root := range []string{w.paths.Owner, w.admin.Getenv("XDG_RUNTIME_DIR")} {
		eachStateFile(t, root, func(path string, raw []byte) {
			sawSealed = sawSealed || filepath.Base(path) == SealedReadKeyFile
			if bytes.Contains(raw, []byte(canary)) {
				t.Errorf("%s holds the passphrase", path)
			}
			if _, err := ssh.ParseRawPrivateKey(raw); err == nil {
				t.Errorf("%s holds a private key with no passphrase", path)
			}
		})
	}
	if !sawSealed {
		t.Errorf("the walk did not see %s", SealedReadKeyFile)
	}
	if n := runsOf(t, runs); n != 2 {
		t.Errorf("setup asked %d times, want the new passphrase and its confirmation", n)
	}
	if _, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, s); err != nil {
		t.Fatalf("OpenReadKey after setup = %v", err)
	}
	if n := runsOf(t, runs); n != 2 {
		t.Errorf("OpenReadKey asked, and the program has run %d times in all, want 2", n)
	}
}

func TestOpenReadKeyWithAWrongPassphraseAsksOnceAndStartsNoHolder(t *testing.T) {
	w := newPassphraseWorld(t, "")
	priv, pub := newReadKeyPair(t)
	sealed, err := secretstore.EncryptKey(privateKeyFile(t, priv), []byte("the right one"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(w.paths.Owner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteNewKeyFile(filepath.Join(w.paths.Owner, SealedReadKeyFile), sealed); err != nil {
		t.Fatal(err)
	}
	var asked, started int
	w.admin.Passphrase = func(string) ([]byte, error) { asked++; return []byte("a wrong one"), nil }
	w.admin.StartReadAgent = func(context.Context, func(string) string, string, ssh.PublicKey, []byte) error { started++; return nil }
	if _, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, passphraseDevice(pub)); err == nil || !strings.Contains(err.Error(), "passphrase is wrong") {
		t.Errorf("OpenReadKey = %v, want an error that says the passphrase is wrong", err)
	}
	if asked != 1 || started != 0 {
		t.Errorf("asked %d times and started %d holders, want 1 and 0", asked, started)
	}
}

func TestOpenJoinsAHolderThatIsAlreadyRunningOnlyWhenItHoldsTheKey(t *testing.T) {
	tests := []struct {
		name    string
		sameKey bool
	}{
		{"a holder of this key", true},
		{"a holder of another key", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newPassphraseWorld(t, "")
			priv, pub := newReadKeyPair(t)
			held, _ := newReadKeyPair(t)
			if tc.sameKey {
				held = priv
			}
			sealed, err := secretstore.EncryptKey(privateKeyFile(t, priv), []byte("the right one"))
			if err != nil {
				t.Fatal(err)
			}
			w.admin.Passphrase = func(string) ([]byte, error) { return []byte("the right one"), nil }
			if err := serveHolder(t)(t.Context(), w.admin.Getenv, w.paths.Owner, pub, privateKeyFile(t, held)); err != nil {
				t.Fatal(err)
			}
			key, err := (&passphraseStore{a: w.admin, dir: w.paths.Owner}).Open(t.Context(), sealed)
			switch {
			case tc.sameKey && (err != nil || len(key) == 0):
				t.Errorf("Open = %d bytes, %v, want the key and no error", len(key), err)
			case !tc.sameKey && (!errors.Is(err, readagent.ErrNotTheHolder) || key != nil):
				t.Errorf("Open = %d bytes, %v, want no key and %v", len(key), err, readagent.ErrNotTheHolder)
			}
		})
	}
}

func TestAFailureAfterSealForgetsThePassphrase(t *testing.T) {
	w := newPassphraseWorld(t, "")
	var kept []byte
	var asked int
	w.admin.Passphrase = func(string) ([]byte, error) {
		asked++
		answer := []byte("a good one")
		if asked == 1 {
			kept = answer
		}
		return answer, nil
	}
	dir := w.paths.Owner
	stuck := filepath.Join(dir, TempKeyName(SealedReadKeyFile), "x")
	if err := os.MkdirAll(stuck, 0o700); err != nil {
		t.Fatal(err)
	}
	store := &passphraseStore{a: w.admin, dir: dir}
	if _, err := w.admin.saveFirstKey(t.Context(), dir, store, Key{}); err == nil {
		t.Fatal("saveFirstKey succeeded, want the write of the sealed file to fail")
	}
	if len(kept) == 0 || !bytes.Equal(kept, make([]byte, len(kept))) || store.kept != nil {
		t.Errorf("the kept passphrase is %q, and the store holds %q, want it zeroed and dropped", kept, store.kept)
	}
}

func TestReadKeyNoticePromisesWhatTheHoldersSocketLasts(t *testing.T) {
	tests := []struct{ name, xdg, goos, want, notWant string }{
		{"a session directory", "/run/user/1000", "linux", "until you log out", "restarts"},
		{"no session directory", "", "linux", "until this computer restarts", "log out"},
		{"a Mac with no session directory", "", "darwin", "until you log out", "restarts"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := readKeyNotice(func(string) string { return tc.xdg }, tc.goos)
			if !strings.Contains(got, tc.want) || strings.Contains(got, tc.notWant) {
				t.Errorf("the notice is %q, want it to say %q and not %q", got, tc.want, tc.notWant)
			}
		})
	}
}
