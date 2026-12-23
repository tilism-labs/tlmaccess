package cmdtab

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
	"github.com/tilism-labs/tlmaccess/internal/client/secretstore"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
)

func publicKeyLine(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}

func TestKeyRequireTakesOneNumber(t *testing.T) {
	for _, args := range [][]string{{"key", "require"}, {"key", "require", "two"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, args); code != ExitUsage || !strings.Contains(errOut.String(), "key require takes 1 number") {
				t.Errorf("%q = %d, stderr %q, want %d and the usage of key require", args, code, errOut.String(), ExitUsage)
			}
		})
	}
}

func runReview(ctx context.Context, doc *publish.ReviewDoc, err error, args ...string) (code, ran int, stdout, stderr string) {
	table := Commands()
	for i := range table {
		if table[i].Name == "key review" {
			table[i].Handler = keyReviewOver(func(context.Context, *publish.ReviewAnswer) (*publish.ReviewDoc, error) {
				ran++
				return doc, err
			})
		}
	}
	var out, errOut bytes.Buffer
	none := func(string) string { return "" }
	env := Env{Machine: machine.New(none), Admin: keys.New(none), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	code = Dispatch(ctx, table, env, slices.Concat([]string{"key", "review"}, args))
	return code, ran, out.String(), errOut.String()
}

func TestKeyReviewRefusesFlagsThatBreakTheirRules(t *testing.T) {
	hash := "sha256:" + strings.Repeat("a", 64)
	call := signer.WithCallbacks(t.Context(), func([]string, []byte) ([]byte, []byte, int, error) { return nil, nil, 1, nil }, nil)
	for _, tc := range []struct {
		name string
		ctx  context.Context
		args []string
		want string
	}{
		{"an argument", t.Context(), []string{"--json", "mac"}, "key review takes no arguments"},
		{"a call into the app without --json", call, nil, "a call into the app has none. Run it with --json"},
		{"a --retire with no --offer", t.Context(), []string{"--json", "--retire", hash}, "--retire comes only with --offer"},
		{"all beside an ID", t.Context(), []string{"--json", "--offer", hash, "--retire", "all", "--retire", hash}, "--retire all comes alone"},
		{"an ID given twice", t.Context(), []string{"--json", "--offer", hash, "--retire", hash, "--retire", hash}, "--retire names each record at most once"},
		{"an --offer that is no hash", t.Context(), []string{"--json", "--offer", "sha256:AB"}, "--offer takes the offer"},
		{"a --retire that is no record ID", t.Context(), []string{"--json", "--offer", hash, "--retire", "first"}, "--retire takes a record ID"},
		{"an --offer given twice", t.Context(), []string{"--json", "--offer", hash, "--offer", hash}, "--offer comes at most once"},
		{"an --offer at the terminal", t.Context(), []string{"--offer", hash}, "--offer and --retire come only with --json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, ran, out, errOut := runReview(tc.ctx, &publish.ReviewDoc{}, nil, tc.args...)
			if code != ExitUsage || ran != 0 || out != "" || !strings.Contains(errOut, tc.want) {
				t.Errorf("%q = %d after %d runs, stdout %q, stderr %q, want %d with no run, nothing on stdout and %q", tc.args, code, ran, out, errOut, ExitUsage, tc.want)
			}
		})
	}
}

func TestKeyReviewJSONEndsWithTheExitOfRule10(t *testing.T) {
	stop := "service"
	for _, tc := range []struct {
		name  string
		doc   publish.ReviewDoc
		err   error
		code  int
		print string
	}{
		{"a wait", publish.ReviewDoc{WaitingFor: []string{"hosts"}}, nil, ExitLook, `"waiting_for":["hosts"]`},
		{"a stop", publish.ReviewDoc{Stop: &stop}, errors.New("the service is down"), ExitFailed, `"stop":"service"`},
		{"another command's lock", publish.ReviewDoc{}, fmt.Errorf("lock: %w", localstate.ErrBusy), ExitBusy, ""},
		{"a locked read key", publish.ReviewDoc{}, fmt.Errorf("read key: %w", keys.ErrReadKeyLocked), ExitLocked, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, out, errOut := runReview(t.Context(), &tc.doc, tc.err, "--json")
			if code != tc.code || (out != "") != (tc.print != "") || !strings.Contains(out, tc.print) {
				t.Errorf("exit %d, stdout %q, stderr %q, want exit %d and stdout with %q", code, out, errOut, tc.code, tc.print)
			}
		})
	}
}

func TestKeyAddTakesThePublicKeyFileOfItsFlag(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	owner := filepath.Join(dir, "tlmaccess", "owner")
	first := keys.Key{Label: "laptop", Pub: publicKeyLine(t), Storage: "device", Kind: "device"}
	if err := keys.Save(owner, keys.State{Keys: []keys.Key{first}}); err != nil {
		t.Fatal(err)
	}
	phone := publicKeyLine(t)
	file := filepath.Join(t.TempDir(), "phone.pub")
	if err := os.WriteFile(file, []byte(phone+" me@phone.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	if code := Dispatch(t.Context(), Commands(), env, []string{"key", "add", "phone", "--pub", file}); code != ExitDone {
		t.Fatalf("key add exited %d, stderr %q", code, errOut.String())
	}
	s, err := keys.Load(owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Keys) != 2 || s.Keys[1].Label != "phone" || s.Keys[1].Pub != phone || s.Keys[1].Kind != "device" {
		t.Errorf("saved keys = %+v, want laptop and a device key called phone holding %q", s.Keys, phone)
	}
}

func sealedReadKey(t *testing.T, owner string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := secretstore.EncryptKey(pem.EncodeToMemory(block), []byte("a passphrase of the test"))
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.WriteNewKeyFile(filepath.Join(owner, keys.SealedReadKeyFile), sealed); err != nil {
		t.Fatal(err)
	}
}

func TestKeyUnlockExitCodes(t *testing.T) {
	tests := []struct {
		name         string
		args         []string
		askpassFails bool
		code         int
		stdout       string
		says         string
	}{
		{name: "an argument", args: []string{"key", "unlock", "mac"}, code: ExitUsage, says: "key unlock takes no arguments"},
		{name: "no way to ask", args: []string{"key", "unlock"}, code: ExitLocked, says: "tlmaccess key unlock"},
		{name: "no way to ask with --json", args: []string{"key", "unlock", "--json"}, code: ExitLocked, says: "tlmaccess key unlock"},
		{name: "a cancelled askpass with --json is a stop", args: []string{"key", "unlock", "--json"}, askpassFails: true, code: ExitLook,
			stdout: `{"v":1,"outcome":null,"until":null,"stop":"cancelled"}` + "\n", says: "askpass program that failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "u") //nolint:usetesting // t.TempDir() can pass the limit of a unix socket's path
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			askpass := ""
			if tc.askpassFails {
				askpass = filepath.Join(dir, "askpass")
				testexe.Write(t, askpass, "#!/bin/sh\nexit 1\n")
			}
			getenv := func(k string) string {
				switch k {
				case "XDG_CONFIG_HOME":
					return dir
				case "SSH_ASKPASS":
					return askpass
				}
				return ""
			}
			state := keys.State{
				Keys:    []keys.Key{{Label: "mac", Pub: publicKeyLine(t)}},
				ReadKey: publicKeyLine(t), ReadKeyStore: "passphrase",
			}
			owner := filepath.Join(dir, "tlmaccess", "owner")
			if err := keys.Save(owner, state); err != nil {
				t.Fatal(err)
			}
			if tc.askpassFails {
				sealedReadKey(t, owner)
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != tc.code || !strings.Contains(errOut.String(), tc.says) || out.String() != tc.stdout {
				t.Errorf("%q = %d, stdout %q, stderr %q, want %d, stdout %q and %q", tc.args, code, out.String(), errOut.String(), tc.code, tc.stdout, tc.says)
			}
		})
	}
}

func TestKeyListJSONOnAMachineWithNoKeysPrintsTheNotSetUpExample(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	var out, errOut bytes.Buffer
	env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	if code := Dispatch(t.Context(), Commands(), env, []string{"key", "list", "--json"}); code != ExitDone {
		t.Fatalf("key list --json exited %d, stderr %q", code, errOut.String())
	}
	examples := jsondoctest.Examples(t, "`tlmaccess key list --json`")
	if len(examples) != 2 {
		t.Fatalf("the key list --json section holds %d json examples, want the full one and the not-set-up one", len(examples))
	}
	if out.String() != examples[1] || errOut.Len() != 0 {
		t.Errorf("key list --json printed %q with stderr %q, want the second example of cmd/tlmaccess/JSON.md, %q, and no stderr", out.String(), errOut.String(), examples[1])
	}
}
