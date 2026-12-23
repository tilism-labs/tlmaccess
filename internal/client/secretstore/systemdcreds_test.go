package secretstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
)

const echoBody = `case "$2" in
encrypt) base64 < "$d/stdin" ;;
decrypt) base64 -d < "$d/stdin" ;;
esac`

type credsStub struct{ dir string }

func installCredsStub(t *testing.T, version, body string) credsStub {
	t.Helper()
	dir := t.TempDir()
	script := fmt.Sprintf("#!/bin/sh\nd=%q\nif [ \"$1\" = --version ]; then echo %q; exit 0; fi\n"+
		"printf '%%s\\n' \"$@\" > \"$d/argv\"\nenv > \"$d/env\"\ncat > \"$d/stdin\"\n%s\n", dir, version, body)
	testexe.Write(t, filepath.Join(dir, credsProgram), script)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return credsStub{dir}
}

func (c credsStub) record(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(c.dir, name)) //nolint:gosec // G304: a file that the stub wrote in the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSystemdCredsIsNotStartedForACallIntoTheApp(t *testing.T) {
	stub := installCredsStub(t, "systemd 259 (259.9)", echoBody)
	ctx := signer.WithCallbacks(t.Context(), func([]string, []byte) ([]byte, []byte, int, error) { return nil, nil, 0, nil }, nil)
	s := newSystemdCreds(1 << 10)
	if _, err := s.Seal(ctx, []byte("key")); err == nil || !strings.Contains(err.Error(), "not started for a call into the app") {
		t.Errorf("Seal in a call into the app: got %v, want the refusal", err)
	}
	if _, err := s.Open(ctx, []byte("sealed")); err == nil || !strings.Contains(err.Error(), "not started for a call into the app") {
		t.Errorf("Open in a call into the app: got %v, want the refusal", err)
	}
	if _, err := os.Stat(filepath.Join(stub.dir, "argv")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("systemd-creds ran, and left %v for its argv", err)
	}
}

func TestSystemdCredsRunIsBounded(t *testing.T) {
	const canary = "-----BEGIN CANARY-----\nnot a key\n-----END CANARY-----\n"
	for _, tc := range []struct {
		name     string
		body     string
		max      int
		deadline time.Duration
		check    func(t *testing.T, stub credsStub, out []byte, err error, took time.Duration)
	}{
		{"the key reaches only stdin", echoBody, 1 << 10, time.Minute,
			func(t *testing.T, stub credsStub, _ []byte, err error, _ time.Duration) {
				if err != nil {
					t.Fatal(err)
				}
				if got, want := stub.record(t, "stdin"), canary; got != want {
					t.Errorf("the child's stdin is %d bytes, want the key's %d", len(got), len(want))
				}
				if got, want := stub.record(t, "argv"), "--user\nencrypt\n--name=tlmaccess-key\n-\n-\n"; got != want {
					t.Errorf("the child's argv is %d bytes, want the constant %q", len(got), want)
				}
			}},
		{"a poisoned environment", echoBody, 1 << 10, time.Minute,
			func(t *testing.T, stub credsStub, _ []byte, err error, _ time.Duration) {
				if err != nil {
					t.Fatal(err)
				}
				env := stub.record(t, "env")
				if !strings.Contains(env, "PATH=") {
					t.Fatalf("the child's environment has no PATH, so the check below proves nothing: %q", env)
				}
				for _, name := range []string{"LD_PRELOAD", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE"} {
					if strings.Contains(env, name+"=") {
						t.Errorf("%s reached the child", name)
					}
				}
			}},
		{"output over the cap", "head -c 65 /dev/zero | tr '\\0' x", 64, time.Minute,
			func(t *testing.T, _ credsStub, out []byte, err error, _ time.Duration) {
				if !errors.Is(err, localstate.ErrTooLarge) || out != nil {
					t.Errorf("got %d bytes and %v, want no bytes and ErrTooLarge", len(out), err)
				}
			}},
		{"a child past its deadline", "exec sleep 30", 1 << 10, 100 * time.Millisecond,
			func(t *testing.T, _ credsStub, out []byte, err error, took time.Duration) {
				if !errors.Is(err, context.DeadlineExceeded) || out != nil || took > 2*time.Second {
					t.Errorf("got %d bytes and %v after %s, want DeadlineExceeded within 2s", len(out), err, took)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LD_PRELOAD", "/nonexistent/tilism-test.so")
			t.Setenv("SSH_ASKPASS", "/nonexistent/askpass")
			t.Setenv("SSH_ASKPASS_REQUIRE", "force")
			stub := installCredsStub(t, "systemd 259 (259.9)", tc.body)
			s := systemdCreds{max: tc.max, deadline: tc.deadline}
			start := time.Now()
			out, err := s.Seal(context.Background(), []byte(canary))
			tc.check(t, stub, out, err, time.Since(start))
		})
	}
}
