// Package testexe writes the programs that tests run. It is for tests alone, and depguard's testonly rule in .golangci.yml
// fails a non-test file that imports it.
package testexe

import (
	"os/exec"
	"strings"
	"testing"
)

// Write puts script at path as an executable file that only its owner can run. A child shell writes it, so the test
// process never holds a descriptor open for writing on the file. A fork that another goroutine starts copies the
// process's descriptors until the child execs, and while one copy is open for writing, exec of the file fails with
// ETXTBSY ("text file busy").
func Write(t testing.TB, path, script string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `umask 077 && cat >"$1" && chmod 700 "$1"`, "sh", path) //nolint:gosec // G204: path is a positional argument, never shell text
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("testexe: write %s: %v: %s", path, err, out)
	}
}
