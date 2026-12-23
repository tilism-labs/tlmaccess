package journey

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/testexe"
)

func fakeTilism(t *testing.T, script string) *Tilism {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "tlmaccess")
	testexe.Write(t, bin, "#!/bin/sh\n"+script)
	tl, err := NewTilism(bin, dir)
	if err != nil {
		t.Fatal(err)
	}
	tl.poll = 10 * time.Millisecond
	tl.idle = 300 * time.Millisecond
	return tl
}

func skipWithoutPTY(t *testing.T) {
	t.Helper()
	master, slave, err := openPTY()
	if errors.Is(err, errNoPTY) {
		t.Skip(err)
	}
	if err == nil {
		_ = master.Close()
		_ = slave.Close()
	}
}

func TestRunGivesTheChildTheScrubbedEnvironment(t *testing.T) {
	skipWithoutPTY(t)
	t.Setenv("SSH_AUTH_SOCK", "/canary/agent.sock")
	t.Setenv("TLMACCESS_STATE", "/canary/state")
	t.Setenv("TERM", "xterm-256color")
	tl := fakeTilism(t, `echo "sock=${SSH_AUTH_SOCK-unset}"; echo "home=$HOME"; echo "state=$TLMACCESS_STATE"; echo "term=$TERM"; echo "dir=$(pwd -P)"`)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	res, err := tl.Run(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(tl.home)
	if err != nil {
		t.Fatal(err)
	}
	want := "sock=unset\nhome=" + tl.home + "\nstate=" + filepath.Join(tl.home, "owner") + "\nterm=dumb\ndir=" + dir + "\n"
	if string(res.Output) != want {
		t.Errorf("the child printed %q, want %q", res.Output, want)
	}
}

// Every row's status line has equal versions, so the exit and the look lines alone decide.
func TestWaitAppliedCountsOnlyWhatStatusCountsAsApplied(t *testing.T) {
	skipWithoutPTY(t)
	const line = `echo "web1: applied version 3, expected 3, reported 1s ago, pin first-use"; `
	for _, c := range []struct {
		name   string
		script string
		want   bool
	}{
		{"exit 0", line + `exit 0`, true},
		{"exit 3 with a look line under another host only", line + `echo "  web10: not reporting since 2026-11-18T22:01:05Z"; exit 3`, true},
		{"exit 3 with a look line for a pin that nothing vouches for", line + `echo "  web1: the pin is first-use, so nothing confirms its key, and it does not count as applied."; exit 3`, false},
		{"exit 3 with a look line for another document at that version", line + `echo "  web1: runs another document at version 3 than the one that is expected"; exit 3`, false},
		{"an exit that is neither 0 nor 3", line + `exit 1`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			timeout := 500 * time.Millisecond
			if c.want {
				timeout = 20 * time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			err := fakeTilism(t, c.script).WaitApplied(ctx, "web1")
			switch {
			case c.want && err != nil:
				t.Errorf("WaitApplied returned %v, want nil", err)
			case !c.want && !errors.Is(err, context.DeadlineExceeded):
				t.Errorf("WaitApplied returned %v, want it to keep polling until the deadline", err)
			}
		})
	}
}
