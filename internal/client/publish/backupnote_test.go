package publish

import (
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/localstore"
)

func TestStatusSaysWhenNoBackupWasWrittenOrTheLastOneIsOlderThanThePolicy(t *testing.T) {
	owner := t.TempDir()
	note := func(head uint64) string {
		t.Helper()
		got, err := backupNote(owner, head)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := note(3); !strings.Contains(got, "No backup of this account was written") {
		t.Fatalf("with no backup, status says %q", got)
	}
	if err := localstore.MarkExported(owner, 3); err != nil {
		t.Fatal(err)
	}
	if got := note(3); got != "" {
		t.Fatalf("with a backup of the head, status says %q, want nothing", got)
	}
	if got := note(4); !strings.Contains(got, "holds policy version 3 and the policy is at version 4") {
		t.Fatalf("with a backup older than the head, status says %q", got)
	}
}
