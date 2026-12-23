package localstore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
)

// The pins that a recovery shows before the owner confirms must be names that a pin store would take.
func TestOpenBackupRefusesAPinNameThatCouldRewriteTheListItShows(t *testing.T) {
	b := backup{V: 1, Tenant: "123e4567-e89b-42d3-a456-426614174000", Store: json.RawMessage("{}"),
		Hosts: hosts.Hosts{"web1 SHA256:good\r\x1b[2K": {Key: keyLine(t, ed25519Key(t))}}}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "backup.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, shown, err := OpenBackup(path); err == nil && strings.ContainsAny(strings.Join(shown.Pins, ""), "\r\x1b") {
		t.Errorf("OpenBackup shows the pin %q, with control characters", shown.Pins[0])
	}
}
