package localstore

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
)

const backupTenant = "00000000-0000-4000-8000-000000000001"

func TestABackupRoundTripsWithItsPinsAndImportRefusesWhatIsNoBackupOrWouldReplaceAStore(t *testing.T) {
	from := t.TempDir()
	pins := hosts.Hosts{"web2": {Key: keyLine(t, ed25519Key(t)), ReportKey: keyLine(t, p384Key(t)), Pin: hosts.PinFingerprint, EnrolledAt: 1}}
	if err := hosts.Save(from, pins); err != nil {
		t.Fatal(err)
	}
	exported := time.Unix(1_800_000_000, 0).UTC()
	raw, _, err := Export(t.Context(), from, backupTenant, exported)
	if err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(t.TempDir(), "backup.json")
	if err := os.WriteFile(backupPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, shown, err := OpenBackup(backupPath); err != nil || shown.Tenant != backupTenant || !shown.Exported.Equal(exported) || len(shown.Pins) != 1 || !strings.HasPrefix(shown.Pins[0], "web2 SHA256:") {
		t.Fatalf("OpenBackup = %+v, %v, want the exported tenant, time and pin", shown, err)
	}
	to := t.TempDir()
	if err := Import(t.Context(), to, raw); err != nil {
		t.Fatal(err)
	}
	// A recovery that stopped after its store moved on runs again with the same backup.
	if err := os.WriteFile(filepath.Join(to, Dir, File), []byte(`{"records":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Import(t.Context(), to, raw); err != nil {
		t.Errorf("a rerun with the same backup, after the store moved on, was refused: %v", err)
	}
	if got, err := hosts.Load(to); err != nil || !reflect.DeepEqual(got, pins) {
		t.Errorf("the new device pins %v (%v), want the backup's %v", got, err, pins)
	}

	for _, tc := range []struct {
		name, raw string
		says      string
	}{
		{"not JSON", "{", "not a backup"},
		{"another version", `{"v":2,"tenant":"` + backupTenant + `","store":{}}`, "another version"},
		{"no tenant", `{"v":1,"tenant":"x","store":{}}`, "names no tenant"},
		{"a store that does not read", `{"v":1,"tenant":"` + backupTenant + `","store":[]}`, "does not read"},
		{"over the cap", `{"v":1,"tenant":"` + backupTenant + `","store":{},"pad":"` + strings.Repeat("a", maxBytes) + `"}`, "over"},
		{"a pin that is no host key", `{"v":1,"tenant":"` + backupTenant + `","store":{},"hosts":{"web2":{"key":"x","pin":"fingerprint","enrolled_at":1}}}`, "its pins"},
		{"a store of another account where one is", `{"v":1,"tenant":"` + backupTenant + `","store":{"records":[]}}`, "never replaces one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.says == "never replaces one" {
				dir = to
			}
			err := Import(t.Context(), dir, []byte(tc.raw))
			if err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("Import = %v, want a refusal that says %q", err, tc.says)
			}
			if tc.says != "never replaces one" && !errors.Is(err, ErrBackup) {
				t.Errorf("Import = %v, want ErrBackup", err)
			}
		})
	}
}

func keyLine(t *testing.T, k any) string {
	t.Helper()
	pub, err := ssh.NewPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func ed25519Key(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func p384Key(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &k.PublicKey
}
