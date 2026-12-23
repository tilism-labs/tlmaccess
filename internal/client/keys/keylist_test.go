package keys

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tlmaccess/internal/nonettest"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/internal/signer/signertest"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const (
	exampleTenant  = "123e4567-e89b-42d3-a456-426614174000"
	exampleService = "https://coordinator.example.com:8443"
	examplePin     = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	exampleReadKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV"
	exampleMac     = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO0U1qK4DR5AU8bKKflWrpMMsbbt/1IvS8+WewHWwJgShLeAn6pKcVr2193+D6jUpcV9GIKAgpMfaDeRmkKDils="
	exampleBackup  = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBDZLPQrkY7riqxYOeFB/ek7AMiLWny+wpISMK+trwQSfVH/NTT44eCRxduqIdFjpEJw6MpaFPQPq75vLB17Iwe0AAAAEc3NoOg=="
	examplePhone   = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBEv5DSJh+lhW3CDjKUxPlv+r/wiQ747mXYZ9qqYH3BPJcxHC99p3zGgu/Y0XvWocm/o6rZjS4Y1KVoz0NG/Icw8AAAAEc3NoOg=="
)

func withExampleAccount(s *State) {
	s.Tenant, s.CoordinatorURL, s.CoordinatorPin = exampleTenant, exampleService, examplePin
}

func secretsOf(t *testing.T, w *world, keys []Key) map[string]string {
	t.Helper()
	secrets := map[string]string{}
	for i, line := range w.readKeyLines(t) {
		secrets[fmt.Sprintf("line %d of the read key", i)] = line
	}
	for _, k := range keys {
		if k.Signer.Path != "" {
			secrets["the signer path of "+k.Label] = k.Signer.Path
		}
		for _, c := range k.Signer.Cmd {
			secrets["the signer command of "+k.Label] = c
		}
	}
	return secrets
}

func TestKeyListJSONMatchesTheFullExampleOfJSONMd(t *testing.T) {
	w := newWorld(t, "", presence)
	dir := t.TempDir()
	script := filepath.Join(dir, "mac-signer")
	testexe.Write(t, script, "#!/bin/sh\n: >\"$0.ran\"\n")
	handles := map[string]string{"backup-1": filepath.Join(dir, "backup-1-handle"), "phone": filepath.Join(dir, "phone-handle")}
	for _, path := range handles {
		if err := os.WriteFile(path, []byte("handle"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keys := []Key{
		{Label: "mac", Pub: exampleMac, Storage: signer.StorageSE, Kind: signer.StorageSE, Checked: checkTime.Unix(),
			Signer: signer.Config{Kind: signer.KindExec, Cmd: []string{script}, Presence: true, Pub: signertest.Pub()}},
		{Label: "backup-1", Pub: exampleBackup, Storage: signer.StorageSK, Kind: signer.StorageSK,
			Signer: signer.Config{Kind: signer.KindSK, Path: handles["backup-1"]}},
		{Label: "phone", Pub: examplePhone, Storage: kindDevice, Kind: kindDevice, Staged: true,
			Signer: signer.Config{Kind: signer.KindSK, Path: handles["phone"]}},
	}
	w.saveWithReadKey(t, keys)
	secrets := secretsOf(t, w, keys)
	w.setState(t, func(s *State) {
		withExampleAccount(s)
		s.Published, s.ReadKey = true, exampleReadKey
	})

	err := w.admin.List(true)
	if _, statErr := os.Stat(script + ".ran"); statErr == nil {
		t.Error("key list --json ran the signer command of mac")
	}
	if err != nil {
		t.Fatalf("key list --json: %v", err)
	}
	for name, text := range secrets {
		if strings.Contains(w.out.String(), text) {
			t.Errorf("key list --json printed %s", name)
		}
	}
	examples := jsondoctest.Examples(t, "`tlmaccess key list --json`")
	if len(examples) != 2 {
		t.Fatalf("the key list --json section holds %d json examples, want the full one and the not-set-up one", len(examples))
	}
	if w.out.String() != examples[0] {
		t.Errorf("key list --json printed\n%s\nand the first example of cmd/tlmaccess/JSON.md is\n%s", w.out.String(), examples[0])
	}
}

func TestKeyListTextHasTheAccountAndReadKeyAboveTheTable(t *testing.T) {
	tests := []struct {
		name   string
		change func(*State)
		want   []string
	}{
		{"an account and a read key", func(s *State) { withExampleAccount(s); s.ReadKey = exampleReadKey }, []string{
			"account   " + exampleTenant,
			"service   " + exampleService,
			"pin       " + examplePin,
			"read key  SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q",
		}},
		{"an account with no service", func(s *State) {
			s.Tenant, s.CoordinatorURL, s.CoordinatorPin, s.ReadKey = exampleTenant, svc.LocalURL, svc.LocalPin, exampleReadKey
		}, []string{
			"account   " + exampleTenant,
			"service   none, as this device runs the account",
			"read key  SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q",
		}},
		{"no account and no read key", func(s *State) { s.ReadKey = "" }, []string{
			"account   none yet, waiting for the account token",
			"read key  none",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.withKey(t)
			w.setState(t, tc.change)
			if err := w.admin.List(false); err != nil {
				t.Fatal(err)
			}
			head, _, _ := strings.Cut(w.out.String(), "\n\n")
			if head != strings.Join(tc.want, "\n") {
				t.Errorf("key list printed %q above its table, want %q", head, tc.want)
			}
		})
	}
}

func TestKeyListRefusesAStateWhoseTextIsOutsideItsGrammar(t *testing.T) {
	tests := []struct {
		name   string
		change func(*State)
		field  string
	}{
		{"a label with an escape sequence", func(s *State) { s.Keys[0].Label = "lap\x1b[2Jtop" }, "label"},
		{"a tenant with an escape sequence", func(s *State) { s.Tenant = "\x1b]0;x\x07" }, "tenant"},
		{"a kind with an escape sequence", func(s *State) { s.Keys[0].Kind = "sk\x1b[2J" }, "kind"},
	}
	for _, tc := range tests {
		for _, asJSON := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, json=%t", tc.name, asJSON), func(t *testing.T) {
				w := newWorld(t, "", presence)
				w.withKey(t)
				w.setState(t, func(s *State) { withExampleAccount(s); tc.change(s) })
				err := w.admin.List(asJSON)
				switch {
				case err == nil:
					t.Fatal("key list accepted the state")
				case !strings.Contains(err.Error(), tc.field):
					t.Errorf("the error %q does not name the %s", err, tc.field)
				case strings.ContainsRune(err.Error(), '\x1b'):
					t.Errorf("the error %q holds the escape character of the value", err)
				}
				if w.out.Len() != 0 {
					t.Errorf("key list printed %q before it refused", w.out.String())
				}
			})
		}
	}
}

// An exec key's helper may be `ssh host my-signer`, so a listing that started one would reach the network, and a package that
// links no network client can't call the coordination service from a read command.
func TestTheKeysPackageImportsNoNetworkClient(t *testing.T) {
	nonettest.NoNetworkClientImports(t, "golang.org/x/crypto/ssh")
}
