package agentdir

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

func TestAddLocalNeverReplacesAnAgentDirectoryThatHoldsARecordOrAKey(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, dir string)
	}{
		{"a record with a CA key", func(t *testing.T, dir string) {
			_, pub := freshKey(t)
			if err := Save(dir, Record{CAKey: keyLine(pub)}); err != nil {
				t.Fatal(err)
			}
		}},
		{"a key file and no record", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, SealedKeyFile), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := privateScratch(t)
			paths, err := localstate.Resolve(func(k string) string {
				if k == "HOME" || k == "XDG_CONFIG_HOME" {
					return base
				}
				return ""
			}, "", privateScratch(t))
			if err != nil {
				t.Fatal(err)
			}
			tc.plant(t, paths.Agent)
			before, err := os.ReadDir(paths.Agent)
			if err != nil {
				t.Fatal(err)
			}
			published := false
			publish := func(context.Context, string, string) error { published = true; return nil }
			s := Setup{Admin: keys.Admin{Stores: secretstoretest.New(t, "fake-store")}}
			err = s.AddLocal(t.Context(), paths, keys.LocalAccount(testTenant), policydoc.Parsed{}, publish)
			if !errors.Is(err, errAgentDirTaken) || published {
				t.Fatalf("AddLocal over %s = %v and published %v, want %v and no publish", tc.name, err, published, errAgentDirTaken)
			}
			if after, err := os.ReadDir(paths.Agent); err != nil || len(after) > len(before)+1 {
				t.Errorf("the directory went from %d entries to %d (%v), want at most the lock added", len(before), len(after), err)
			}
		})
	}
}
