package cmdtab

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

func TestAnAccountWithNoServiceRefusesServiceCommandsAndOnlyItExportsABackup(t *testing.T) {
	for _, tc := range []struct {
		name  string
		local bool
		args  []string
		says  string
	}{
		{"device add", true, []string{"device", "add", "phone"}, "device add needs Tilism Access's service, for more than 1 owner device"},
		{"ca managed", true, []string{"ca", "managed"}, "ca managed needs Tilism Access's service"},
		{"approve", true, []string{"approve", "r-1"}, "approve needs Tilism Access's service"},
		{"agent revoke --offline", true, []string{"agent", "revoke", "--offline", "bot"}, "agent revoke --offline is for a coordination service that is down"},
		{"state export of an account at a service", false, []string{"state", "export", "backup.json"}, errExportService.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := statusCall(t, machine.Stored{machine.Owner: machine.Done}, nil, nil)
			if tc.local {
				editOwnerState(t, c, func(s *keys.State) { s.CoordinatorURL, s.CoordinatorPin = svc.LocalURL, svc.LocalPin })
			}
			tc.args = append([]string(nil), tc.args...)
			if tc.args[0] == "state" {
				tc.args[2] = filepath.Join(t.TempDir(), tc.args[2])
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: c.Admin, Machine: c.Machine, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != ExitUsage || !strings.Contains(errOut.String(), tc.says) {
				t.Errorf("%q = %d with stderr %q, want %d and %q", tc.args, code, errOut.String(), ExitUsage, tc.says)
			}
		})
	}
}
