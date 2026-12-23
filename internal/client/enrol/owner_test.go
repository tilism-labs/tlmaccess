package enrol

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
	"github.com/tilism-labs/tlmaccess/internal/enroltest"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

func TestOwnerConfigOpensASessionOnlyForAServerThatHasABlock(t *testing.T) {
	dir, exe := ownerConfigDir(t)
	key := enroltest.Line(enroltest.NewSigner(t).PublicKey())
	entries, err := policydoc.NewEntries(
		policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{Target: "ops@127.0.0.1"}},
		policydoc.Entry[policydoc.Host]{Name: "web2"},
		policydoc.Entry[policydoc.Host]{Name: "web3", Value: policydoc.Host{Target: "ops@127.0.0.1"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	pins := hosts.Hosts{
		"web1": {Key: key, ReportKey: enroltest.Line(enroltest.NewReportSigner(t).PublicKey()), Pin: hosts.PinKnownHosts, EnrolledAt: 1},
		"web2": {Key: enroltest.Line(enroltest.NewSigner(t).PublicKey()), ReportKey: enroltest.Line(enroltest.NewReportSigner(t).PublicKey()), Pin: hosts.PinKnownHosts, EnrolledAt: 1},
	}
	config, err := WriteOwnerConfig(sshconfig.Input{State: filepath.Join(dir, "s"), Exe: exe, Head: policydoc.Doc{Hosts: entries}, Hosts: pins})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		config OwnerConfig
		server string
		want   string
		is     error
	}{
		{name: "a server that has a block", config: config, server: "web1"},
		{name: "a config that was never written", config: OwnerConfig{}, server: "web1", is: ErrNoOwnerBlock, want: "lists no server"},
		{name: "a server that the head does not list", config: config, server: "web9", is: ErrNoOwnerBlock, want: "lists no server"},
		{name: "a server with no target", config: config, server: "web2", is: ErrNoOwnerBlock, want: "no target in the policy"},
		{name: "a server that this device did not pin", config: config, server: "web3", is: ErrNoOwnerBlock, want: "not pinned on this device"},
		{name: "a name that is no server name", config: config, server: "-oProxyCommand=x", want: "not a server name"},
		{name: "a server whose target's user the config does not hold", config: OwnerConfig{refused: map[string]string{"web1": ""}},
			server: "web1", is: ErrNoOwnerBlock, want: "target's user is unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			session, err := tc.config.Open(nil, tc.server)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("Open(%q) = %v, want a session", tc.server, err)
			case tc.want == "":
				if err := session.Close(); err != nil {
					t.Errorf("Close = %v, want nil: an owner session holds no directory", err)
				}
				return
			case err == nil:
				t.Fatalf("Open(%q) succeeded, want a refusal with %q", tc.server, tc.want)
			case tc.is != nil && !errors.Is(err, tc.is), !strings.Contains(err.Error(), tc.want):
				t.Fatalf("Open(%q) = %v, want %v and %q", tc.server, err, tc.is, tc.want)
			}
		})
	}
}

func TestOwnerSessionsDialTheTargetsUser(t *testing.T) {
	rows := []struct {
		name     string
		grants   []policydoc.Grant
		userLine string
	}{
		{name: "the owner's 1 account is the config's User", grants: []policydoc.Grant{ownerGrant("alice")},
			userLine: "    User alice\n"},
		{name: "the owner's several accounts leave the config no User", grants: []policydoc.Grant{ownerGrant("alice"), ownerGrant("deploy")}},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			dir, exe := ownerConfigDir(t)
			entries, err := policydoc.NewEntries(policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{Target: "root@127.0.0.1"}})
			if err != nil {
				t.Fatal(err)
			}
			pins := hosts.Hosts{"web1": {Key: enroltest.Line(enroltest.NewSigner(t).PublicKey()),
				ReportKey: enroltest.Line(enroltest.NewReportSigner(t).PublicKey()), Pin: hosts.PinKnownHosts, EnrolledAt: 1}}
			head := policydoc.Doc{Hosts: entries, Grants: policydoc.NewList(tc.grants...)}
			config, err := WriteOwnerConfig(sshconfig.Input{State: filepath.Join(dir, "s"), Exe: exe, Head: head, Hosts: pins})
			if err != nil {
				t.Fatal(err)
			}
			written, err := os.ReadFile(config.path)
			if err != nil {
				t.Fatal(err)
			}
			if got := userLines(string(written)); got != tc.userLine {
				t.Errorf("the config's User lines are %q, want %q:\n%s", got, tc.userLine, written)
			}
			session, err := config.Open(nil, "web1")
			if err != nil {
				t.Fatal(err)
			}
			if session.target != "root@web1" {
				t.Errorf("the session dials %q, want root@web1", session.target)
			}
		})
	}
}

func ownerGrant(account string) policydoc.Grant {
	return policydoc.Grant{Who: policydoc.OwnerWho, As: account, On: "web1"}
}

func userLines(config string) string {
	var b strings.Builder
	for line := range strings.Lines(config) {
		if strings.HasPrefix(line, "    User ") {
			b.WriteString(line)
		}
	}
	return b.String()
}

func ownerConfigDir(t *testing.T) (dir, exe string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "p") //nolint:usetesting // a socket path below t.TempDir can be too long
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	exe = filepath.Join(dir, "ensure-stub")
	testexe.Write(t, exe, "#!/bin/sh\nexit 0\n")
	return dir, exe
}
