package cmdtab

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

type ensureRun struct {
	args           []string
	withState      bool
	withCert       bool
	stderrTerminal bool
	controlling    bool
	agent          bool
}

func (r ensureRun) run(t *testing.T, state string) (code int, stdout, stderr string) {
	t.Helper()
	if r.withState && !r.agent {
		if err := os.MkdirAll(state, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(state, localstate.StateFile), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if r.withCert {
		writeLoginCert(t, state)
	}
	admin := keys.New(func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return filepath.Dir(state)
		}
		return ""
	})
	admin.StderrTerminal = r.stderrTerminal
	admin.Now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	var out, errOut bytes.Buffer
	env := Env{Admin: admin, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, ControllingTerminal: func() bool { return r.controlling }}
	flag := "--state"
	if r.agent {
		flag = "--agent-dir"
	}
	code = Dispatch(t.Context(), Commands(), env, append([]string{"ensure", flag, state}, r.args...))
	return code, out.String(), errOut.String()
}

func writeLoginCert(t *testing.T, state string) {
	t.Helper()
	key, ca := newTestKey(t), newTestKey(t)
	cert := &ssh.Certificate{
		Key: key.PublicKey(), CertType: ssh.UserCert, KeyId: policydoc.OwnerLoginKeyID, ValidPrincipals: []string{"ops@web1"},
		ValidAfter: 1_800_000_000 - 3600, ValidBefore: 1_800_000_000 + 3600,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if err := localstate.WriteFile(filepath.Join(state, localstate.LoginCertFile), ssh.MarshalAuthorizedKey(cert)); err != nil {
		t.Fatal(err)
	}
}

func newTestKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestEnsureAsksTheLoginKeyOfTheDevice(t *testing.T) {
	for _, terminal := range []bool{true, false} {
		t.Run("terminal "+strconv.FormatBool(terminal), func(t *testing.T) {
			code, stdout, stderr := ensureRun{args: []string{"web1"}, withState: true, withCert: true, stderrTerminal: terminal}.run(t, filepath.Join(t.TempDir(), "owner"))
			want := ExitDone
			if terminal {
				want = ExitFailed
			}
			if code != want || stdout != "" || !strings.Contains(stderr, "can't check your login for web1") || !strings.Contains(stderr, "no read key") {
				t.Errorf("ensure exited %d and wrote %q and %q, want exit %d, nothing on stdout, and a line that says it can't check the login for web1 because there is no read key", code, stdout, stderr, want)
			}
		})
	}
}

func TestEnsureRefusesAHostThatIsNotAHostAsAUsageError(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		agent bool
		want  int
	}{
		{"no host", nil, false, ExitUsage},
		{"an option", []string{"--", "-oProxyCommand=x"}, false, ExitUsage},
		{"a host name", []string{"web1"}, false, ExitFailed},
		{"an option, for the agent", []string{"--", "-oProxyCommand=x"}, true, ExitUsage},
		{"a host name, for the agent", []string{"web1"}, true, ExitFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, _ := ensureRun{args: tc.args, stderrTerminal: true, agent: tc.agent}.run(t, filepath.Join(t.TempDir(), "owner"))
			if code != tc.want || stdout != "" {
				t.Errorf("ensure %q exited %d and wrote %q to stdout, want exit %d and nothing", tc.args, code, stdout, tc.want)
			}
		})
	}
}

func TestEnsureWritesNothingToStdout(t *testing.T) {
	const ownerSays, agentSays = "can't read the verified policy", "this machine's agent isn't set up"
	tests := []struct {
		name string
		run  ensureRun
		want int
		says string
	}{
		{"a person at stderr", ensureRun{withState: true, stderrTerminal: true}, ExitFailed, ownerSays},
		{"a person at /dev/tty with stderr redirected", ensureRun{withState: true, controlling: true}, ExitFailed, ownerSays},
		{"nobody", ensureRun{withState: true}, ExitDone, ownerSays},
		{"the agent, a person at stderr", ensureRun{agent: true, stderrTerminal: true}, ExitFailed, agentSays},
		{"the agent, a person at /dev/tty with stderr redirected", ensureRun{agent: true, controlling: true}, ExitFailed, agentSays},
		{"the agent, nobody", ensureRun{agent: true}, ExitDone, agentSays},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.run.args = []string{"web1"}
			code, stdout, stderr := tc.run.run(t, filepath.Join(t.TempDir(), "owner"))
			if code != tc.want || stdout != "" || !strings.Contains(stderr, tc.says) || strings.Count(stderr, "\n") != 1 {
				t.Errorf("ensure exited %d, wrote %q to stdout and %q to stderr, want exit %d, nothing on stdout and 1 line that says %q on stderr", code, stdout, stderr, tc.want, tc.says)
			}
		})
	}
}

func TestEnsureSaysWhyAnAgentOutsideTheOwnersPolicyGetsNoCertificate(t *testing.T) {
	r := newRqRig(t, rqOptions{otherHeadKey: true})
	r.admin.StderrTerminal = true
	code, stdout, stderr := r.runCommand("ensure", "--agent-dir", r.paths.Agent, "deploy.web1")
	if want := "your owner's policy doesn't list this agent's key"; code != ExitFailed || stdout != "" || !strings.Contains(stderr, want) {
		t.Errorf("ensure exited %d, wrote %q to stdout and %q to stderr, want exit %d, nothing on stdout and %q on stderr", code, stdout, stderr, ExitFailed, want)
	}
}

func TestEnsureWithNobodyThereSaysItOnceAndRecordsIt(t *testing.T) {
	state := filepath.Join(t.TempDir(), "owner")
	r := ensureRun{args: []string{"web1"}, withState: true}
	code, stdout, stderr := r.run(t, state)
	if _, err := os.Stat(filepath.Join(state, "ensure-failed")); code != ExitDone || stdout != "" || strings.Count(stderr, "\n") != 1 || err != nil {
		t.Fatalf("the first run exited %d, wrote %q and %q, and the record: %v, want exit 0, 1 line on stderr and a record", code, stdout, stderr, err)
	}
	if code, stdout, stderr = r.run(t, state); code != ExitDone || stdout != "" || stderr != "" {
		t.Errorf("the second run exited %d, wrote %q and %q, want exit 0 and nothing", code, stdout, stderr)
	}
}

func TestEnsureAsksAPassphraseOnTheControllingTerminal(t *testing.T) {
	tests := []struct {
		name        string
		stdinTerm   bool
		controlling bool
		wantAdmin   bool
		wantByHand  bool
	}{
		{"stdin is /dev/null and /dev/tty opens", false, true, true, false},
		{"stdin is /dev/null and there is no /dev/tty", false, false, false, false},
		{"stdin is a terminal", true, true, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			admin := keys.New(func(string) string { return "" })
			admin.Terminal = tc.stdinTerm
			c := &Call{Admin: admin, Stdin: strings.NewReader(""), Stderr: &bytes.Buffer{}, controlling: func() bool { return tc.controlling }}
			got, byHand, controlling := c.ensureAdmin()
			if got.Terminal != tc.wantAdmin || byHand != tc.wantByHand || controlling != tc.controlling {
				t.Errorf("ensureAdmin: Terminal %v, by hand %v, controlling %v; want %v, %v, %v",
					got.Terminal, byHand, controlling, tc.wantAdmin, tc.wantByHand, tc.controlling)
			}
		})
	}
}

func TestEnsureTakesTheOwnerStateOrTheAgentDirectoryAndNotBoth(t *testing.T) {
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	env := Env{Admin: keys.New(func(string) string { return "" }), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	args := []string{"ensure", "--state", filepath.Join(dir, "owner"), "--agent-dir", filepath.Join(dir, "agent"), "web1"}
	code := Dispatch(t.Context(), Commands(), env, args)
	if code != ExitUsage || out.Len() != 0 || !strings.Contains(errOut.String(), "not both") {
		t.Errorf("ensure %q exited %d, wrote %q and %q, want exit %d, nothing on stdout and \"not both\" on stderr", args, code, out.String(), errOut.String(), ExitUsage)
	}
}
