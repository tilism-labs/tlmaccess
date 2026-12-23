package journey

import (
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/signer/signertest"
)

func TestNewTilismRefusesAFakeInTheTestProcess(t *testing.T) {
	t.Setenv(signertest.FaultEnv, "hang")
	_, err := NewTilism("/bin/true", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), signertest.FaultEnv) {
		t.Fatalf("NewTilism returned %v, want an error that names %s", err, signertest.FaultEnv)
	}
}

func TestChildEnvIsBuiltFromTheAllowlist(t *testing.T) {
	home := "/work/home"
	environ := []string{"PATH=/bin", "HOME=/home/dev", "TLMACCESS_STATE=/home/dev/state", "SSH_ASKPASS=/dev/askpass", "LANG=C", "SECRET=x", "TERM=xterm"}
	own := []string{
		"PATH=/bin", "LANG=C", "TERM=dumb", "HOME=" + home, "XDG_CONFIG_HOME=" + home + "/config",
		"TLMACCESS_STATE=" + home + "/owner", "TLMACCESS_AGENT_DIR=" + home + "/agent",
	}
	for _, c := range []struct {
		name    string
		environ []string
		home    string
		extra   []string
		want    []string
	}{
		{"keeps PATH and LANG, sets TERM, replaces the state and drops the rest", environ, home, nil, own},
		{
			"adds the journey's agent and drops the test process's",
			append(slices.Clone(environ), "SSH_AUTH_SOCK=/run/user/1000/agent"), home, []string{"SSH_AUTH_SOCK=/work/agent.sock"},
			append(slices.Clone(own), "SSH_AUTH_SOCK=/work/agent.sock"),
		},
		{
			"puts a passed agent directory in place of the one under home", environ, home, []string{"TLMACCESS_AGENT_DIR=/work/agent2"},
			append(slices.Clone(own[:len(own)-1]), "TLMACCESS_AGENT_DIR=/work/agent2"),
		},
		{"refuses a variable that is not passable", environ, home, []string{"HOME=/etc"}, nil},
		{"refuses an entry without an equals sign", environ, home, []string{"noequals"}, nil},
		{"refuses a relative home", environ, "home", nil, nil},
		{"refuses a fake", append(slices.Clone(environ), "LD_PRELOAD=/x.so"), home, nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := childEnv(c.environ, c.home, c.extra)
			if (err != nil) != (c.want == nil) || !slices.Equal(got, c.want) {
				t.Errorf("childEnv = %v, %v, want %v", got, err, c.want)
			}
		})
	}
}
