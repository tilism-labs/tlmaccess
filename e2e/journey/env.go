package journey

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/canon"
)

// inherited are the only variables of the test process that reach tlmaccess, so the child sees neither the developer's HOME,
// which would put a journey's state in a real account, nor any variable that makes a program load another one.
var inherited = []string{"PATH", "LANG"}

// childTerm is the TERM of every child, whatever the test process has. tlmaccess colours its text when TERM is not "dumb", and
// a journey's patterns must see the same bytes in a developer's shell and in a CI VM.
const childTerm = "TERM=dumb"

// passable are the only variables that a journey may pass to tlmaccess itself: SSH_ASKPASS and SSH_ASKPASS_REQUIRE for an
// unattended passphrase, SSH_AUTH_SOCK for the agent that the owner's own ssh asks, and TLMACCESS_AGENT_DIR for a 2nd agent
// beside the owner, which takes the place of the agent directory under home.
var passable = []string{"SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "SSH_AUTH_SOCK", "TLMACCESS_AGENT_DIR"}

// fakeEnv names the variables that put a fake in place of a real component. A test process that holds one is refused
// outright, because a journey that ran with a fake would pass without proving what it names.
func fakeEnv(name string) bool {
	switch name {
	case "SSH_SK_PROVIDER", "SSH_SK_HELPER", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES":
		return true
	}
	return strings.HasPrefix(name, "TLMACCESS_SIGNERTEST_")
}

// OwnerDir is the owner state directory of a tlmaccess child whose home is home (TLMACCESS_STATE). A journey reads the files there
// that the owner's tool made and writes the 1 file that the owner writes, policy.yaml.
func OwnerDir(home string) string { return filepath.Join(home, "owner") }

// childEnv builds a tlmaccess child's environment from the [inherited] variables of environ, [childTerm], a HOME and tlmaccess's
// state directories under home, then extra. It fails closed: a variable of environ that [fakeEnv] names, an entry of extra
// that is not KEY=value of a [passable] name, and an empty home are errors.
func childEnv(environ []string, home string, extra []string) ([]string, error) {
	if !filepath.IsAbs(home) {
		return nil, fmt.Errorf("journey: the home directory %q is not an absolute path", home)
	}
	env := make([]string, 0, len(inherited)+5+len(extra))
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		switch {
		case fakeEnv(name):
			return nil, fmt.Errorf("journey: the test process sets %s, which puts a fake in place of what the journey proves; unset it", name)
		case slices.Contains(inherited, name):
			env = append(env, kv)
		}
	}
	env = append(env,
		childTerm,
		"HOME="+home,
		"XDG_CONFIG_HOME="+filepath.Join(home, "config"),
		"TLMACCESS_STATE="+OwnerDir(home),
		"TLMACCESS_AGENT_DIR="+filepath.Join(home, "agent"),
	)
	for _, kv := range extra {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || !slices.Contains(passable, name) {
			return nil, fmt.Errorf("journey: the environment entry %s is not KEY=value of %s", canon.Quote([]byte(kv)), strings.Join(passable, " or "))
		}
		env = slices.DeleteFunc(env, func(set string) bool { return strings.HasPrefix(set, name+"=") })
		env = append(env, kv)
	}
	return env, nil
}
