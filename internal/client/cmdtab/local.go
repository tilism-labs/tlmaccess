package cmdtab

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/localstore"
)

// localHandler is this device's own answers for an account on no service, from the store in the owner state directory
// that c names. An agent on this device reads the same store, so it resolves the owner directory as the owner does.
func (c *Call) localHandler() (http.Handler, error) {
	paths, err := localstate.Resolve(c.Admin.Getenv, c.State, c.AgentDir)
	if err != nil {
		return nil, err
	}
	return localstore.Handler(paths.Owner)
}

// serviceWords are the commands, by their first words, that need Tilism Access's service, with what each needs it for.
// An account on no service refuses them before they read anything.
var serviceWords = map[string]string{
	"approve": "approvals on your phone or Mac", "deny": "approvals on your phone or Mac", "pending": "approvals on your phone or Mac",
	"request": "requests that wait for your approval", "wait": "requests that wait for your approval",
	"device": "more than 1 owner device", "console": "the Console", "signin": "the Console",
	"audit": "the service's activity log", "account": "an account at the service",
	"ca host": "a server that signs your agents' logins", "ca managed": "the hosted service", "ca uninstall": "a server that signs your agents' logins",
	"host join": "the service's relay", "agent approve": "invites from another machine, since agent add makes an agent here in 1 step", "host install-command": "the service's relay",
}

// localRefusal refuses, in 1 line, a command that needs the service on an account that runs with none. It reads the owner
// state only for such a command, so every other command costs nothing more.
func (c *Call) localRefusal() error {
	what, ok := serviceNeed(c.Entry.Name)
	if !ok || !c.local() {
		return nil
	}
	return &ExitError{ExitUsage, fmt.Errorf("%s needs Tilism Access's service, for %s, and this device runs without one", c.Entry.Name, what)}
}

// serviceNeed is what the command name needs the service for, by its whole name or its first word.
func serviceNeed(name string) (string, bool) {
	if what, ok := serviceWords[name]; ok {
		return what, true
	}
	what, ok := serviceWords[strings.Fields(name)[0]]
	return what, ok
}

// withoutService is t without the commands that need the service, which help lists for an account on no service.
func (t Table) withoutService() Table {
	var out Table
	for _, e := range t {
		if _, ok := serviceNeed(e.Name); !ok {
			out = append(out, e)
		}
	}
	return out
}

// local reports whether the owner state that c names holds an account on no service. A state that can't be read is not
// local here, and the command itself reports it.
func (c *Call) local() bool {
	_, ok := c.localOwner()
	return ok
}

// localOwner is the owner state directory that c names when it holds an account on no service.
func (c *Call) localOwner() (string, bool) {
	if c.Admin.Getenv == nil {
		return "", false
	}
	paths, err := localstate.Resolve(c.Admin.Getenv, c.State, c.AgentDir)
	if err != nil {
		return "", false
	}
	s, err := keys.Load(paths.Owner)
	return paths.Owner, err == nil && s.Local()
}
