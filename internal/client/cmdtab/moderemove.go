package cmdtab

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
)

const modeRemoveVersion = 1

const (
	stopOtherAccount    = "other-account"
	stopNoOwnerMode     = "no-owner-mode"
	stopStateUnreadable = "state-unreadable"
)

// modeRemoveDoc is the document of `mode remove owner --json`. Its list is never nil, so that an empty one is `[]`.
type modeRemoveDoc struct {
	V       int      `json:"v"`
	Tenant  string   `json:"tenant"`
	Service string   `json:"service"`
	Keys    []string `json:"keys"`
	Removed bool     `json:"removed"`
	Stop    *string  `json:"stop"`
}

func (d *modeRemoveDoc) stopAt(word string) { d.Stop = &word }

// modeRemoveHandler refuses a flag that its form can't take as exit 2 before anything is read. Both forms drop the mode
// through [machine.Machine.RemoveIf], so the terminal and the app have 1 remover.
func modeRemoveHandler(ctx context.Context, c *Call) error {
	mode, err := c.oneMode()
	if err != nil {
		return err
	}
	switch {
	case c.Has("json") && mode != machine.Owner:
		return &ExitError{ExitUsage, errors.New("mode remove --json takes owner alone. Run tlmaccess help mode remove for its form")}
	case c.Has("confirm-tenant") && !c.Has("json"):
		return &ExitError{ExitUsage, errors.New("--confirm-tenant is a flag of mode remove owner --json. Run tlmaccess help mode remove for its form")}
	case c.Has("json"):
		return c.removeOwnerJSON()
	}
	owner, local := c.localOwner()
	err = c.machineFor().Remove(mode)
	if err == nil && local && mode == machine.Owner {
		c.sayInclude(owner)
	}
	return err
}

// removeOwnerJSON is the preview with no --confirm-tenant, and with one takes the owner mode off only when T is the tenant that
// the owner state holds, so that a stale view of the app can't take another account off. A stop prints the document and exits
// 1. A held lock and a failure that read nothing of the state print no document.
func (c *Call) removeOwnerJSON() error {
	doc := modeRemoveDoc{V: modeRemoveVersion, Keys: []string{}}
	_, removed, err := c.machineFor().RemoveIf(machine.Owner, func(p localstate.Paths) (bool, error) {
		return c.approveOwnerRemoval(p, &doc)
	})
	if errors.Is(err, machine.ErrNotStored) {
		doc.stopAt(stopNoOwnerMode)
		err = errors.New("this machine has no owner mode, so nothing was changed")
	}
	if doc.Stop == nil && err != nil {
		return err
	}
	doc.Removed = removed
	return errors.Join(jsondoc.Write(c.Stdout, doc), err)
}

// approveOwnerRemoval reads the owner state under the mode lock, fills doc with the account that it holds, and says whether the
// run may take the owner mode off, which is only when --confirm-tenant names that account.
func (c *Call) approveOwnerRemoval(p localstate.Paths, doc *modeRemoveDoc) (bool, error) {
	s, err := keys.Load(p.Owner)
	if err != nil {
		doc.stopAt(stopStateUnreadable)
		return false, fmt.Errorf("the owner state can't be read, so nothing was changed: %w", err)
	}
	doc.Tenant, doc.Service = s.Tenant, s.CoordinatorURL
	for _, k := range s.Keys {
		doc.Keys = append(doc.Keys, k.Label)
	}
	switch {
	case !c.Has("confirm-tenant"):
		return false, nil
	case flagValue(c, "confirm-tenant") != s.Tenant:
		doc.stopAt(stopOtherAccount)
		return false, errors.New("this machine's owner state is of another account than --confirm-tenant names, so nothing was changed")
	}
	return true, nil
}
