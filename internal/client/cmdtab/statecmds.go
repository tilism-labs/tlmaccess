package cmdtab

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
)

// stateRemoveRetiredHandler refuses a DIR that breaks its path rule with exit 2 before anything is read. A held lock is exit 75,
// and every other refusal is exit 1 with nothing deleted ([publish.Publisher.RemoveRetired]).
func stateRemoveRetiredHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("state remove-retired takes the path of 1 retired state directory, as status --json prints it. Run tlmaccess help state remove-retired for its form")}
	}
	err := publish.Publisher{Admin: c.adminFor()}.RemoveRetired(ctx, c.Args[0])
	if usage := (*publish.UsageError)(nil); errors.As(err, &usage) {
		return &ExitError{ExitUsage, err}
	}
	return err
}

// endAccountVersion is the `v` of `state end-account --json`. A change to a key, a type or a meaning of it is the next
// version.
const endAccountVersion = 1

// endAccountDoc is printed at exit 0 and exit 1. Its lists are never nil, so that an empty one is `[]`.
type endAccountDoc struct {
	V           int      `json:"v"`
	Tenant      string   `json:"tenant"`
	Ended       bool     `json:"ended"`
	Removed     []string `json:"removed"`
	Kept        []string `json:"kept"`
	AgentJoined bool     `json:"agent_joined"`
	Failed      []string `json:"failed"`
}

// stateEndAccountHandler refuses a broken form, or a T that is not the owner state's tenant, with exit 2 before anything changes.
// A held lock is exit 75 and any other lock failure exit 1, each with no document. Every other end prints the document of
// [publish.Publisher.EndAccount]'s report, at exit 0 when nothing failed and exit 1 otherwise.
func stateEndAccountHandler(ctx context.Context, c *Call) error {
	// An empty T is a value and not a missing flag: it confirms the owner state that holds no account, as after a drop.
	tenant := flagValue(c, "confirm-tenant")
	if len(c.Args) > 0 || !c.Has("confirm-tenant") {
		return &ExitError{ExitUsage, errors.New("state end-account takes --confirm-tenant T, the tenant of the account that it ends, or --confirm-tenant= for a state that holds no account, and no argument. Run tlmaccess help state end-account for its form")}
	}
	owner, local := c.localOwner()
	report, err := publish.Publisher{Admin: c.adminFor()}.EndAccount(ctx, tenant)
	if err == nil && local && report != nil && report.Ended {
		c.sayInclude(owner)
	}
	if usage := (*publish.UsageError)(nil); errors.As(err, &usage) {
		return &ExitError{ExitUsage, err}
	}
	if report == nil {
		return err
	}
	if !c.Has("json") {
		for _, line := range endAccountLines(report) {
			_, _ = fmt.Fprintln(c.Stdout, line)
		}
		return err
	}
	return errors.Join(jsondoc.Write(c.Stdout, newEndAccountDoc(tenant, report)), err)
}

func newEndAccountDoc(tenant string, report *publish.EndReport) endAccountDoc {
	return endAccountDoc{V: endAccountVersion, Tenant: tenant, Ended: report.Ended, Removed: nonNil(report.Removed),
		Kept: nonNil(report.Kept), AgentJoined: report.AgentJoined, Failed: nonNil(report.Failed)}
}

// endAccountLines names each directory removed, each kept with why, and the agent kept with why, so that nothing that the run
// leaves is left unsaid.
func endAccountLines(report *publish.EndReport) []string {
	var lines []string
	for _, dir := range report.Removed {
		lines = append(lines, fmt.Sprintf("Removed %s.", dir))
	}
	for _, dir := range report.Kept {
		lines = append(lines, fmt.Sprintf("Kept %s, because it holds another account's state or one that Tilism Access can't read.", dir))
	}
	if report.AgentJoined {
		lines = append(lines, "Kept the agent on this device, because it is an identity of its own with its own key, so it is still joined to the account that ended.")
	}
	return lines
}
