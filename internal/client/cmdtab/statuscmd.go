package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
	"github.com/tilism-labs/tlmaccess/internal/client/push"
)

const agentSectionNotBuilt = "The agent section of status is not built yet."

// statusHandler prints this machine's mode, the half-finished setups that [machine.Mismatches] finds, and on a complete owner setup the
// servers that [publish.Publisher.Status] decides. Anything that needs a look, a mismatch included, is exit 3. On such a machine a HOST
// that is no host name is exit 2, and Status runs before anything is printed.
func statusHandler(ctx context.Context, c *Call) error { return statusWith(ctx, c, ownerStatus) }

// statusWith is [statusHandler] with the owner section's source given, so that a test needs no coordination service or
// signed head.
func statusWith(ctx context.Context, c *Call, readOwner func(context.Context, *Call) (publish.Status, error)) error {
	m := c.machineFor()
	paths, err := localstate.Resolve(m.Getenv, m.State, m.AgentDir)
	if err != nil {
		return err
	}
	stored, storedErr := m.Stored()
	in := machine.Inputs{
		Paths: paths, Stored: stored, StoredErr: storedErr,
		OwnerAccount: keys.AccountPresence(paths.Owner), OwnerBackup: keys.BackupPresence(paths.Owner),
	}
	var owner publish.Status
	ownerShown := stored[machine.Owner] == machine.Done && in.OwnerAccount == machine.Present && in.OwnerBackup == machine.Present
	if c.Has("json") {
		if storedErr != nil {
			return storedErr
		}
		return c.statusJSON(ctx, paths, ownerShown, statusRecoveryOf(paths, stored), readOwner)
	}
	if ownerShown {
		if owner, err = c.readOwner(ctx, paths, readOwner); err != nil {
			return err
		}
	}
	if storedErr == nil {
		if err := m.Show(); err != nil {
			return err
		}
	}
	mismatches := machine.Mismatches(in)
	for _, line := range mismatches {
		say(c.Stdout, "%s\n", line)
	}
	if _, agent := stored[machine.Agent]; agent {
		say(c.Stdout, "%s\n", agentSectionNotBuilt)
	}
	if ownerShown {
		c.printOwner(owner)
	}
	if len(mismatches) > 0 || (ownerShown && !owner.Clean()) {
		return &ExitError{Code: ExitLook}
	}
	return nil
}

// readOwner returns a HOST that is no host name as a usage error, a call refused as a removed device's as
// [coordinator.ErrRemoved], and one refused as `unauthenticated` as [notKnownEnd], so that both forms say the same line.
func (c *Call) readOwner(ctx context.Context, paths localstate.Paths, readOwner func(context.Context, *Call) (publish.Status, error)) (publish.Status, error) {
	owner, err := readOwner(ctx, c)
	var usage *publish.UsageError
	switch {
	case errors.As(err, &usage):
		return publish.Status{}, &ExitError{ExitUsage, err}
	case coordinator.Removed(err):
		return publish.Status{}, coordinator.ErrRemoved
	case coordinator.NotKnown(err):
		return publish.Status{}, notKnownEnd(paths)
	}
	return owner, err
}

// notKnownEnd is [coordinator.ErrNotKnown] with the owner's way to remove the account from this device on their own yes. The
// device can't tell a closure from a faulty or hostile service, or from a token that its clock made wrong, so it erases
// nothing by itself.
func notKnownEnd(paths localstate.Paths) error {
	s, err := keys.Load(paths.Owner)
	if err != nil {
		return fmt.Errorf("%w Nothing was erased: %w", coordinator.ErrNotKnown, err)
	}
	return fmt.Errorf("%w If you closed it, remove it from this device with tlmaccess state end-account --confirm-tenant %s. If you didn't, check that this device's clock is right. Nothing was erased.", coordinator.ErrNotKnown, s.Tenant) //nolint:staticcheck // ST1005: the message is whole sentences, which end with a full stop
}

func ownerStatus(ctx context.Context, c *Call) (publish.Status, error) {
	return publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}.Status(ctx, statusAsk(c))
}

// statusAsk stops at a lapsed head with --json, because the document has no use for that head's servers, whose reports would
// be read and thrown away.
func statusAsk(c *Call) publish.StatusAsk {
	asJSON := c.Has("json")
	return publish.StatusAsk{Hosts: c.Args, StopAtLapse: asJSON, Kept: asJSON, Checklist: asJSON, Retired: asJSON}
}

// statusRecoveryOf reads the state alone and calls nothing, and a state that can't be read gives no recovery, because the
// document of a machine that is not set up promises to read nothing and must not fail for a file.
func statusRecoveryOf(paths localstate.Paths, stored machine.Stored) *statusRecovery {
	if stored[machine.Owner] != machine.Started {
		return nil
	}
	s, err := keys.Load(paths.Owner)
	if err != nil || s.RecoveryForm == "" {
		return nil
	}
	return &statusRecovery{Unfinished: true, Posted: s.RecoveryPosted(), Form: s.RecoveryForm}
}

// printOwner prints the owner section of status, whose information-only lines do not change the exit code ([publish.Status.Clean]). The owner journey of the end-to-end test reads
// its lines, so their words stay as they are.
func (c *Call) printOwner(s publish.Status) {
	for _, info := range s.Info {
		say(c.Stdout, "%s\n", info)
	}
	if s.Expired != "" {
		say(c.Stdout, "%s\n", s.Expired)
	}
	for _, note := range s.Notes {
		say(c.Stdout, "%s\n", note)
	}
	for _, l := range s.Servers {
		say(c.Stdout, "%s\n", serverText(l))
		for _, look := range l.Look {
			say(c.Stdout, "  %s: %s\n", l.Name, look)
		}
		for _, info := range l.Info {
			say(c.Stdout, "%s\n", enrol.InfoLine(l.Name, info))
		}
	}
	// With no service a server gets the policy only from a push, so status names each one that doesn't run it, with the push.
	if behind := notCurrent(s.Servers); c.local() && len(behind) > 0 {
		say(c.Stdout, "%s Run tlmaccess host push %s to send it.\n", push.BehindLine(behind), strings.Join(behind, " "))
	}
	if line := routineCALine(s.RoutineCA); line != "" {
		say(c.Stdout, "%s\n", line)
	}
	c.printSignIns(s)
	c.printSignInMethods(s)
}

// notCurrent is the servers whose report doesn't show the expected document applied. A server that needs a look for its own
// findings runs it, since every state that says otherwise comes first ([publish.State]).
func notCurrent(lines []publish.ServerLine) []string {
	var out []string
	for _, l := range lines {
		if l.State != publish.StateCurrent && l.State != publish.StateNeedsLook {
			out = append(out, l.Name)
		}
	}
	return out
}

// routineCALine says who signs the owner's agents' certificates, from the same [publish.RoutineCA] that `status --json` shows.
// It is "" for a head that names no routine CA and for a status that judged no head.
func routineCALine(ca *publish.RoutineCA) string {
	if ca == nil {
		return ""
	}
	switch ca.Operator {
	case publish.CAOperatorVendor:
		return "Tilism Access signs your agents' certificates."
	case publish.CAOperatorServer:
		return ca.Server + " signs your agents' certificates."
	case publish.CAOperatorUnknown:
		return "Your policy names a routine CA that none of your servers runs."
	case publish.CAOperatorNone:
		return ""
	}
	return ""
}

// printSignIns prints the sign-ins after the servers, newest first. None of it changes the exit code, because each row is
// the coordination service's word.
func (c *Call) printSignIns(s publish.Status) {
	if s.SignInsUnlisted != "" {
		say(c.Stdout, "%s\n", s.SignInsUnlisted)
		return
	}
	if len(s.SignIns) == 0 {
		return
	}
	say(c.Stdout, "Sign-ins that opened console sessions, as the coordination service lists them:\n")
	for _, in := range s.SignIns {
		say(c.Stdout, "  %s\n", signInText(in))
	}
}

// signInText is the line of 1 sign-in, in the row's own words, which are printable ASCII by the reader's grammar. The ID
// is what `BlockJoinIdentity` takes.
func signInText(in publish.SignIn) string {
	at := in.At.UTC().Format(time.RFC3339)
	switch {
	case !in.Readable:
		return at + " a sign-in that this device can't read"
	case in.Identity == "":
		return fmt.Sprintf("%s %s, method %s", at, in.Method, in.MethodID)
	default:
		return fmt.Sprintf("%s %s %s, method %s", at, in.Method, in.Identity, in.MethodID)
	}
}

func serverText(l publish.ServerLine) string {
	return fmt.Sprintf("%s: applied %s, expected %s, reported %s, pin %s", l.Name, l.Applied, l.Expected, l.Reported, l.Pin)
}

const (
	signInMethodsHeading = "Sign-in methods of your account, as the coordination service lists them:"
	signInMethodsUnread  = "The coordination service didn't list your sign-in methods."
	signInMethodsWarning = "A sign-in method that no device of yours signed is on your account. Remove it with tlmaccess signin remove, and check your devices."
	providersOffLine     = "Signing in with Google, GitHub and Apple is off for your account."
)

func (c *Call) printSignInMethods(s publish.Status) {
	l := s.SignIn
	switch {
	case l == nil:
		return
	case !l.Listed:
		say(c.Stdout, "%s\n", signInMethodsUnread)
		return
	}
	say(c.Stdout, "%s\n", signInMethodsHeading)
	for _, m := range l.Methods {
		say(c.Stdout, "  %s\n", signInMethodText(m))
	}
	if !l.ProvidersOn {
		say(c.Stdout, "%s\n", providersOffLine)
	}
	if l.Warning {
		say(c.Stdout, "%s\n", signInMethodsWarning)
	}
}

// signInMethodText Go-quotes the coordination service's label.
func signInMethodText(m publish.SignInMethod) string {
	line := m.Kind
	if label := m.Display(); label != "" {
		line += " " + strconv.Quote(label)
	}
	day := m.AddedAt.UTC().Format(time.DateOnly)
	switch m.Status {
	case publish.MethodSigned:
		if m.SignedBy == "" {
			return line + ": added on " + day + ", signed by the key " + m.SignedByKey
		}
		return line + ": added on " + day + ", signed by " + strconv.Quote(m.SignedBy)
	case publish.MethodSignUp:
		return line + ": no signed add: the coordination service says it came with your account's sign-up"
	case publish.MethodBeforeListed:
		return line + ": added before the changes that the coordination service lists"
	}
	return line + ": no device of yours signed its add"
}
