package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
)

// The handlers of agent revoke and cert revoke are adapters and give a wrong command line the exit code 2.

func agentRevokeHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("agent revoke takes 1 agent name. Run tlmaccess help agent revoke for its form")}
	}
	quoted := canon.Quote([]byte(c.Args[0]))
	// An offline revocation leaves the agent in the head that host push sends, which on an account with no service is what
	// trusts the agent's CA key, and that account has no service to be down.
	if c.Has("offline") && c.local() {
		return &ExitError{ExitUsage, fmt.Errorf("agent revoke --offline is for a coordination service that is down, and this device runs without one. Run tlmaccess agent revoke %s", quoted)}
	}
	p := publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}
	var err error
	if c.Has("offline") {
		err = p.RevokeAgentOffline(ctx, c.Args[0])
	} else {
		err = p.RevokeAgent(ctx, c.Args[0])
	}
	next := "tlmaccess agent revoke " + quoted + " again, which posts the record again and publishes"
	if errors.Is(err, publish.ErrHeadHoldsAgent) {
		next = "tlmaccess publish, which publishes the policy without the agent"
	}
	return lookAfterRecord(err, "the agent "+quoted, next)
}

// terminalKeyRevoke refuses a LABEL that lacks the grammar of a key's name ([checkKeyLabel]) with exit 2 before any state is
// read. A failure after its record is posted is exit 3, through [lookAfterRecord].
func terminalKeyRevoke(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("key revoke takes 1 admin key label. Run tlmaccess help key revoke for its form")}
	}
	label := c.Args[0]
	if err := checkKeyLabel(label); err != nil {
		return &ExitError{ExitUsage, fmt.Errorf("%w. Run tlmaccess help key revoke for its form", err)}
	}
	err := publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}.RevokeKey(ctx, label)
	return lookAfterRecord(err, "the key "+canon.Quote([]byte(label)), keyRevokeNext(label, err))
}

// keyRevokeNext names tlmaccess publish after a revoke that posted its record and failed, because the key is marked and a
// publish drops it, or the revoke again when the mark could not be saved. A head that still holds the key
// ([publish.ErrHeadHoldsKey]) is tlmaccess publish too, because the revoke again would ask the owner again and post a second
// record.
func keyRevokeNext(label string, err error) string {
	if errors.Is(err, publish.ErrMarkNotSaved) {
		return "tlmaccess key revoke " + canon.ShellWord(label) + " again, which posts the record again, marks the key and publishes"
	}
	return "tlmaccess publish, which publishes the policy without the key"
}

// lookAfterRecord turns a held revocation ([publish.ErrRecordHeld]), a change that waits for more admin keys
// ([publish.ErrChangeWaits]) and any failure after the record was posted into exit 3. [ExitBusy] and [ExitLocked] promise that
// nothing was done, which would be false once the record is posted. RevokeAgent wraps only the lock and key errors it meets after
// the post, so an unwrapped one keeps its own exit.
func lookAfterRecord(err error, subject, next string) error {
	if errors.Is(err, publish.ErrRecordHeld) {
		return &ExitError{ExitLook, err}
	}
	if errors.Is(err, publish.ErrChangeWaits) {
		return &ExitError{ExitLook, fmt.Errorf("the record that revokes %s is posted, and no policy was published after it. %w", subject, err)}
	}
	if errors.Is(err, publish.ErrPairWaits) {
		next = publish.SavedPairNext
	}
	var met, run string
	switch {
	case wrapsSentinel(err, localstate.ErrBusy):
		met = "met another tlmaccess command's lock"
		run = "When that command ends, run " + next
	case wrapsSentinel(err, keys.ErrReadKeyLocked):
		met = "needs the read key, which is locked"
		run = "Run tlmaccess key unlock, and then " + next
	case publish.AfterRecord(err):
		met = "failed"
		run = "Run " + next
	default:
		return err
	}
	const format = "the record that revokes %s is posted, and the publish that follows it %s. %s: %v"
	return &ExitError{ExitLook, fmt.Errorf(format, subject, met, run, err)}
}

// wrapsSentinel is whether err wraps target, and is not target itself, which is the form that the step before the post
// returns.
func wrapsSentinel(err, target error) bool {
	return err != target && errors.Is(err, target) //nolint:errorlint // the unwrapped sentinel is the case that tells an error before the post
}

// certRevokeHandler exits 3, not 0, for a serial that is stored but that hosts skip until more admin keys sign it, and for a
// record that is signed and held because the service could not be reached.
func certRevokeHandler(ctx context.Context, c *Call) error {
	usage := &ExitError{ExitUsage, errors.New("cert revoke takes 1 serial, a decimal number from 1 with no sign and no leading zero. Run tlmaccess help cert revoke for its form")}
	if len(c.Args) != 1 {
		return usage
	}
	serial, err := strconv.ParseUint(c.Args[0], 10, 64)
	if err != nil || serial == 0 || strconv.FormatUint(serial, 10) != c.Args[0] {
		return usage
	}
	err = publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}.RevokeCert(ctx, serial)
	switch {
	case errors.Is(err, publish.ErrSkippedUntilQuorum):
		return &ExitError{Code: ExitLook}
	case errors.Is(err, publish.ErrRecordHeld):
		return &ExitError{ExitLook, err}
	}
	return err
}
