package enrol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/ownerssh"
	"github.com/tilism-labs/tlmaccess/internal/hostanchor"
	"github.com/tilism-labs/tlmaccess/internal/hostanswer"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const (
	// enrollCommand always passes --again, which only lets the same unapplied server be enrolled again after a crash,
	// because enroll itself refuses anything else.
	enrollCommand = applyAsRoot + "enroll --again" + rootEnd
	// ReceiveCommand has the host judge the push on its standard input and print its answer. It is exported for `tlmaccess host
	// push`, which runs it over the owner's own ssh config and not over a [Session], because the host is already pinned and
	// enrolled.
	ReceiveCommand = applyAsRoot + "receive" + rootEnd
	// StatusCommand has the host print its newest signed applied report as 1 line, and the danger note of a rolled-back host
	// on standard error. It runs as root, because without root status prints only the host's liveness.
	StatusCommand  = applyAsRoot + "status" + rootEnd
	enrollDeadline = 60 * time.Second
	// pullCommand has the host ask tlmaccess-syncd to fetch now, and wait up to 30 seconds for a run to answer.
	pullCommand = applyAsRoot + "pull" + rootEnd
	// pullDeadline is 15 seconds more than the host's own wait, which is how long ssh and sudo may take around it.
	pullDeadline  = 45 * time.Second
	maxPullOutput = 4 << 10
	maxAnswer     = hostanchor.MaxEnrolled + 1
	// rollbackCommand has the host take tlmaccess out of its sshd. Its deadline is [hostanswer.OneShotWait], because the verb
	// waits for a run of the apply unit that may be going.
	rollbackCommand = applyAsRoot + "rollback" + rootEnd
)

// ErrNotRolledBack is a rollback that the host did not answer as one that landed: an ssh, sudo or deadline failure, an answer
// that [hostanswer.DecodeRolledBack] refuses, or an exit status other than 0.
var ErrNotRolledBack = errors.New("enrol: the host did not confirm its rollback")

// ErrRollbackPending is a host that answered that its rollback is pending: sshd may still serve tlmaccess's drop-in, and every
// run of the host service tries the reload again.
var ErrRollbackPending = fmt.Errorf("%w: it answered that the rollback is pending, and sshd may still serve Tilism Access's configuration", ErrNotRolledBack)

var ErrHostPubNotPin = errors.New("enrol: the host answered with another host key than the one this device pinned")

// ErrNotPinned is an [Enroll] over a session that holds no pin: an owner session ([OwnerConfig.Open]), which the host's answer
// has no key to be checked against. It is refused before anything runs on the host.
var ErrNotPinned = errors.New("enrol: an enrolment runs only over a session that is pinned to the host's key")

// ErrNoCoordinatorRoot is a ca-sha256 pin of this device that the followed head carries no root for. Nothing was sent.
var ErrNoCoordinatorRoot = errors.New("enrol: the published policy names no root for the coordinator pin this device holds")

// CoordinatorRoot is the PEM root that an anchor carries for service: "" for a leaf pin, else the root in head's services
// object. A head that names another URL or pin is [ErrNoCoordinatorRoot], so the root never comes from a document about
// another service.
func CoordinatorRoot(head policydoc.Doc, service *svc.Service) (string, error) {
	pin := service.Pin()
	if !pin.IsCA() {
		return "", nil
	}
	s := head.Services
	if s.CoordinatorURL != service.URL() || s.CoordinatorPin != pin.String() {
		return "", fmt.Errorf("%w: this device uses %s with pin %s, and the policy names %s with pin %s",
			ErrNoCoordinatorRoot, service.URL(), pin, canon.Quote([]byte(s.CoordinatorURL)), canon.Quote([]byte(s.CoordinatorPin)))
	}
	return s.CoordinatorRoot, nil
}

// AnchorKeys are head's admin, break-glass and recovery keys, each in head's order, that [NewAnchor] puts in an anchor. A
// key line that does not parse is left out, as [policydoc.NamespaceKeys] leaves it out.
func AnchorKeys(head policydoc.Doc) (admin, breakGlass, recovery []ssh.PublicKey) {
	lines := make([]string, 0, head.BreakGlass.Len())
	for _, line := range head.BreakGlass.All() {
		lines = append(lines, line)
	}
	return policydoc.NamespaceKeys(head), parsedKeys(lines), parsedKeys(head.RecoveryKeys())
}

func parsedKeys(lines []string) []ssh.PublicKey {
	var out []ssh.PublicKey
	for _, line := range lines {
		if k, err := names.KeyLine(line); err == nil {
			out = append(out, k)
		}
	}
	return out
}

// NewAnchor is the anchor that [Enroll] sends, built from head's tenant, threshold and [AnchorKeys], the coordinator service
// this device uses and the server. Whoever head names signs the host's first document, and the service's word is never
// asked.
//
// reach is the origin that the host's sync process dials, or "" for this device's own. The pin and root stay the ones that
// [CoordinatorRoot] checked against head, so the host still judges the coordinator by its key pin.
func NewAnchor(head policydoc.Doc, service *svc.Service, server string, version uint64, reach string) (hostanchor.Anchor, error) {
	threshold := int(head.AdminThreshold) //nolint:gosec // G115: a followed head's threshold is at most 15, and Encode refuses a negative one
	admin, breakGlass, recovery := AnchorKeys(head)
	a := hostanchor.Anchor{Tenant: head.Tenant, Server: server, AdminKeys: admin, Threshold: threshold, BreakGlass: breakGlass,
		RecoveryKeys: recovery, Version: version}
	if service.Local() {
		a.NoCoordinator = true
		_, err := hostanchor.Encode(a)
		return a, err
	}
	root, err := CoordinatorRoot(head, service)
	if err != nil {
		return hostanchor.Anchor{}, err
	}
	coordinator := service
	if reach != "" {
		if coordinator, err = svc.New(reach, service.Pin().String(), root, ""); err != nil {
			return hostanchor.Anchor{}, fmt.Errorf("enrol: the URL that the host reaches the coordinator at: %w", err)
		}
	}
	a.Coordinator, a.CoordinatorCA = coordinator, root
	if _, err := hostanchor.Encode(a); err != nil {
		return hostanchor.Anchor{}, err
	}
	return a, nil
}

// ErrNoCoordinatorRefused follows a host's refusal of an anchor with no coordinator. A server release from before accounts
// with no service refuses every such anchor, since it reads one as an anchor with its coordinator missing, so that release
// is the likely cause and the fix is this tlmaccess's own.
var ErrNoCoordinatorRefused = errors.New("a server release from before accounts with no service refuses every enrolment of one. Install the server release that matches this tlmaccess, with tlmaccess host add --release DIR, and add the server again")

// Enroll sends a to `tlmaccess-apply enroll --again` over s and returns the host's answer, whose report key may be used only
// because host_pub must be the key that s is pinned to: any other answer is [ErrHostPubNotPin]. s must come from [OpenSession];
// an owner session holds no pin and is [ErrNotPinned] before anything runs.
func Enroll(ctx context.Context, s *Session, a hostanchor.Anchor) (hostanchor.Enrolled, error) {
	if s.key == nil {
		return hostanchor.Enrolled{}, ErrNotPinned
	}
	raw, err := hostanchor.Encode(a)
	if err != nil {
		return hostanchor.Enrolled{}, err
	}
	out, err := s.Run(ctx, enrollCommand, bytes.NewReader(raw), ownerssh.Limits{Deadline: enrollDeadline, MaxStdout: maxAnswer, MaxStderr: maxStderr})
	var exit *exec.ExitError
	if err != nil && a.NoCoordinator && errors.As(err, &exit) {
		return hostanchor.Enrolled{}, fmt.Errorf("enrol: enroll did not answer: %w. %w", err, ErrNoCoordinatorRefused)
	}
	if err != nil {
		return hostanchor.Enrolled{}, fmt.Errorf("enrol: enroll did not answer: %w", err)
	}
	got, err := hostanchor.DecodeEnrolled(bytes.TrimSuffix(out, []byte("\n")))
	if err != nil {
		return hostanchor.Enrolled{}, err
	}
	if err := CheckHostPub(got, s.key); err != nil {
		return hostanchor.Enrolled{}, err
	}
	return got, nil
}

// CheckHostPub refuses with [ErrHostPubNotPin] an enrol answer e that has no host_pub or whose host_pub is not pinned, the key
// of the channel it came over. It is the 1 comparison of an answer with its pin.
func CheckHostPub(e hostanchor.Enrolled, pinned ssh.PublicKey) error {
	switch {
	case e.HostPub == nil:
		return fmt.Errorf("%w: it answered no host key, and the pin is %s", ErrHostPubNotPin, ssh.FingerprintSHA256(pinned))
	case !bytes.Equal(e.HostPub.Marshal(), pinned.Marshal()):
		return fmt.Errorf("%w: it answered %s, and the pin is %s", ErrHostPubNotPin, ssh.FingerprintSHA256(e.HostPub), ssh.FingerprintSHA256(pinned))
	}
	return nil
}

// Pull has the host fetch the policy now over s. A failed pull is no failure of the enrolment, because sync gets there on its
// own, so what the host prints is not read and the caller goes on.
func Pull(ctx context.Context, s *Session) error {
	if _, err := s.Run(ctx, pullCommand, nil, ownerssh.Limits{Deadline: pullDeadline, MaxStdout: maxPullOutput, MaxStderr: maxPullOutput}); err != nil {
		return fmt.Errorf("enrol: pull did not run: %w", err)
	}
	return nil
}

// Rollback has the host take tlmaccess out of its sshd over s and returns a nil error only for an answer that decodes as
// rolled_back with exit status 0, with the host's danger notes ([hostanswer.RollbackNews]) for the caller to show, since no
// later report holds them. Every other outcome wraps [ErrNotRolledBack] and gives no lines, and a pending rollback is
// [ErrRollbackPending].
func Rollback(ctx context.Context, s *Session) ([]string, error) {
	res, err := s.RunExit(ctx, rollbackCommand, nil,
		ownerssh.Limits{Deadline: hostanswer.OneShotWait, MaxStdout: hostanswer.MaxAnswer, MaxStderr: maxStderr, StderrTail: true})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotRolledBack, err)
	}
	answer, answerErr := hostanswer.DecodeRolledBack(res.Stdout)
	said := canon.Quote([]byte(hostanswer.Said(hostanswer.Lines(res.Stderr))))
	switch {
	case answerErr == nil && answer.RolledBack && res.Status == 0:
		return hostanswer.RollbackNews(res.Stderr), nil
	case answerErr == nil && answer.Pending:
		return nil, fmt.Errorf("%w (its exit status is %d, and it said %s)", ErrRollbackPending, res.Status, said)
	case answerErr != nil:
		return nil, fmt.Errorf("%w: its exit status is %d, its answer is not one that Tilism Access reads (%w), and it said %s", ErrNotRolledBack, res.Status, answerErr, said)
	}
	return nil, fmt.Errorf("%w: it answered rolled_back with the exit status %d, which Tilism Access does not take as a rollback that landed, and it said %s", ErrNotRolledBack, res.Status, said)
}
