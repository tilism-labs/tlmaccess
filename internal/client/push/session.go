package push

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"strings"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/held"
	"github.com/tilism-labs/tlmaccess/internal/client/ownerssh"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/pushanswer"
)

// The host stops a run at 36 minutes, so the device waits 37 for the answer, and gives itself 2 minutes to write the push
// and close its input, which a host that never reads it would otherwise hold for the whole wait.
const (
	hostBound       = 36 * time.Minute
	answerWait      = hostBound + time.Minute
	inputWait       = 2 * time.Minute
	maxSSHComplaint = 4 << 10
)

// Statuses of `receive`: 0 and 1 come with an answer when the host judged the push, and 1 with none when it refused the
// push whole or never ran. 2 is a usage error, which this tool never causes and a host that is not what it says it is can
// give.
const (
	statusRefused = 1
	statusUsage   = 2
)

// pushTo sends t the chain that this device holds for it, 1 session at a time. It stops at the first session that gives no
// answer and at nothing else, because a failure in an answer is the host's word. A document is sent once per run, so a host
// whose answers lie costs at most 32 sessions.
func (p Pusher) pushTo(ctx context.Context, session *enrol.Session, t target) hostReport {
	r := hostReport{name: t.name, unsent: t.unsent, loadErr: t.loadErr, newest: t.sent(), held: t.held()}
	if t.loadErr != nil {
		return r
	}
	rest := t.chain
	for len(rest.Records)+len(rest.Grants) > 0 {
		push, err := nextPush(rest)
		if err != nil {
			r.failure = err
			return r
		}
		if r.pushes == 0 {
			say(p.Admin.Err, "%s: sending %s and %s. The host may take up to %d minutes to answer.\n", t.name,
				countRuleSets(len(rest.Grants)), count(len(rest.Records), "record"), hostBound/time.Minute)
		}
		rest = held.Chain{Grants: rest.Grants[push.grants:], Records: rest.Records[push.records:]}
		answer, err := receive(ctx, session, push.stdin)
		if err != nil {
			var unstarted *notStarted
			r.failure, r.sentOn = err, !errors.As(err, &unstarted)
			return r
		}
		r.heard(push, answer)
		rest.Grants = afterApplied(rest.Grants, t.chain.Grants, answer.Applied)
	}
	return r
}

// notStarted is the error of a session whose ssh process never started, so no byte of the push left this device. It is the only
// error of [Pusher.receive] that says so, because every other one comes after the process ran and can't tell whether the host
// read the push.
type notStarted struct{ err error }

func (e *notStarted) Error() string { return e.err.Error() }
func (e *notStarted) Unwrap() error { return e.err }

func processNotStarted(err error) bool {
	var lookup *exec.Error
	var start *fs.PathError
	return errors.As(err, &lookup) || errors.As(err, &start) && start.Op == "fork/exec"
}

// receive runs [enrol.ReceiveCommand] on the host that session reaches and adds only `--` and the server name that [checkNames]
// held, so no option can be given through it. None of its errors holds the answer's own text.
func receive(ctx context.Context, session *enrol.Session, stdin []byte) (pushanswer.Answer, error) {
	res, err := session.RunExit(ctx, enrol.ReceiveCommand, bytes.NewReader(stdin), ownerssh.Limits{
		Deadline: answerWait, StdinDeadline: inputWait, MaxStdout: pushanswer.MaxAnswer, MaxStderr: maxSSHComplaint})
	if err != nil {
		if processNotStarted(err) {
			return pushanswer.Answer{}, &notStarted{err}
		}
		return pushanswer.Answer{}, err
	}
	switch {
	case res.Status == statusUsage:
		return pushanswer.Answer{}, errors.New("the host's receive took this push as a usage error, which this Tilism Access never sends")
	case res.Status > statusRefused:
		return pushanswer.Answer{}, fmt.Errorf("the host's receive ended with status %d, which it does not give", res.Status)
	case res.Status == statusRefused && len(res.Stdout) == 0:
		first, _, _ := strings.Cut(strings.TrimSpace(string(res.Stderr)), "\n")
		return pushanswer.Answer{}, fmt.Errorf("the host refused the push or never ran it: %s", canon.Quote([]byte(first)))
	}
	line, ok := bytes.CutSuffix(res.Stdout, []byte{'\n'})
	if !ok || bytes.IndexByte(line, '\n') >= 0 {
		return pushanswer.Answer{}, errors.New("the host's answer is not exactly 1 line")
	}
	answer, err := pushanswer.Decode(line)
	if err != nil {
		return pushanswer.Answer{}, fmt.Errorf("the host's answer is not a v1 answer of the push format: %w", err)
	}
	return answer, nil
}
