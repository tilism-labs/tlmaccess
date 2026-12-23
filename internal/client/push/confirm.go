package push

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/ownerssh"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/wire"
	"github.com/tilism-labs/tlmaccess/internal/hostanswer"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
)

const (
	statusWait      = 30 * time.Second
	maxStatusOutput = wire.SealedCap + 1
)

// confirmation is what the second session of a server's run found. The zero value is a host that was not confirmed, so that
// a server with no confirmation can never read as applied.
type confirmation struct {
	says    string
	applied bool
	notes   []string
	looks   []string
	// info is what the report says that needs no look, which never changes whether the host is confirmed or the exit of the
	// push.
	info []string
}

// words is the end of the server's line. A confirmation that says nothing is "not confirmed", never "applied".
func (c confirmation) words() string {
	if c.says == "" {
		return "sent; not confirmed"
	}
	return c.says
}

// confirm is the only place of this package that says a host applied, and only [enrol.Judge] says so, for a report verified
// under the kept key document and held fresh. A report that can't be read, does not verify or is not fresh is "not confirmed"
// with its cause, and never ends the run.
func (p Pusher) confirm(ctx context.Context, session *enrol.Session, in prepared, t target) confirmation {
	sent := t.sent()
	if sent == "" {
		return confirmation{says: "sent; not confirmed, because this device holds no access rules for it to compare a report with"}
	}
	report, notes, err := p.readReport(ctx, session, in, t)
	if err != nil {
		return confirmation{says: "sent; its report can't be read: " + causeWords(err), notes: notes}
	}
	c := judged(report, sent, t, notes)
	// A host that runs the document sent still gives nothing that was removed since, so the service is asked only of the others.
	if p.Withheld != nil && report.Hash != sent {
		for _, f := range p.Withheld(ctx, t.name, report, t.sentDocument()) {
			c.looks = append(c.looks, f.Line())
		}
	}
	return c
}

// causeWords is err as the line says it. The cause that a verifier or the decoder of a sealed line gave is quoted and
// clipped, because what the host wrote can be among its words.
func causeWords(err error) string {
	var bad *enrol.VerifyError
	switch {
	case errors.As(err, &bad):
		return bad.What + ": " + canon.Quote([]byte(bad.Err.Error()))
	case errors.Is(err, wire.ErrSealed):
		return wire.ErrSealed.Error() + ": " + canon.Quote([]byte(strings.TrimPrefix(err.Error(), wire.ErrSealed.Error()+": ")))
	}
	return err.Error()
}

func judged(report hostreport.AppliedReport, sent string, t target, notes []string) confirmation {
	runs := "no access rules"
	if report.Hash != "" {
		runs = fmt.Sprintf("v%d", report.Version)
	}
	looks, info := enrol.Findings(report)
	c := confirmation{notes: notes, looks: looks, info: info}
	switch verdict, doubt := enrol.Judge(report, sent, t.pin); {
	// A danger note comes beside the last report from before the rollback, which may name the document that was just sent, so a
	// host that printed one is never "applied".
	case verdict == enrol.Applied && slices.ContainsFunc(notes, hostanswer.IsDanger):
		c.says = "sent; not confirmed, because its status printed a danger note, shown below"
	case verdict == enrol.Applied:
		c.says, c.applied = "applied "+runs, true
	case verdict == enrol.Refused:
		c.says = fmt.Sprintf("refused v%d: %s", report.Rejected.Version, canon.Quote([]byte(report.Rejected.Text)))
	case verdict == enrol.NotConfirmed:
		c.says = "sent; not confirmed. " + doubt
	case isReverted(report):
		c.says = "rolled back, runs " + runs
	default:
		c.says = "sent; the host runs " + runs
	}
	return c
}

func isReverted(report hostreport.AppliedReport) bool {
	_, reverted := enrol.Reverted(report)
	return reverted
}

// readReport is the report that t's host printed, verified and held to its age, and the lines it printed on standard
// error. The key is read first, so that a host with no kept key document is asked nothing.
func (p Pusher) readReport(ctx context.Context, session *enrol.Session, in prepared, t target) (hostreport.AppliedReport, []string, error) {
	if in.trustErr != nil {
		return hostreport.AppliedReport{}, nil, in.trustErr
	}
	key, err := enrol.KeptKey(ctx, in.trust, t.kept, t.name)
	if err != nil {
		return hostreport.AppliedReport{}, nil, err
	}
	// The last bytes of standard error are kept, because the host's own notes come after a banner of any length, and a danger
	// note that a banner pushed out would let a rolled-back host read as applied.
	res, err := session.RunExit(ctx, enrol.StatusCommand, nil, ownerssh.Limits{Deadline: statusWait, MaxStdout: maxStatusOutput, MaxStderr: maxSSHComplaint, StderrTail: true})
	if err != nil {
		return hostreport.AppliedReport{}, nil, err
	}
	notes := hostanswer.Lines(res.Stderr)
	if res.Status != 0 {
		return hostreport.AppliedReport{}, nil, fmt.Errorf("the host's status ended with status %d: %s", res.Status, canon.Quote([]byte(hostanswer.Said(notes))))
	}
	line, ok := bytes.CutSuffix(res.Stdout, []byte{'\n'})
	if !ok || bytes.IndexByte(line, '\n') >= 0 {
		return hostreport.AppliedReport{}, notes, errors.New("the host's status is not exactly 1 line")
	}
	sealed, err := wire.ParseSealed(line)
	if err != nil {
		return hostreport.AppliedReport{}, notes, err
	}
	report, err := enrol.CheckReport(ctx, in.trust.Verifier, key, t.name, sealed.Payload, sealed.Sig)
	if err == nil {
		err = enrol.Fresh(report, p.Admin.Now())
	}
	if err == nil && p.Keep != nil {
		p.Keep(ctx, t.name, sealed.Payload, sealed.Sig)
	}
	return report, notes, err
}
