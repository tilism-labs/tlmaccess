// Package push is `tlmaccess host push`: it sends each server the grants documents and revocation records that this device holds
// for it, through the host's `receive` over the owner's own ssh config. A push signs nothing and adds no trust, and a line
// says "applied" only for a fresh signed applied-state report that verifies, never from the host's answer.
package push

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/held"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// Refusals that the command gives their own exit codes: a command line that no server name fits is exit 2, and a run that
// finished with a server that needs the owner to look is exit 3.
var (
	ErrUsage     = errors.New("push: the command line is wrong")
	ErrNeedsLook = errors.New("push: a server was skipped, not reached, refused something or is not confirmed")
)

type Pusher struct {
	// Admin holds the owner state's location and the lock, and the streams: results go to Out, and the note that a host
	// takes a while to answer goes to Err.
	Admin keys.Admin
	// Head is the policy head that this device last stored, which asks the network for nothing and refuses one that has
	// ended. It is a field so that the package does not depend on the publisher.
	Head func(ctx context.Context, paths localstate.Paths) (policydoc.Doc, error)
	// Verifier is the verifier that reads Head, which also checks a host's kept key document and its signed report. One
	// that fails ends only the confirmation of each host, and never the sending.
	Verifier func(ctx context.Context, paths localstate.Paths) (sigdoc.Verifier, error)
	// Withheld is what the host of server still gives that the owner removed ([publish.Publisher.Withheld]), which takes the
	// owner lock itself. nil reads nothing.
	Withheld func(ctx context.Context, server string, report hostreport.AppliedReport, sent *held.Document) []enrol.Finding
	Exe      string
	// Environ is the process environment, of which ssh gets only what [ownerssh.Env] keeps.
	Environ []string
	// Keep is given each report that verified and is fresh, for an account on no service to hand back as the host's; nil
	// keeps none. A report that it can't keep changes nothing of the push.
	Keep func(ctx context.Context, host string, payload, sig []byte)
	// Local is an account on no service, whose servers fetch nothing: a run then ends by naming each server that doesn't
	// run the current policy, and the host push that sends it again.
	Local bool
}

type target struct {
	name    string
	skipped string
	chain   held.Chain
	unsent  []held.Skipped
	loadErr error
	kept    *hosts.KeptKeyDoc
	pin     hosts.Pin
	floor   keys.GrantsFloor
}

// sent is the hash of the grants document that a report must name for the server to count as applied: the newest this
// device holds, or the floor's when it holds none, and "" when it knows none.
func (t target) sent() string {
	if d := t.sentDocument(); d != nil {
		return d.Hash
	}
	return t.floor.Hash
}

// held is the hash of every grants document that this device holds for the server, its floor's included.
func (t target) held() []string {
	out := []string{t.floor.Hash}
	for _, d := range t.chain.Grants {
		out = append(out, d.Hash)
	}
	return out
}

func (t target) sentDocument() *held.Document {
	if n := len(t.chain.Grants); n > 0 {
		return &t.chain.Grants[n-1]
	}
	return nil
}

// Push sends the servers named in args, or every server of the stored policy when none is named, what this device holds for
// each, and prints 1 line for each. State is read under the owner lock, which is released before the first ssh runs. The
// result is nil only when no server needed a look, and [ErrNeedsLook] otherwise.
func (p Pusher) Push(ctx context.Context, args []string) error {
	wanted, err := checkNames(args)
	if err != nil {
		return err
	}
	var in prepared
	err = p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var err error
		in, err = p.prepare(ctx, paths, s.Grants, wanted)
		return err
	})
	if err != nil {
		return err
	}
	return p.deliver(ctx, in)
}

func checkNames(args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		if !names.ValidLowerHost(a) {
			return nil, fmt.Errorf("%w: %s is not a server name in lower case", ErrUsage, canon.Quote([]byte(a)))
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// prepared is what a run sends, read under the lock. A verifier that could not be made is trustErr, which ends no sending,
// because every host then reads "its report can't be read".
type prepared struct {
	owner    enrol.OwnerConfig
	targets  []target
	trust    enrol.KeptTrust
	trustErr error
}

// prepare reads what a run needs from the owner state in paths, whose lock the caller holds, and writes the ssh config. It
// runs no ssh.
func (p Pusher) prepare(ctx context.Context, paths localstate.Paths, floors map[string]keys.GrantsFloor, wanted []string) (prepared, error) {
	owner := paths.Owner
	head, err := p.Head(ctx, paths)
	if err != nil {
		return prepared{}, fmt.Errorf("the policy that this device last stored can't be read, so nothing was sent. Run tlmaccess login: %w", err)
	}
	servers, err := serversOf(head, wanted)
	if err != nil {
		return prepared{}, err
	}
	pins, err := hosts.Load(owner)
	if err != nil {
		return prepared{}, err
	}
	config, err := enrol.WriteOwnerConfig(sshconfig.Input{State: owner, Exe: p.Exe, Head: head, Hosts: pins})
	if err != nil {
		return prepared{}, fmt.Errorf("the ssh config can't be written, so nothing was sent: %w", err)
	}
	targets := make([]target, len(servers))
	for i, name := range servers {
		t := target{name: name, skipped: config.Refusal(name), kept: pins[name].KeyDoc, pin: pins[name].Pin, floor: floors[name]}
		if t.skipped == "" && p.Local {
			t.skipped = noPushLogin(head, name)
		}
		if t.skipped == "" {
			t.chain, t.unsent, t.loadErr = held.Load(owner, head.Tenant, name)
		}
		targets[i] = t
	}
	in := prepared{owner: config, targets: targets, trust: enrol.KeptTrust{Head: head}}
	if p.Verifier == nil {
		in.trustErr = errors.New("this device has no verifier for a host's report")
	} else {
		in.trust.Verifier, in.trustErr = p.Verifier(ctx, paths)
	}
	return in, nil
}

func serversOf(head policydoc.Doc, wanted []string) ([]string, error) {
	if len(wanted) == 0 {
		var all []string
		for e := range head.Hosts.All() {
			all = append(all, e.Name)
		}
		return all, nil
	}
	var unknown []string
	for _, name := range wanted {
		if _, ok := head.Hosts.Get(name); !ok {
			unknown = append(unknown, canon.Quote([]byte(name)))
		}
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("the stored policy lists no server %s, so nothing was sent", unknown)
	}
	return wanted, nil
}

// deliver sends each target what it holds, with no lock held. ctx ending stops the run at the next server.
func (p Pusher) deliver(ctx context.Context, in prepared) error {
	needsLook := false
	var again, behind, ahead []string
	for _, t := range in.targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		r := p.deliverTo(ctx, in, t)
		r.print(p.Admin.Out)
		needsLook = needsLook || r.needsLook()
		if r.failure != nil || r.skipped != "" {
			again = append(again, r.name)
		}
		if !r.tookGrants() {
			behind = append(behind, r.name)
		}
		if r.ahead() {
			ahead = append(ahead, r.name)
		}
	}
	if p.Local {
		p.sayBehind(again, behind, ahead)
	}
	if needsLook {
		return ErrNeedsLook
	}
	return nil
}

// deliverTo is the run for 1 server over the session of the owner's ssh config, which adds no -o of its own, so that the
// config alone says who is trusted. A server with no block in the config gets no ssh.
func (p Pusher) deliverTo(ctx context.Context, in prepared, t target) hostReport {
	if t.skipped != "" {
		return hostReport{name: t.name, skipped: t.skipped, unsent: t.unsent, loadErr: t.loadErr}
	}
	session, err := in.owner.Open(p.Environ, t.name)
	if err != nil {
		return hostReport{name: t.name, unsent: t.unsent, loadErr: t.loadErr, failure: err}
	}
	r := p.pushTo(ctx, session, t)
	if r.sentSomething() {
		r.confirmation = p.confirm(ctx, session, in, t)
	}
	return r
}

// sayBehind names each server that doesn't run the current policy, since it still lets in what its own policy allows, an agent
// that the owner removed included, and says what sends the policy again: a host push for a server that was not reached, and
// a reset for 1 that runs a newer chain than this device holds, which no push replaces.
func (p Pusher) sayBehind(again, behind, ahead []string) {
	if line := BehindLine(behind); line != "" {
		say(p.Admin.Out, "%s\n", line)
	}
	if len(again) > 0 {
		say(p.Admin.Out, "Once %s can be reached, run tlmaccess host push %s to send it again.\n", strings.Join(again, ", "), strings.Join(again, " "))
	}
	if len(ahead) > 0 {
		say(p.Admin.Out, "%s runs a policy that this device doesn't hold and kept it, as a server ahead of your backup does, and no push replaces it. %s\n",
			strings.Join(ahead, ", "), resetSteps)
	}
}

// resetSteps is how the owner resets a server that no push can change, so that host add enrols it again: a server that has
// applied a grants document refuses a new enrolment while its state stands, and uninstall.sh keeps that state.
const resetSteps = "To reset it, run tlmaccess host remove NAME --force. Then on the server, as root, note the accounts under \"created\" in " +
	"/var/lib/tlmaccess/state/accounts.json, run tlmaccess-apply rollback and the release's uninstall.sh, and delete /etc/tlmaccess, " +
	"/var/lib/tlmaccess and each account you noted, with its home. Last, run tlmaccess host add NAME --target USER@HOST."

// noPushLogin is why a server of an account on no service takes no push, or "": a head that gives the owner no login there as
// the user that pushes log in as. The server applied a policy that shut that user's own keys out, so only a reset brings it back.
func noPushLogin(head policydoc.Doc, name string) string {
	host, _ := head.Hosts.Get(name)
	user, ok := policydoc.TargetUser(host.Target)
	if !ok || slices.Contains(policydoc.OwnerLogins(head), user+"@"+name) {
		return ""
	}
	return fmt.Sprintf("your policy gives you no login there as %s, which pushes log in as, so it takes no push. Log in to it as root. %s", user, resetSteps)
}

// BehindLine names the servers that don't run the current policy, in the words that a push and status share, and is "" for
// none.
func BehindLine(servers []string) string {
	switch len(servers) {
	case 0:
		return ""
	case 1:
		return servers[0] + " doesn't run your current policy, so until it does it still lets in what the policy it runs allows, an agent that you removed included."
	}
	return strings.Join(servers, ", ") + " don't run your current policy, so until they do they still let in what the policy each runs allows, an agent that you removed included."
}

// Over sends the 1 server name what this device holds for it over session, which an enrolment opened with the login that the
// server had before it took the owner's certificate. It reads no report, because the server stops taking that login once it
// applies what was sent: a [Pusher.Push] after the owner signs in reads it. It prints the server's lines only when something
// did not land, and that is [ErrNeedsLook].
func (p Pusher) Over(ctx context.Context, session *enrol.Session, name string) error {
	var in prepared
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var err error
		in, err = p.prepare(ctx, paths, s.Grants, []string{name})
		return err
	})
	if err != nil {
		return err
	}
	r := p.pushTo(ctx, session, in.targets[0])
	if r.skipped != "" || r.loadErr != nil || r.failure != nil || len(r.unsent) > 0 || len(r.refused) > 0 || !r.grants.Landed() {
		r.print(p.Admin.Out)
		return ErrNeedsLook
	}
	say(p.Admin.Err, "%s: took your policy.\n", name)
	return nil
}
