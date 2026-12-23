package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/ensure"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/localstore"
	"github.com/tilism-labs/tlmaccess/internal/client/login"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
	"github.com/tilism-labs/tlmaccess/internal/client/push"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
)

// signsInAfter are the commands that change which servers the owner reaches, so that on an account with no service, which
// has nothing to tell the owner's ssh about them, they end by signing the owner in.
var signsInAfter = map[string]bool{"host add": true, "host remove": true}

// pushesAfter are the commands that publish. With no service the servers can't fetch what was published, so the device
// sends it to each of them itself.
var pushesAfter = map[string]bool{
	"publish": true, "agent add": true, "agent revoke": true, "cert revoke": true, "key add": true, "key revoke": true,
	"key break-glass": true, "host remove": true, "host setup-root": true,
}

// afterLocal finishes a command that succeeded on an account with no service: it sends what was published to every server, and
// signs the owner in after a change to the servers or a recovery. The servers that the owner's current login reaches get the
// push before the sign-in, which asks for a signature that the owner may decline, and the rest after it, since they need it
// to be reached. Each push names every server that doesn't run the current policy ([push.Pusher.Local]). A sign-in that fails
// leaves what the command did in place, names the servers that it left without the push, and says to run tlmaccess login.
func (c *Call) afterLocal(ctx context.Context) error {
	name := c.Entry.Name
	// A call into the app never runs on an account with no service, and it may not start ssh.
	if (name != "init" && !signsInAfter[name] && !pushesAfter[name]) || signer.InProcess(ctx) || !c.local() {
		return nil
	}
	// A recovery signs in with the recovery key, which every server trusts as an admin key, and sends each server the policy
	// that the recovered device now publishes from.
	recovered := name == "init" && slices.Contains(c.Raw, "--recover")
	if name == "init" && !recovered {
		return c.firstLocalPublish(ctx)
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("the tlmaccess program that ssh runs as ensure: %w", err)
	}
	p, err := c.pusher(exe)
	if err != nil {
		return err
	}
	if !signsInAfter[name] && !recovered {
		return hostPushExit(p.Push(ctx, nil))
	}
	reached, rest, err := c.byLogin(ctx)
	if err != nil {
		return err
	}
	var pushed error
	if len(reached) > 0 {
		pushed = p.Push(ctx, reached)
	}
	_, _ = fmt.Fprintln(c.Stderr, "tlmaccess: signing you in to your servers. Your signer approves each signature on its own, so it may ask once more.")
	// A policy with no server left, as after the last host remove, gives the owner nothing to sign in to.
	if err := (login.Login{Admin: c.adminFor(), Life: login.MaxLife, Exe: exe}).Run(ctx); err != nil && !errors.Is(err, login.ErrNoLogins) {
		if len(rest) > 0 {
			_, _ = fmt.Fprintf(c.Stderr, "tlmaccess: %s didn't get your current policy, because sending it needs the sign-in. Run tlmaccess login and then tlmaccess host push %s.\n",
				strings.Join(rest, ", "), strings.Join(rest, " "))
		}
		_, _ = fmt.Fprintf(c.Stderr, "tlmaccess: %s is done, but signing you in failed: %v. Run tlmaccess login.\n", name, err)
		return &ExitError{ExitLook, nil}
	}
	if len(rest) > 0 {
		pushed = errors.Join(pushed, p.Push(ctx, rest))
	}
	return hostPushExit(pushed)
}

// byLogin splits the servers of the stored head into those that the owner's current login reaches ([ensure.Reached]) and the
// rest, each sorted by name.
func (c *Call) byLogin(ctx context.Context) (reached, rest []string, err error) {
	owner, _ := c.localOwner()
	a := c.adminFor()
	head, err := publish.Publisher{Admin: a}.StoredHead(ctx, localstate.Paths{Owner: owner})
	if err != nil {
		return nil, nil, err
	}
	covered := ensure.Reached(owner, a.Now())
	for h := range head.Doc().Hosts.All() {
		if covered[h.Name] {
			reached = append(reached, h.Name)
		} else {
			rest = append(rest, h.Name)
		}
	}
	return reached, rest, nil
}

// firstLocalPublish ends the owner setup of an account with no service by publishing its first policy, so that host add follows
// init with no step between. A policy.yaml that is not there is written as a policy with no servers first. A state that has a
// head, as after init agent, publishes nothing.
func (c *Call) firstLocalPublish(ctx context.Context) error {
	owner, _ := c.localOwner()
	s, err := keys.Load(owner)
	if err != nil || s.Head != nil {
		return err
	}
	file := filepath.Join(owner, policy.FileName)
	if _, err := os.Lstat(file); errors.Is(err, fs.ErrNotExist) {
		if err := localstate.WriteFile(file, []byte("hosts: {}\n")); err != nil {
			return err
		}
	}
	if err := waitingExit(publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}.Publish(ctx)); err != nil {
		return err
	}
	say(c.Stdout, "This account lives on this device alone. %s\n", publish.BackupAdvice)
	return nil
}

// sayInclude names the 2 lines that the owner setup offered for ~/.ssh/config, once the owner state of an account with no
// service is gone. ssh skips an Include whose file is missing, so the lines do no harm, and the owner deletes them by hand.
func (c *Call) sayInclude(state string) {
	lines := sshconfig.IncludeLines(sshconfig.ConfigPath(state))
	_, _ = fmt.Fprintf(c.Stderr, "tlmaccess: if ~/.ssh/config holds these 2 lines, ssh now skips them and you can delete them:\n  %s\n  %s\n", lines[0], lines[1])
}

// pusher is the [push.Pusher] of this call. On an account with no service it keeps each verified report in the device's
// store, which answers for the host's report in place of a service.
func (c *Call) pusher(exe string) (push.Pusher, error) {
	admin := c.adminFor()
	p := push.Pusher{
		Admin: admin,
		Head: func(ctx context.Context, paths localstate.Paths) (policydoc.Doc, error) {
			head, err := publish.Publisher{Admin: admin}.StoredHead(ctx, paths)
			if err != nil {
				return policydoc.Doc{}, err
			}
			return head.Doc(), nil
		},
		Verifier: publish.Publisher{Admin: admin}.OpenVerifier,
		Withheld: publish.Publisher{Admin: admin}.Withheld,
		Exe:      exe,
		Environ:  os.Environ(),
	}
	if !c.local() {
		return p, nil
	}
	paths, err := localstate.Resolve(c.Admin.Getenv, c.State, c.AgentDir)
	if err != nil {
		return push.Pusher{}, err
	}
	p.Local = true
	p.Keep = func(ctx context.Context, host string, payload, sig []byte) {
		err := localstore.KeepReport(ctx, paths.Owner, host, &commonv1.Signed{Payload: payload, Sig: sig})
		if err != nil {
			_, _ = fmt.Fprintf(c.Stderr, "tlmaccess: the report of %s was read but not kept, so status shows it as not reported: %v\n", canon.Quote([]byte(host)), err)
		}
	}
	return p, nil
}
