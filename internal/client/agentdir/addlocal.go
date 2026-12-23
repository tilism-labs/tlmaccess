package agentdir

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// errAgentDirTaken is an agent directory that already holds an agent's record or key, which agent add never replaces.
var errAgentDirTaken = errors.New("agentdir: the agent directory already holds an agent, and agent add never replaces an agent's directory or keys. Name an empty one with --agent-dir DIR")

// AddLocal is `tlmaccess agent add` on an account with no service ([keys.State.Local]), whose owner and agents are 1 user on
// 1 machine. No invite stands between them, since the agent could read the owner's store anyway: it makes the agent's key
// and CA key in paths.Agent, anchored at head, the owner's verified head, then runs publish with the 2 public key lines,
// which puts the agent in the policy, and writes the agent's ssh files from the head that holds it. It refuses a directory
// that holds a record or a key before it writes anything. The locks are held around each step and not across publish,
// which takes the mode lock itself.
func (s Setup) AddLocal(ctx context.Context, paths localstate.Paths, acct keys.Account, head policydoc.Parsed, publish func(ctx context.Context, key, caKey string) error) error {
	dir := paths.Agent
	key, caKey, err := s.makeLocalKeys(ctx, paths, acct, head)
	if err != nil {
		return err
	}
	if err := publish(ctx, keyLine(key.PublicKey()), caKey); err != nil {
		return err
	}
	return withAgentLock(paths, func() error {
		head, name, err := FollowAs(ctx, dir, key, s.Admin.Now())
		if err != nil {
			return err
		}
		rec, err := Load(dir)
		if err != nil {
			return err
		}
		rec.Name = name
		if err := Save(dir, rec); err != nil {
			return err
		}
		if err := s.readyForSSH(ctx, dir, head.Doc(), name, key.PublicKey()); err != nil {
			return err
		}
		if err := machine.SetState(paths.Mode, machine.Agent, machine.Done); err != nil {
			return err
		}
		s.say("Agent %s is ready in %s. It logs in with ssh -F %s HOST, where its grants allow.\n", name, dir, sshconfig.ConfigPath(dir))
		return nil
	})
}

// makeLocalKeys is the first step of [Setup.AddLocal], under the locks: the refusal of a directory that holds anything, the
// record of the account and its anchor, and the 2 keys.
func (s Setup) makeLocalKeys(ctx context.Context, paths localstate.Paths, acct keys.Account, head policydoc.Parsed) (*keys.AgentKey, string, error) {
	ml, err := localstate.LockMode(paths)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = ml.Release() }()
	al, err := ml.LockAgent(paths)
	if err != nil {
		return nil, "", fmt.Errorf("agentdir: %w", err)
	}
	defer func() { _ = al.Release() }()
	dir := paths.Agent
	rec, err := Load(dir)
	if err != nil {
		return nil, "", err
	}
	if have, err := Present(dir); err != nil || have || rec.Key != "" || rec.Tenant != "" || rec.CAKey != "" {
		return nil, "", errors.Join(err, errAgentDirTaken)
	}
	rec.Tenant, rec.Service = acct.Tenant, &Service{URL: acct.URL, Pin: acct.Pin}
	rec.Anchor = &Anchor{Version: head.Doc().Version, Hash: head.Hash()}
	if err := Save(dir, rec); err != nil {
		return nil, "", err
	}
	key, err := Ensure(ctx, s.Admin, dir)
	if err != nil {
		return nil, "", err
	}
	ca, err := EnsureCA(ctx, s.Admin, dir)
	if err != nil {
		return nil, "", err
	}
	return key, keyLine(ca.PublicKey()), nil
}

// withAgentLock runs f under the mode lock and the agent lock of paths.
func withAgentLock(paths localstate.Paths, f func() error) error {
	ml, err := localstate.LockMode(paths)
	if err != nil {
		return err
	}
	defer func() { _ = ml.Release() }()
	al, err := ml.LockAgent(paths)
	if err != nil {
		return fmt.Errorf("agentdir: %w", err)
	}
	defer func() { _ = al.Release() }()
	return f()
}
