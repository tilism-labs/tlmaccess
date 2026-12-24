package publish

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// SetupRoot is `tlmaccess host setup-root NAME`: it adds the owner grant `{who: owner, as: ACCOUNT, on: NAME}`, ACCOUNT being the
// server's root_account or root, and publishes it through [Publisher.Publish], restoring policy.yaml when nothing was published.
// Every refusal comes before policy.yaml is touched. A signed pair that waits and a run with no terminal are refused, because
// either would leave the grant unpublished.
func (p Publisher) SetupRoot(ctx context.Context, name string) error {
	if !names.ValidLowerHost(name) {
		return &UsageError{fmt.Errorf("%s is not a host name in lower case", canon.Quote([]byte(name)))}
	}
	paths, _, err := p.Admin.Owner()
	if err != nil {
		return err
	}
	file := filepath.Join(paths.Owner, policy.FileName)
	data, err := policy.ReadFile(file)
	if err != nil {
		return fmt.Errorf("reading %s: %w", policy.FileName, err)
	}
	account, err := rootLogin(data, name)
	if err != nil {
		return err
	}
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return err
	}
	if _, held := store[name]; !held {
		return fmt.Errorf("this device holds no record of host %s, so it is not enrolled here. Run tlmaccess host add %s, and nothing was changed", name, name)
	}
	head, err := p.StoredHead(ctx, paths)
	if err != nil {
		return fmt.Errorf("the policy that this device last stored can't be read, so nothing was changed. Run tlmaccess login: %w", err)
	}
	login := account + "@" + name
	if slices.Contains(policydoc.OwnerLogins(head.Doc()), login) {
		say(p.Admin.Out, "The published policy already holds %s. Nothing was changed.\n", login)
		return nil
	}
	switch waits, err := localstate.PendingPublishExists(paths.Owner); {
	case err != nil:
		return err
	case waits:
		return fmt.Errorf("a signed policy waits in %s, for the coordination service or for more of your admin keys, so nothing was changed. Run tlmaccess publish to send it, or tlmaccess change cancel to drop it, and then run tlmaccess host setup-root %s", filepath.Join(paths.Owner, localstate.PendingPublishFile), name)
	}
	if err := p.needTerminal("host setup-root publishes the policy that gives you the root login", "tlmaccess host setup-root "+name); err != nil {
		return err
	}
	add := func(old []byte) ([]byte, error) {
		// The wrapper reads the file again, and an edit of it in between shows in the diff that the owner confirms, so the line
		// names the account of the file that is written.
		next, written, err := addRootLogin(old, name)
		if err != nil {
			return nil, err
		}
		say(p.Admin.Out, "%s once it takes this change.\n", rootLoginWords(written, name))
		return next, nil
	}
	words := editWords{lead: fmt.Sprintf("%s is not set up for your root login yet", name), kept: "keeps the grant for it", change: "The grant"}
	if err := p.withPolicyEdit(ctx, paths, add, p.Publish, words); err != nil {
		return err
	}
	say(p.Admin.Out, "Run tlmaccess login next to sign in.\n")
	return nil
}

func rootLogin(data []byte, name string) (string, error) {
	host, named, err := fileHost(data, name)
	switch {
	case err != nil:
		return "", err
	case !named:
		return "", fmt.Errorf("%s names no host %s, so there is no login to set up. Run tlmaccess host add %s --target USER@HOST", policy.FileName, name, name)
	}
	return rootLoginAccount(host.RootAccount), nil
}

// rootLoginAccount falls back to root only when there is no root_account, because a server that has a root_account lets root
// in only through it.
func rootLoginAccount(rootAccount string) string { return cmp.Or(rootAccount, names.RootAccount) }

func rootLoginWords(account, server string) string {
	if account == names.RootAccount {
		return fmt.Sprintf("You can log in to %s as root", server)
	}
	return fmt.Sprintf("You can log in to %s as %s, which has root's access there", server, account)
}

// addRootLogin adds to data the owner grant `{who: owner, as: ACCOUNT, on: name}` and returns ACCOUNT. A file whose grants
// already give the owner that login, such as one on `*`, is returned as it is, so that no second grant is written.
func addRootLogin(data []byte, name string) (next []byte, account string, err error) {
	if account, err = rootLogin(data, name); err != nil {
		return nil, "", err
	}
	next, _, err = addOwnerLogin(data, account, name)
	return next, account, err
}

// addOwnerLogin adds to data the owner grant `{who: owner, as: account, on: name}` unless a grant already gives the owner that
// login, and says whether it added one.
func addOwnerLogin(data []byte, account, name string) ([]byte, bool, error) {
	f, err := decodeFile(data)
	if err != nil {
		return nil, false, err
	}
	if slices.Contains(policydoc.OwnerLogins(policydoc.Doc{Hosts: f.Hosts, Grants: f.Grants}), account+"@"+name) {
		return data, false, nil
	}
	next, err := policy.AddOwnerGrant(data, account, name)
	return next, err == nil, err
}
