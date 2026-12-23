package policy

import (
	"fmt"
	"slices"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// An agent of an account on no service signs its own logins with its ca_key, the only key of a delegation that the compile
// derives from the agent alone, so removing the agent removes it. spec/policydoc.md ("An agent's own delegation") gives
// the scope, the refusals below, and why a copied ca_key lasts until the grants expire or a push without the agent lands.

// AgentCertTTL is the longest life, in seconds, of a certificate that an agent signs for itself with its ca_key. Its own
// tlmaccess holds it there, and no server can, so a copied ca_key is bounded by the grants' expiry instead.
const AgentCertTTL = 3600

// maxDelegations is how many delegations a policy holds ([policydoc.Doc]), so how many agents with a ca_key it can have.
const maxDelegations = 64

// agentDelegations is the delegation of each agent of caKeys that has a routine grant, by the routine grants of doc. An
// agent with none has no delegation, since a scope needs a host.
func agentDelegations(doc policydoc.Doc, caKeys policydoc.Entries[string]) []policydoc.Entry[policydoc.Delegation] {
	var out []policydoc.Entry[policydoc.Delegation]
	for a := range caKeys.All() {
		var hosts, accounts, commands []string
		anyCommand := false
		for _, g := range doc.Grants.All() {
			if g.Who != a.Name || g.Kind() != policydoc.RoutineGrant {
				continue
			}
			hosts = append(hosts, g.On)
			for h := range doc.Hosts.All() {
				if account, ok := roleAccount(doc, h.Value, g.As); ok && policydoc.MatchHost(g.On, h.Name, h.Value) {
					accounts = append(accounts, account)
				}
			}
			if g.Command == "" {
				anyCommand = true
			} else {
				commands = append(commands, g.Command)
			}
		}
		if len(hosts) == 0 {
			continue
		}
		if anyCommand {
			commands = nil
		}
		scope := policydoc.Scope{Hosts: setOf(hosts), Kinds: policydoc.NewList(kindCert), Accounts: setOf(accounts),
			Agents: policydoc.NewList(a.Name), Commands: setOf(commands), MaxTTL: AgentCertTTL}
		out = append(out, policydoc.Entry[policydoc.Delegation]{Name: a.Name,
			Value: policydoc.Delegation{Keys: policydoc.NewList(a.Value), Quorum: 1, Expires: doc.Expires, Scope: scope}})
	}
	return out
}

// roleAccount is the account of the role called name as host h has it.
func roleAccount(doc policydoc.Doc, h policydoc.Host, name string) (string, bool) {
	for r := range doc.RolesOn(h) {
		if r.Name == name {
			return r.Value.Account, true
		}
	}
	return "", false
}

func setOf(items []string) policydoc.List[string] {
	slices.Sort(items)
	return policydoc.NewList(slices.Compact(items)...)
}

// checkAgentCAs refuses, before anything is compiled, what the file can't hold beside its agents' own delegations: a ca_key
// on an account with a service, whose routine CA signs its agents' logins; a delegation of the file on an account with no
// service, which has no service for a delegate to sign through, and whose delegations are its agents' own; an agent whose
// name can't name a delegation; and more agents with a ca_key than a policy holds delegations.
func checkAgentCAs(f File, noService bool) error {
	for a := range f.AgentCAKeys.All() {
		at := canon.PathField(canon.PathKey("agents", a.Name), "ca_key")
		switch {
		case !noService:
			return fieldErr(at, "an agent's own ca_key is for an account on no service, and this account's routine CA signs its agents' logins. Take the ca_key out")
		case !names.ValidDelegation(a.Name):
			return fieldErr(at, "the agent %s can't sign its own logins, because its name can't name a delegation. Give the agent a name that starts with a letter and is not routine or root", quote(a.Name))
		}
	}
	if !noService {
		return nil
	}
	if f.Delegations.Len() > 0 {
		return fieldErr("delegations", "an account on no service has no service for a delegate to sign through, so its only delegations are its agents' own, which come from each agent's ca_key. Take the delegations section out")
	}
	if n := f.AgentCAKeys.Len(); n > maxDelegations {
		return fieldErr("agents", "%d agents sign their own logins, and a policy holds at most %d, 1 for each agent. Revoke an agent you no longer use before you add another", n, maxDelegations)
	}
	return nil
}

// checkAgentGrants refuses, on an account with no service, an agent's grant that no key of the policy can serve: a routine
// grant of an agent with no ca_key, which only a routine CA would sign, an envelope grant, which only a routine CA serves, and
// a routine grant whose account reaches root on a host it covers, which an agent's own key must never sign. Each refusal
// names the grant, and the last the account and the host.
func checkAgentGrants(doc policydoc.Doc, f File, noService bool) error {
	if !noService {
		return nil
	}
	for i, g := range doc.Grants.All() {
		at := canon.PathIndex("grants", i)
		_, hasCA := f.AgentCAKeys.Get(g.Who)
		switch {
		case g.Who == policydoc.OwnerWho:
		case g.Kind() == policydoc.EnvelopeGrant:
			return fieldErr(canon.PathField(at, "envelope"), "an envelope grant needs a routine CA, and an account on no service has none. Take the grant out")
		case g.Kind() != policydoc.RoutineGrant:
		case !hasCA:
			return fieldErr(canon.PathField(at, "who"), "the agent %s has no ca_key, and on an account on no service each agent signs its own logins with one. Revoke the agent and add it again with tlmaccess agent add", quote(g.Who))
		default:
			if err := checkAgentRoot(doc, g, canon.PathField(at, "as")); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkAgentRoot(doc policydoc.Doc, g policydoc.Grant, at string) error {
	for h := range doc.Hosts.All() {
		account, ok := roleAccount(doc, h.Value, g.As)
		if !ok || !policydoc.MatchHost(g.On, h.Name, h.Value) {
			continue
		}
		if why, reaches := doc.RootReaching(h.Name)[account]; reaches {
			return fieldErr(at, "the agent %s would log in to %s as %s, which reaches root there (%s), and an agent's own key never signs a login that reaches root. Grant it an account that doesn't",
				quote(g.Who), quote(h.Name), quote(account), why)
		}
	}
	return nil
}

func fieldErr(path, format string, args ...any) error {
	return &policydoc.FieldError{Path: path, Err: fmt.Errorf(format, args...)}
}
