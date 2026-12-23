package policy

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// local makes s the sources of an account with no service, which holds no routine CA, CA host or coordinator.
func local(s *Sources) {
	s.RoutineCA, s.RoutineCAOperator, s.CAHost, s.NarrowingKey = "", "", policydoc.CAHost{}, ""
	s.SyncKeys, s.Services, s.NoService = policydoc.List[string]{}, policydoc.Services{}, true
}

const twoAgents = `hosts:
  web1: {target: ops@web1.example.test}
  db1: {target: ops@db1.example.test}
agents:
  a: {key: <k20>, ca_key: <k21>}
  b: {key: <k22>, ca_key: <k23>}
roles:
  deploy: {account: deploy}
  dba: {account: dba}
grants:
  - {who: owner, as: ops, on: "*"}
  - {who: a, as: deploy, on: web1, ttl: 1h}
  - {who: b, as: dba, on: db1, ttl: 1h}
`

func compileLocal(text string, t *testing.T) (policydoc.Doc, error) {
	t.Helper()
	f, found := Decode([]byte(keyed(t, text)))
	if len(found) > 0 {
		t.Fatalf("decode: %v", strs(found))
	}
	s := headSources(t)
	local(&s)
	doc, _, err := Compile(f, s)
	return doc, err
}

// Each agent's ca_key is the only key of 1 cert delegation for that agent alone, and a server's lines let that key sign
// only the logins that the agent's own grants give, so the key of one agent signs nothing of another's.
func TestAnAgentsCAKeySignsOnlyTheLoginsOfItsOwnGrants(t *testing.T) {
	doc, err := compileLocal(twoAgents, t)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"a": keyN(t, 21), "b": keyN(t, 23)}
	if doc.Delegations.Len() != len(want) {
		t.Fatalf("the policy has %d delegations, want 1 for each agent", doc.Delegations.Len())
	}
	for d := range doc.Delegations.All() {
		sc := d.Value.Scope
		if d.Value.Keys.Len() != 1 || d.Value.Keys.At(0) != want[d.Name] || sc.Agents.Len() != 1 || sc.Agents.At(0) != d.Name {
			t.Errorf("delegation %s has keys %v and agents %v, want only the agent's ca_key and the agent", d.Name, d.Value.Keys.All(), sc.Agents.All())
		}
	}
	servers, err := grantsOf(doc)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]string{"a": "deploy@web1", "b": "dba@db1"}
	lines := 0
	for server, g := range servers {
		for acct := range g.Accounts.All() {
			for _, l := range acct.Value.Bounded.All() {
				lines++
				if allowed[l.CA] != l.Principal {
					t.Errorf("on %s the key of %s may sign %s, and only %s is its grant", server, l.CA, l.Principal, allowed[l.CA])
				}
			}
		}
	}
	if lines != len(allowed) {
		t.Errorf("the servers hold %d agent lines, want %d", lines, len(allowed))
	}
}

// An agent that leaves policy.yaml by any path, a hand edit included, leaves with its delegation, because the delegation
// is made from the agent at each compile and the file can't hold one of its own.
func TestAnAgentTakenOutOfTheFileTakesItsDelegationWithIt(t *testing.T) {
	without := strings.Replace(twoAgents, "  b: {key: <k22>, ca_key: <k23>}\n", "", 1)
	without = strings.Replace(without, "  - {who: b, as: dba, on: db1, ttl: 1h}\n", "", 1)
	doc, err := compileLocal(without, t)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.Delegations.Get("b"); ok || doc.Delegations.Len() != 1 {
		t.Errorf("the policy without agent b has delegations %d, b included: %v", doc.Delegations.Len(), ok)
	}
}

func TestTheFileOfADocumentWithNoCoordinatorGivesBackOnlyAgentShapedDelegationsAsCAKeysAndKeepsTheRest(t *testing.T) {
	doc, err := compileLocal(twoAgents, t)
	if err != nil {
		t.Fatal(err)
	}
	own, ok := doc.Delegations.Get("a")
	if !ok {
		t.Fatal("agent a has no delegation of its own")
	}
	for _, tc := range []struct {
		name, id string
		edit     func(d *policydoc.Delegation)
		want     string
	}{
		{"an agent's own delegation", "a", func(*policydoc.Delegation) {}, "ca_key"},
		{"an agent's own delegation whose agent is gone", "gone", func(d *policydoc.Delegation) { d.Scope.Agents = policydoc.NewList("gone") }, "dropped"},
		{"2 keys", "a", func(d *policydoc.Delegation) { d.Keys = policydoc.NewList(d.Keys.At(0), keyN(t, 90)) }, "kept"},
		{"policy kind beside cert", "a", func(d *policydoc.Delegation) { d.Scope.Kinds = policydoc.NewList(kindCert, "policy") }, "kept"},
		{"a scope of another agent", "a", func(d *policydoc.Delegation) { d.Scope.Agents = policydoc.NewList("b") }, "kept"},
		{"a scope of every agent", "a", func(d *policydoc.Delegation) { d.Scope.Agents = policydoc.List[string]{} }, "kept"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := own
			tc.edit(&d)
			in := doc
			in.Delegations, err = policydoc.NewEntries(policydoc.Entry[policydoc.Delegation]{Name: tc.id, Value: d})
			if err != nil {
				t.Fatal(err)
			}
			f := fileOf(in)
			_, caKey := f.AgentCAKeys.Get(tc.id)
			_, kept := f.Delegations.Get(tc.id)
			got := map[[2]bool]string{{true, false}: "ca_key", {false, true}: "kept", {false, false}: "dropped"}[[2]bool{caKey, kept}]
			if got != tc.want {
				t.Errorf("the delegation is %q (ca_key %v, kept %v), want %q", got, caKey, kept, tc.want)
			}
		})
	}
}

func TestACompileOnNoServiceRefusesWhatAnAgentsOwnKeyMustNotSign(t *testing.T) {
	many := strings.Builder{}
	many.WriteString("hosts:\n  web1: {target: ops@web1.example.test}\nagents:\n")
	for i := range maxDelegations + 1 {
		fmt.Fprintf(&many, "  a%d: {key: %s, ca_key: %s}\n", i, keyN(t, 100+2*i), keyN(t, 101+2*i))
	}
	for _, tc := range []struct {
		name, text, want string
	}{
		{"a grant whose account reaches root",
			strings.Replace(twoAgents, "deploy: {account: deploy}", "deploy: {account: deploy, groups: [sudo]}", 1), "reaches root"},
		{"a delegation written in the file",
			twoAgents + "delegations:\n  ci: {keys: [<k24>], quorum: 1, expires: 2027-03-01T00:00:00Z, scope: {hosts: [web1], kinds: [cert], accounts: [deploy]}}\n",
			"delegations"},
		{"an agent's routine grant with no ca_key",
			strings.Replace(twoAgents, "a: {key: <k20>, ca_key: <k21>}", "a: {key: <k20>}", 1), "has no ca_key"},
		{"an envelope grant", twoAgents + "  - {who: a, as: root, on: web1, envelope: true, ttl: 15m}\n", "envelope grant"},
		{"more agents than a policy holds delegations", many.String(), "at most 64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := compileLocal(tc.text, t)
			var fe *policydoc.FieldError
			if !errors.As(err, &fe) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("compile = %v, want a field refusal that says %q", err, tc.want)
			}
		})
	}
}

// An account with a service keeps its routine CA for its agents, so a ca_key there is refused and nothing of its policy
// changes.
func TestACompileWithAServiceRefusesACAKey(t *testing.T) {
	f, found := Decode([]byte(keyed(t, twoAgents)))
	if len(found) > 0 {
		t.Fatalf("decode: %v", strs(found))
	}
	if _, _, err := Compile(f, headSources(t)); err == nil || !strings.Contains(err.Error(), "ca_key") {
		t.Errorf("compile = %v, want a refusal of the ca_key", err)
	}
}
