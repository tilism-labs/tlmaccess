package policy

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

var ErrNoSuchAgent = errors.New("policy.yaml has no such agent")

// RemoveAgent is [RemoveAgents] of the 1 agent called name. It returns [ErrNoSuchAgent] when the file has no such
// agent.
func RemoveAgent(data []byte, name string) ([]byte, error) {
	return RemoveAgents(data, []string{name})
}

// RemoveAgents is data, a policy.yaml, without the agents called gone, each with the grants whose `who` it is and the entries
// of scope.agents that name it, and a delegation leaves by the rule of [delegationsWithout]. A name that the file has no
// agent of is [ErrNoSuchAgent].
func RemoveAgents(data []byte, gone []string) ([]byte, error) {
	if len(gone) == 0 {
		return data, nil
	}
	f, found := Decode(data)
	if len(found) > 0 {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	kept := delegationsWithout(f.Delegations, gone)
	doc, _ := parse(data)
	top := doc.Content[0]
	agents := section(top, "agents")
	if agents == nil {
		return nil, ErrNoSuchAgent
	}
	for _, name := range gone {
		if !dropEntry(agents, hasKey(name)) {
			return nil, ErrNoSuchAgent
		}
	}
	if len(agents.Content) == 0 {
		dropEntry(top, hasKey("agents"))
	}
	dropSection(top, "grants", func(g *yaml.Node) bool {
		who := section(g, "who")
		return who != nil && slices.Contains(gone, who.Value)
	})
	if delegations := section(top, "delegations"); delegations != nil {
		dropFromDelegations(delegations, gone, kept)
		if len(delegations.Content) == 0 {
			dropEntry(top, hasKey("delegations"))
		}
	}
	return encode(&doc)
}

func dropFromDelegations(delegations *yaml.Node, gone []string, kept policydoc.Entries[policydoc.Delegation]) {
	for again := true; again; {
		again = dropEntry(delegations, func(id, _ *yaml.Node) bool { _, stays := kept.Get(id.Value); return !stays })
	}
	for i := 1; i < len(delegations.Content); i += 2 {
		scope := section(delegations.Content[i], "scope")
		if scope == nil {
			continue
		}
		if agents := section(scope, "agents"); agents != nil {
			agents.Content = slices.DeleteFunc(agents.Content, func(a *yaml.Node) bool { return slices.Contains(gone, a.Value) })
		}
	}
}

// WithoutAgents is doc without the agents called gone, by the rule of [RemoveAgents], for a policy that a recovery compiles from
// the head and not from policy.yaml.
func WithoutAgents(doc policydoc.Doc, gone []string) policydoc.Doc {
	if len(gone) == 0 {
		return doc
	}
	var agents []policydoc.Entry[policydoc.Agent]
	for a := range doc.Agents.All() {
		if !slices.Contains(gone, a.Name) {
			agents = append(agents, a)
		}
	}
	doc.Agents, _ = policydoc.NewEntries(agents...)
	doc.Grants = canon.FilterList(doc.Grants, func(g policydoc.Grant) bool { return !slices.Contains(gone, g.Who) })
	doc.Delegations = delegationsWithout(doc.Delegations, gone)
	return doc
}

// delegationsWithout takes the agents called gone out of each scope.agents, and drops each delegation whose scope.agents named 1
// of them and names none after that, because an empty scope.agents lets in every agent. A delegation whose scope.agents named
// none of them is as it was.
func delegationsWithout(delegations policydoc.Entries[policydoc.Delegation], gone []string) policydoc.Entries[policydoc.Delegation] {
	var kept []policydoc.Entry[policydoc.Delegation]
	for d := range delegations.All() {
		named := d.Value.Scope.Agents
		left := canon.FilterList(named, func(a string) bool { return !slices.Contains(gone, a) })
		switch {
		case left.Len() == named.Len():
		case left.Len() == 0:
			continue
		default:
			d.Value.Scope.Agents = left
		}
		kept = append(kept, d)
	}
	out, _ := policydoc.NewEntries(kept...)
	return out
}

// RemoveBreakGlass is data, a policy.yaml, without the break-glass keys of lines, compared as [names.SameKey] compares keys.
func RemoveBreakGlass(data []byte, lines []string) ([]byte, error) {
	doc, found := parse(data)
	if found != nil {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	top := doc.Content[0]
	listed := section(top, "break_glass")
	if listed == nil || !slices.ContainsFunc(listed.Content, func(k *yaml.Node) bool { return containsKey(lines, k.Value) }) {
		return data, nil
	}
	dropSection(top, "break_glass", func(k *yaml.Node) bool { return containsKey(lines, k.Value) })
	return encode(&doc)
}

var ErrBreakGlassListed = errors.New("policy.yaml already lists that break-glass key")

// AddBreakGlass is data, a policy.yaml, with the key line under `break_glass`, and a key that the list holds already, by
// [names.SameKey], is [ErrBreakGlassListed]. It returns an error unless what it wrote decodes as the old list and the line.
func AddBreakGlass(data []byte, line string) ([]byte, error) {
	if _, err := names.KeyLine(line); err != nil {
		return nil, fmt.Errorf("the break-glass key: %w", err)
	}
	before, found := Decode(data)
	if len(found) > 0 {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	listedBefore := breakGlassLines(before)
	if containsKey(listedBefore, line) {
		return nil, ErrBreakGlassListed
	}
	doc, _ := parse(data)
	top := doc.Content[0]
	listed := section(top, "break_glass")
	if listed == nil {
		listed = &yaml.Node{Kind: yaml.SequenceNode}
		top.Content = append(top.Content, text("break_glass"), listed)
	}
	listed.Content = append(listed.Content, text(line))
	out, err := encode(&doc)
	if err != nil {
		return nil, err
	}
	after, found := Decode(out)
	if len(found) > 0 || !slices.Equal(breakGlassLines(after), append(listedBefore, line)) {
		return nil, errors.New("the break-glass key was not written as the 1 key that the list gained")
	}
	return out, nil
}

func breakGlassLines(f File) []string {
	lines := make([]string, 0, f.BreakGlass.Len())
	for _, line := range f.BreakGlass.All() {
		lines = append(lines, line)
	}
	return lines
}

func containsKey(lines []string, line string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return names.SameKey(l, line) })
}

func encode(doc *yaml.Node) ([]byte, error) {
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(doc), enc.Close()); err != nil {
		return nil, fmt.Errorf("policy.yaml could not be written back: %w", err)
	}
	return out.Bytes(), nil
}

var ErrAgentExists = errors.New("policy.yaml already has that agent")

var ErrAgentName = errors.New("not a name that an agent may have: it is an account name other than owner and owner-login")

// CheckAgentName is nil for a name that an agent of policy.yaml may have, as [policydoc.ValidAgentName], the 1 owner of
// that grammar, decides. A refusal wraps [ErrAgentName].
func CheckAgentName(name string) error {
	if !policydoc.ValidAgentName(name) {
		return fmt.Errorf("%s is %w", canon.Quote([]byte(name)), ErrAgentName)
	}
	return nil
}

// AgentNamed reports whether data, a policy.yaml, has an entry under `agents` called name, whatever the entry says. A file that
// has no such entry must also read as [Decode] reads it, because that is the file that [AddAgent] then refuses.
func AgentNamed(data []byte, name string) (bool, error) {
	doc, found := parse(data)
	if found != nil {
		return false, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	if hasAgent(doc.Content[0], name) {
		return true, nil
	}
	if _, found := Decode(data); len(found) > 0 {
		return false, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	return false, nil
}

func hasAgent(top *yaml.Node, name string) bool {
	agents := section(top, "agents")
	return agents != nil && section(agents, name) != nil
}

// AddAgent is data, a policy.yaml, with the entry `name: {key: keyLine}` at the end of `agents`, and `ca_key: caKey` in it
// when caKey is not "", and nothing else changed. It returns [ErrAgentName] for a name that no agent may have and
// [ErrAgentExists] for a file that has the agent already. It returns an error unless what it wrote holds exactly 1 agent
// more, with those keys.
func AddAgent(data []byte, name, keyLine, caKey string) ([]byte, error) {
	if err := CheckAgentName(name); err != nil {
		return nil, err
	}
	if _, err := names.KeyLine(keyLine); err != nil {
		return nil, fmt.Errorf("the key of the agent %s: %w", canon.Quote([]byte(name)), err)
	}
	entry := flowMapping("key", keyLine)
	if caKey != "" {
		if _, err := names.KeyLine(caKey); err != nil {
			return nil, fmt.Errorf("the ca_key of the agent %s: %w", canon.Quote([]byte(name)), err)
		}
		entry = flowMapping("key", keyLine, "ca_key", caKey)
	}
	doc, found := parse(data)
	if found != nil {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	top := doc.Content[0]
	if hasAgent(top, name) {
		return nil, fmt.Errorf("%w: %s", ErrAgentExists, canon.Quote([]byte(name)))
	}
	before, found := Decode(data)
	if len(found) > 0 {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	agents := section(top, "agents")
	if agents == nil {
		agents = &yaml.Node{Kind: yaml.MappingNode}
		top.Content = append(top.Content, text("agents"), agents)
	}
	agents.Content = append(agents.Content, text(name), entry)
	out, err := encode(&doc)
	if err != nil {
		return nil, err
	}
	if err := agentReadsBack(out, before.Agents.Len()+1, name, keyLine, caKey); err != nil {
		return nil, err
	}
	return out, nil
}

func agentReadsBack(out []byte, want int, name, keyLine, caKey string) error {
	after, found := Decode(out)
	if len(found) > 0 {
		return fmt.Errorf("the agent %s was written so that policy.yaml does not read: %s", canon.Quote([]byte(name)), found[0].Message)
	}
	got, ok := after.Agents.Get(name)
	if !ok || after.Agents.Len() != want {
		return fmt.Errorf("the agent %s was not written as the 1 agent that the file gained", canon.Quote([]byte(name)))
	}
	gotBytes, err := canon.Encode(got)
	if err != nil {
		return err
	}
	wantBytes, err := canon.Encode(policydoc.Agent{Key: keyLine})
	if err != nil {
		return err
	}
	gotCA, _ := after.AgentCAKeys.Get(name)
	if !bytes.Equal(gotBytes, wantBytes) || gotCA != caKey {
		return fmt.Errorf("the agent %s reads back as another agent than the one that was meant", canon.Quote([]byte(name)))
	}
	return nil
}

var ErrNoHosts = errors.New("policy.yaml has no hosts section to add a server to")

// AddHost is data, a policy.yaml, with the server called name under `hosts` as `name: {target: T}`, and the file as it is
// when it already names the server, whatever its entry says. It returns [ErrNoHosts] for a file with no mapping under
// `hosts`.
func AddHost(data []byte, name, target string) ([]byte, error) {
	doc, found := parse(data)
	if found != nil {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	hosts := section(doc.Content[0], "hosts")
	if hosts == nil || hosts.Kind != yaml.MappingNode {
		return nil, ErrNoHosts
	}
	if section(hosts, name) != nil {
		return data, nil
	}
	if len(hosts.Content) == 0 {
		hosts.Style &^= yaml.FlowStyle
	}
	hosts.Content = append(hosts.Content, text(name), flowMapping("target", target))
	return encode(&doc)
}

var ErrHostExists = errors.New("policy.yaml already has that host")

// AddJoinedHost is data, a policy.yaml, with the server called name under `hosts` as `name: {addrs: [A, ...], target: T}`.
// The entry is exactly the one that the join confirmed, so a file that names the server already is [ErrHostExists]. It
// returns [ErrNoHosts] for a file with no mapping under `hosts`.
func AddJoinedHost(data []byte, name string, addrs []string, target string) ([]byte, error) {
	doc, found := parse(data)
	if found != nil {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	hosts := section(doc.Content[0], "hosts")
	switch {
	case hosts == nil || hosts.Kind != yaml.MappingNode:
		return nil, ErrNoHosts
	case section(hosts, name) != nil:
		return nil, fmt.Errorf("%w: %s", ErrHostExists, canon.Quote([]byte(name)))
	}
	entry := &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
	if len(addrs) > 0 {
		list := &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
		for _, a := range addrs {
			list.Content = append(list.Content, text(a))
		}
		entry.Content = append(entry.Content, text("addrs"), list)
	}
	if target != "" {
		entry.Content = append(entry.Content, text("target"), text(target))
	}
	if len(hosts.Content) == 0 {
		hosts.Style &^= yaml.FlowStyle
	}
	hosts.Content = append(hosts.Content, text(name), entry)
	out, err := encode(&doc)
	if err != nil {
		return nil, err
	}
	after, found := Decode(out)
	written, named := after.Hosts.Get(name)
	if len(found) > 0 || !named || !sameEncoding(written, policydoc.Host{Addrs: policydoc.NewList(addrs...), Target: target}) {
		return nil, fmt.Errorf("host %s was not written as the entry that its join confirmed", canon.Quote([]byte(name)))
	}
	return out, nil
}

func sameEncoding[T any](a, b T) bool {
	ea, errA := canon.Encode(a)
	eb, errB := canon.Encode(b)
	return errA == nil && errB == nil && bytes.Equal(ea, eb)
}

var ErrNoSuchHost = errors.New("policy.yaml has no such host")

// ErrOtherRootAccount is a host whose entry in policy.yaml names a root account other than the one that an edit would
// give it. Which account reaches root on a host is the owner's to change, and an edit never replaces it.
var ErrOtherRootAccount = errors.New("policy.yaml gives the host another root account")

// SetRootAccount is data, a policy.yaml, with account as the root_account of the host called name, and an entry that names
// account already comes back as it is. It returns [ErrNoSuchHost] for a file with no such host and [ErrOtherRootAccount]
// for an entry that names another root account.
func SetRootAccount(data []byte, name, account string) ([]byte, error) {
	f, found := Decode(data)
	if len(found) > 0 {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	host, ok := f.Hosts.Get(name)
	switch {
	case !ok:
		return nil, fmt.Errorf("%w: %s", ErrNoSuchHost, canon.Quote([]byte(name)))
	case host.RootAccount == account:
		return data, nil
	case host.RootAccount != "":
		return nil, fmt.Errorf("%w: host %s has %s, and its sshd lets in only %s", ErrOtherRootAccount, canon.Quote([]byte(name)),
			canon.Quote([]byte(host.RootAccount)), canon.Quote([]byte(account)))
	}
	doc, found := parse(data)
	if found != nil {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	var entry *yaml.Node
	if hosts := section(doc.Content[0], "hosts"); hosts != nil {
		entry = section(hosts, name)
	}
	if entry == nil || entry.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("policy.yaml's entry for host %s is not a mapping", canon.Quote([]byte(name)))
	}
	entry.Content = append(entry.Content, text("root_account"), text(account))
	out, err := encode(&doc)
	if err != nil {
		return nil, err
	}
	after, found := Decode(out)
	if written, _ := after.Hosts.Get(name); len(found) > 0 || after.Hosts.Len() != f.Hosts.Len() || written.RootAccount != account {
		return nil, fmt.Errorf("the root account of host %s was not written as the one that was meant", canon.Quote([]byte(name)))
	}
	return out, nil
}

// ErrHostNamed is a host that policy.yaml names where taking it out would change access that the owner wrote: a delegation
// that lists it in its scope, or a tag that only it carries.
var ErrHostNamed = errors.New("policy.yaml names the host outside its own entries")

// RemoveHost is data, a policy.yaml, without the host called name, the grants whose `on` is that host, and the delegation
// whose `host` is that host. It returns [ErrNoSuchHost] when the file has no such host, and [ErrHostNamed] when another scope
// lists the host or a tag that only it carries, because narrowing those lists would change access that the owner wrote.
func RemoveHost(data []byte, name string) ([]byte, error) {
	f, found := Decode(data)
	if len(found) > 0 {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	host, ok := f.Hosts.Get(name)
	if !ok {
		return nil, ErrNoSuchHost
	}
	if places := namedBesides(f, name, host); len(places) > 0 {
		return nil, fmt.Errorf("%w, so it can't be removed until you edit those places by hand: %s", ErrHostNamed, strings.Join(places, "; "))
	}
	doc, found := parse(data)
	if found != nil {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	top := doc.Content[0]
	if hosts := section(top, "hosts"); hosts != nil {
		dropEntry(hosts, hasKey(name))
	}
	dropSection(top, "grants", func(g *yaml.Node) bool {
		on := section(g, "on")
		return on != nil && on.Value == name
	})
	if delegations := section(top, "delegations"); delegations != nil {
		for again := true; again; {
			again = dropEntry(delegations, func(_, d *yaml.Node) bool { h := section(d, "host"); return h != nil && h.Value == name })
		}
		if len(delegations.Content) == 0 {
			dropEntry(top, hasKey("delegations"))
		}
	}
	return encode(&doc)
}

func dropSection(top *yaml.Node, key string, match func(item *yaml.Node) bool) {
	items := section(top, key)
	if items == nil {
		return
	}
	items.Content = slices.DeleteFunc(items.Content, match)
	if len(items.Content) == 0 {
		dropEntry(top, hasKey(key))
	}
}

func namedBesides(f File, name string, host policydoc.Host) []string {
	var places []string
	var lone []string
	for _, tag := range host.Tags.All() {
		carried := false
		for h := range f.Hosts.All() {
			carried = carried || (h.Name != name && canon.ListHas(h.Value.Tags, tag))
		}
		if !carried {
			lone = append(lone, "tag:"+tag)
		}
	}
	for d := range f.Delegations.All() {
		if d.Value.Host == name {
			continue
		}
		if canon.ListHas(d.Value.Scope.Hosts, name) {
			places = append(places, fmt.Sprintf("the delegation %s lists it in scope.hosts", canon.Quote([]byte(d.Name))))
		}
		for _, tag := range lone {
			if canon.ListHas(d.Value.Scope.Hosts, tag) {
				places = append(places, fmt.Sprintf("the delegation %s lists %s in scope.hosts, which only it carries", canon.Quote([]byte(d.Name)), tag))
			}
		}
	}
	for _, tag := range lone {
		for _, g := range f.Grants.All() {
			if g.On == tag {
				places = append(places, fmt.Sprintf("a grant is on %s, which only it carries", tag))
				break
			}
		}
	}
	return places
}

var errBadOwnerGrant = errors.New("policy.yaml can't take that owner grant")

// AddOwnerGrant is data, a policy.yaml, with the grant `{who: owner, as: account, on: host}` at the end of `grants`, where on
// is never a wildcard or a tag, so the grant covers that server alone. A file that holds that very grant already comes back as
// it is.
func AddOwnerGrant(data []byte, account, host string) ([]byte, error) {
	if !names.ValidAccount(account) || !names.ValidLowerHost(host) {
		return nil, fmt.Errorf("%w: %s on %s", errBadOwnerGrant, canon.Quote([]byte(account)), canon.Quote([]byte(host)))
	}
	out, err := appendGrants(data, newGrant{
		node:  flowMapping("who", policydoc.OwnerWho, "as", account, "on", host),
		grant: policydoc.Grant{Who: policydoc.OwnerWho, As: account, On: host},
	})
	if errors.Is(err, errGrantsNotList) {
		return nil, fmt.Errorf("%w: %w", errBadOwnerGrant, err)
	}
	return out, err
}

var errGrantsNotList = errors.New("grants is not a list")

// AddRoutineGrants is data, a policy.yaml, with the routine grant `{who, as, on, ttl}` for each entry of on at the end of
// `grants`. ttl is in seconds and 0 writes none, and a grant that the file holds already is not written again.
func AddRoutineGrants(data []byte, who, as string, on []string, ttl uint64) ([]byte, error) {
	grants := make([]newGrant, 0, len(on))
	for _, target := range on {
		kv := []string{"who", who, "as", as, "on", target}
		if ttl != 0 {
			kv = append(kv, "ttl", spell(ttl))
		}
		grants = append(grants, newGrant{node: flowMapping(kv...), grant: policydoc.Grant{Who: who, As: as, On: target, TTL: ttl}})
	}
	return appendGrants(data, grants...)
}

type newGrant struct {
	node  *yaml.Node
	grant policydoc.Grant
}

// appendGrants is data with each of grants at the end of `grants`, except a grant that gives the same access as one that the
// file holds already ([policydoc.SameGrant]), so that an untimed grant never joins a line that spells its 1h.
func appendGrants(data []byte, grants ...newGrant) ([]byte, error) {
	doc, found := parse(data)
	if found != nil {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	top := doc.Content[0]
	list := section(top, "grants")
	switch {
	case list == nil:
		list = &yaml.Node{Kind: yaml.SequenceNode}
		top.Content = append(top.Content, text("grants"), list)
	case list.Kind == yaml.ScalarNode && list.Tag == "!!null":
		*list = yaml.Node{Kind: yaml.SequenceNode}
	case list.Kind != yaml.SequenceNode:
		return nil, errGrantsNotList
	}
	held, err := heldGrants(data, list)
	if err != nil {
		return nil, err
	}
	added := false
	for _, g := range grants {
		if slices.ContainsFunc(held, func(h policydoc.Grant) bool { return policydoc.SameGrant(h, g.grant) }) {
			continue
		}
		if len(list.Content) == 0 {
			list.Style &^= yaml.FlowStyle
		}
		list.Content, added = append(list.Content, g.node), true
		held = append(held, g.grant)
	}
	if !added {
		return data, nil
	}
	return encode(&doc)
}

// heldGrants is judged after appendGrants's checks so that a `grants` that is not a list keeps its own refusal. An empty
// list is not decoded, because the decode refuses a `grants` of [] or no value.
func heldGrants(data []byte, list *yaml.Node) ([]policydoc.Grant, error) {
	if len(list.Content) == 0 {
		return nil, nil
	}
	f, found := Decode(data)
	if len(found) > 0 {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	held := make([]policydoc.Grant, 0, f.Grants.Len())
	for _, g := range f.Grants.All() {
		held = append(held, g)
	}
	return held, nil
}

var ErrNoSuchGrant = errors.New("policy.yaml has none of the grants to take away")

// RemoveGrants is data, a policy.yaml, without each grant that drop accepts, judged on the grant as the file decodes it. A
// file that does not decode is an error, and a drop that accepts no grant is [ErrNoSuchGrant].
func RemoveGrants(data []byte, drop func(policydoc.Grant) bool) ([]byte, error) {
	f, found := Decode(data)
	if len(found) > 0 {
		return nil, fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	doc, _ := parse(data)
	top := doc.Content[0]
	list := section(top, "grants")
	if list == nil || list.Kind != yaml.SequenceNode || len(list.Content) != f.Grants.Len() {
		return nil, ErrNoSuchGrant
	}
	kept := make([]*yaml.Node, 0, len(list.Content))
	for i, node := range list.Content {
		if !drop(f.Grants.At(i)) {
			kept = append(kept, node)
		}
	}
	if len(kept) == len(list.Content) {
		return nil, ErrNoSuchGrant
	}
	list.Content = kept
	if len(kept) == 0 {
		dropEntry(top, hasKey("grants"))
	}
	return encode(&doc)
}

func text(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }

func flowMapping(kv ...string) *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
	for _, s := range kv {
		m.Content = append(m.Content, text(s))
	}
	return m
}

// ErrNoDelegationID is a host that has no delegation in policy.yaml and whose name can't be the ID of one, because the name
// is no delegation ID or the file has that ID for another delegation. [SetHostDelegation] then changes nothing.
var ErrNoDelegationID = errors.New("policy.yaml has no delegation ID that the host's name can be")

// SetHostDelegation is data, a policy.yaml, whose delegation for host lists key and no other key, and the ID of that
// delegation. A new delegation names no account, so the host's signer signs nothing until the owner names accounts. It
// returns [ErrNoDelegationID] when the host has no delegation and its name can't be the ID of 1.
func SetHostDelegation(data []byte, host, key string, expires int64) (out []byte, id string, err error) {
	f, found := Decode(data)
	if len(found) > 0 {
		return nil, "", fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	doc, found := parse(data)
	if found != nil {
		return nil, "", fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	var want policydoc.Delegation
	switch held := delegationsOfHost(f, host); len(held) {
	case 0:
		_, taken := f.Delegations.Get(host)
		if taken || !names.ValidDelegation(host) {
			return nil, "", fmt.Errorf("%w: %s", ErrNoDelegationID, canon.Quote([]byte(host)))
		}
		id, want = host, newHostDelegation(host, key, expires)
	case 1:
		id = held[0]
		want, _ = f.Delegations.Get(id)
		want.Keys = policydoc.NewList(key)
	default:
		return nil, "", fmt.Errorf("policy.yaml gives host %s %d delegations, and a host has 1", canon.Quote([]byte(host)), len(held))
	}
	if err := writeHostDelegation(&doc, id, want); err != nil {
		return nil, "", err
	}
	if out, err = encode(&doc); err != nil {
		return nil, "", err
	}
	if err := readsBackAs(out, host, id, want); err != nil {
		return nil, "", err
	}
	return out, id, nil
}

func delegationsOfHost(f File, host string) []string {
	var ids []string
	for d := range f.Delegations.All() {
		if d.Value.Host == host {
			ids = append(ids, d.Name)
		}
	}
	return ids
}

func newHostDelegation(host, key string, expires int64) policydoc.Delegation {
	return policydoc.Delegation{
		Keys: policydoc.NewList(key), Quorum: 1, Expires: expires, Host: host,
		Scope: policydoc.Scope{Hosts: policydoc.NewList(host), Kinds: policydoc.NewList("cert")},
	}
}

func writeHostDelegation(doc *yaml.Node, id string, want policydoc.Delegation) error {
	top := doc.Content[0]
	delegations := section(top, "delegations")
	if delegations == nil {
		delegations = &yaml.Node{Kind: yaml.MappingNode}
		top.Content = append(top.Content, text("delegations"), delegations)
	}
	if entry := section(delegations, id); entry != nil {
		// An entry with no `keys` is left as it is, and the read-back refuses it.
		if keys := section(entry, "keys"); keys != nil {
			keys.Kind, keys.Tag, keys.Value, keys.Content = yaml.SequenceNode, "!!seq", "", []*yaml.Node{text(want.Keys.At(0))}
		}
		return nil
	}
	flow := func(kind yaml.Kind, items ...*yaml.Node) *yaml.Node {
		return &yaml.Node{Kind: kind, Style: yaml.FlowStyle, Content: items}
	}
	scalar := func(tag, value string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value} }
	entry := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{
		text("keys"), flow(yaml.SequenceNode, text(want.Keys.At(0))),
		text("quorum"), scalar("!!int", strconv.FormatUint(want.Quorum, 10)),
		text("expires"), scalar("!!timestamp", time.Unix(want.Expires, 0).UTC().Format(time.RFC3339)),
		text("scope"), flow(yaml.MappingNode, text("hosts"), flow(yaml.SequenceNode, text(want.Scope.Hosts.At(0))), text("kinds"), flow(yaml.SequenceNode, text(want.Scope.Kinds.At(0)))),
		text("host"), text(want.Host),
	}}
	delegations.Content = append(delegations.Content, text(id), entry)
	return nil
}

func readsBackAs(out []byte, host, id string, want policydoc.Delegation) error {
	after, found := Decode(out)
	if len(found) > 0 {
		return fmt.Errorf("the delegation of host %s was written so that policy.yaml does not read: %s", canon.Quote([]byte(host)), found[0].Message)
	}
	got, ok := after.Delegations.Get(id)
	if !ok || len(delegationsOfHost(after, host)) != 1 {
		return fmt.Errorf("the delegation %s of host %s was not written as the only one of the host", canon.Quote([]byte(id)), canon.Quote([]byte(host)))
	}
	gotBytes, err := canon.Encode(got)
	if err != nil {
		return err
	}
	wantBytes, err := canon.Encode(want)
	if err != nil {
		return err
	}
	if !bytes.Equal(gotBytes, wantBytes) {
		return fmt.Errorf("the delegation %s of host %s reads back as another delegation than the one that was meant", canon.Quote([]byte(id)), canon.Quote([]byte(host)))
	}
	return nil
}

func section(m *yaml.Node, key string) *yaml.Node {
	if m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func hasKey(name string) func(key, value *yaml.Node) bool {
	return func(key, _ *yaml.Node) bool { return key.Value == name }
}

func dropEntry(m *yaml.Node, match func(key, value *yaml.Node) bool) bool {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if match(m.Content[i], m.Content[i+1]) {
			m.Content = slices.Delete(m.Content, i, i+2)
			return true
		}
	}
	return false
}
