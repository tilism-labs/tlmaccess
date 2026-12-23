package policy

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// MaxFileBytes is the largest policy.yaml, 1 MiB, checked before the YAML parser reads a byte.
const MaxFileBytes = 1 << 20

type File struct {
	Hosts            policydoc.Entries[policydoc.Host]
	Agents           policydoc.Entries[policydoc.Agent]
	Roles            policydoc.Entries[policydoc.Role]
	Grants           policydoc.List[policydoc.Grant]
	Delegations      policydoc.Entries[policydoc.Delegation]
	BreakGlass       policydoc.List[string]
	RoutineSyncHours uint64
	// AgentCAKeys is the ca_key of each agent that has one, by the agent's name: the key that the agent keeps to sign its own
	// logins on an account with no service. It is policy.yaml's alone, and the document carries it only as the delegation that
	// the compile derives from the agent ([agentDelegations]).
	AgentCAKeys policydoc.Entries[string]
	lines       map[string]int
}

var absences = map[string]string{
	"host.port":         "22",
	"host.root_account": "root logs in directly",
	"agent.from":        "any address",
	"grant.ttl":         "1h on a routine grant",
	"grant.commands":    "none on a routine grant, and an envelope grant must list at least 1",
	"scope.accounts":    "no account",
	"scope.agents":      "any agent",
	"scope.commands":    "any command",
	"scope.max_ttl":     "1d",
}

var hints = map[string]string{
	"file.tenant":              `the tenant comes from the owner state`,
	"file.version":             `the version and the previous hash come from the published head`,
	"file.previous":            `the version and the previous hash come from the published head`,
	"file.expires":             `the expiry comes from "tlmaccess publish --policy-life"`,
	"file.admin_keys":          `admin keys come from "tlmaccess key add"`,
	"file.admin_threshold":     `the threshold comes from "tlmaccess key require"`,
	"file.read_keys":           `read keys come from the owner state, 1 for each device`,
	"file.routine_ca":          `the CA comes from "tlmaccess ca host" or "tlmaccess ca managed"`,
	"file.routine_ca_operator": `the CA comes from "tlmaccess ca host" or "tlmaccess ca managed"`,
	"file.ca_host":             `the CA comes from "tlmaccess ca host" or "tlmaccess ca managed"`,
	"file.narrowing_key":       `the coordinator's keys come from the coordinator, and you approve them in the publish diff`,
	"file.sync_keys":           `the coordinator's keys come from the coordinator, and you approve them in the publish diff`,
	"file.services":            `the service pins come from the owner state`,
	"file.revoked_host_keys":   `the revoked host keys come from the published head, and this version of Tilism Access keeps them as they are`,
	"grant.ttl_s":              `write "ttl" as a duration, such as 1h`,
	"grant.max_s":              `write "max" as a duration, such as 30m`,
	"scope.max_ttl_s":          `write "max_ttl" as a duration, such as 1h`,
}

func hint(kind, field string) string {
	if h, ok := hints[kind+"."+field]; ok {
		return " (" + h + ")"
	}
	return ""
}

// Decode reads policy.yaml and returns every finding it can, ordered by line. The File means something only with none.
func Decode(data []byte) (File, []Finding) {
	root, found := parse(data)
	if found != nil {
		return File{}, found
	}
	r := &reader{lines: map[string]int{}}
	refuseForms(r, &root)
	var f File
	// A finding about a form stops the decode, because the value that follows an alias or a tag would only say it again.
	if len(r.findings) == 0 {
		f = decodeFile(r, root.Content[0])
		f.lines = r.lines
	}
	slices.SortStableFunc(r.findings, func(a, b Finding) int { return cmp.Compare(a.Line, b.Line) })
	return f, r.findings
}

var parseError = regexp.MustCompile(`(?s)^(?:yaml: )?(?:line (\d+): )?(.*)$`)

// aliasProblem is the parser's text for a `*` or `&` with no name after it, such as an unquoted `*` in `on`.
const aliasProblem = "did not find expected alphabetic or numeric character"

func parseFinding(err error) []Finding {
	m := parseError.FindStringSubmatch(err.Error())
	line, _ := strconv.Atoi(m[1])
	msg := m[2]
	if name, ok := strings.CutPrefix(msg, "unknown anchor '"); ok {
		msg = fmt.Sprintf("the alias %s has no anchor before it, and aliases are not allowed. Write the value out where it is used",
			quote("*"+strings.TrimSuffix(name, "' referenced")))
	}
	if msg == aliasProblem {
		msg += `. An unquoted * or & starts an alias or an anchor, so quote a host wildcard as "*"`
	}
	return []Finding{{Line: max(line, 1), Message: msg}}
}

func at(line int, msg string) []Finding { return []Finding{{Line: line, Message: msg}} }

// parse reads the 1 document of data after the size, encoding and byte order mark checks, and refuses a second one.
func parse(data []byte) (doc yaml.Node, found []Finding) {
	if len(data) > MaxFileBytes {
		return doc, at(1, "the file is over 1 MiB. Delete the servers, grants and agents you no longer use")
	}
	// The library reads a UTF-16 file from its byte order mark, and skips a UTF-8 one at the start of any line.
	if !utf8.Valid(data) {
		return doc, at(1, "the file is not UTF-8 text. Save it as UTF-8, without a byte order mark")
	}
	if bom := bytes.Index(data, []byte("\xef\xbb\xbf")); bom >= 0 {
		return doc, at(1+bytes.Count(data[:bom], []byte("\n")), "the file has a byte order mark. Save it as UTF-8 without one")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return doc, at(1, "the file is empty. Write hosts: {} for no servers, then add them")
	} else if err != nil {
		return doc, parseFinding(err)
	}
	var next yaml.Node
	switch err := dec.Decode(&next); {
	case err == nil:
		return doc, at(next.Line, "a second YAML document starts here. Keep 1 document and delete the --- line")
	case !errors.Is(err, io.EOF):
		return doc, parseFinding(err)
	}
	return doc, nil
}

// refuseForms refuses an alias, an anchor, an explicit tag and a merge key, which YAML allows and the file does not.
func refuseForms(r *reader, n *yaml.Node) {
	if n.Kind == yaml.AliasNode {
		r.fail(n, "the alias %s is not allowed. Write the value out where it is used", quote("*"+n.Value))
		return
	}
	if n.Anchor != "" {
		r.fail(n, "the anchor %s is not allowed. Write the value out where it is used", quote("&"+n.Anchor))
	}
	if n.Style&yaml.TaggedStyle != 0 {
		r.fail(n, "the tag %s is not allowed. Delete it, and quote a string that YAML would read as another type", quote(n.Tag))
	}
	for i, c := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 && c.Style == 0 && c.Tag == "!!merge" {
			r.fail(c, "the merge key << is not allowed. Write each key out")
		}
		refuseForms(r, c)
	}
}

func decodeFile(r *reader, root *yaml.Node) File {
	var f File
	value{r: r, n: root, field: "the top level of the file"}.object(schema{kind: "file", required: []string{"hosts"}, fields: map[string]func(value){
		"hosts":              func(v value) { f.Hosts = entriesOf(v, true, "host", readHost) },
		"agents":             func(v value) { f.Agents, f.AgentCAKeys = splitAgents(entriesOf(v, false, "agent", readAgent)) },
		"roles":              func(v value) { f.Roles = entriesOf(v, false, "role", readRole) },
		"grants":             func(v value) { f.Grants = listOf(v, readGrant) },
		"delegations":        func(v value) { f.Delegations = entriesOf(v, false, "delegation", readDelegation) },
		"break_glass":        func(v value) { f.BreakGlass = v.strs() },
		"routine_sync_hours": func(v value) { f.RoutineSyncHours = v.number() },
	}}, false)
	return f
}

func readHost(v value) (host policydoc.Host) {
	if v.isNull() {
		v.fail("%s has no value. Write {} after the name for a host with no settings", v.field)
		return host
	}
	v.object(schema{kind: "host", fields: map[string]func(value){
		"names":        func(v value) { host.Names = v.strs() },
		"addrs":        func(v value) { host.Addrs = v.strs() },
		"port":         func(v value) { host.Port = v.number() },
		"tags":         func(v value) { host.Tags = v.strs() },
		"target":       func(v value) { host.Target = v.str() },
		"strict":       func(v value) { host.Strict = v.flag() },
		"sudo":         func(v value) { host.Sudo = v.flag() },
		"root_account": func(v value) { host.RootAccount = v.str() },
		"roles":        func(v value) { host.Roles = entriesOf(v, false, "role", readRole) },
	}}, true)
	return host
}

// fileAgent is an agent as policy.yaml writes it: the document's agent and the ca_key that only the file holds.
type fileAgent struct {
	agent policydoc.Agent
	caKey string
}

func readAgent(v value) (a fileAgent) {
	v.object(schema{kind: "agent", required: []string{"key"}, fields: map[string]func(value){
		"key":    func(v value) { a.agent.Key = v.str() },
		"from":   func(v value) { a.agent.From = v.str() },
		"ca_key": func(v value) { a.caKey = v.str() },
	}}, false)
	return a
}

func splitAgents(read policydoc.Entries[fileAgent]) (policydoc.Entries[policydoc.Agent], policydoc.Entries[string]) {
	var agents []policydoc.Entry[policydoc.Agent]
	var caKeys []policydoc.Entry[string]
	for a := range read.All() {
		agents = append(agents, policydoc.Entry[policydoc.Agent]{Name: a.Name, Value: a.Value.agent})
		if a.Value.caKey != "" {
			caKeys = append(caKeys, policydoc.Entry[string]{Name: a.Name, Value: a.Value.caKey})
		}
	}
	// The names come from 1 set of entries, so neither list can repeat one.
	outAgents, _ := policydoc.NewEntries(agents...)
	outKeys, _ := policydoc.NewEntries(caKeys...)
	return outAgents, outKeys
}

func readRole(v value) (role policydoc.Role) {
	v.object(schema{kind: "role", required: []string{"account"}, fields: map[string]func(value){
		"account": func(v value) { role.Account = v.str() },
		"groups":  func(v value) { role.Groups = v.strs() },
		"sudo":    func(v value) { role.Sudo = v.strs() },
		"sudo_as": func(v value) { role.SudoAs = entriesOf(v, false, "sudo_as user", value.strs) },
	}}, false)
	return role
}

func readGrant(v value) (grant policydoc.Grant) {
	v.object(schema{kind: "grant", required: []string{"who", "as", "on"}, fields: map[string]func(value){
		"who":      func(v value) { grant.Who = v.str() },
		"as":       func(v value) { grant.As = v.str() },
		"on":       func(v value) { grant.On = v.str() },
		"ttl":      func(v value) { grant.TTL = v.duration() },
		"command":  func(v value) { grant.Command = v.str() },
		"approval": func(v value) { grant.Approval = v.str() },
		"max":      func(v value) { grant.Max = v.duration() },
		"envelope": func(v value) { grant.Envelope = v.flag() },
		"commands": func(v value) { grant.Commands = v.strs() },
	}}, false)
	return grant
}

func readDelegation(v value) (d policydoc.Delegation) {
	v.object(schema{kind: "delegation", required: []string{"keys", "quorum", "expires", "scope"}, fields: map[string]func(value){
		"keys":    func(v value) { d.Keys = v.strs() },
		"quorum":  func(v value) { d.Quorum = v.number() },
		"expires": func(v value) { d.Expires = v.timestamp() },
		"scope":   func(v value) { d.Scope = readScope(v) },
		"host":    func(v value) { d.Host = v.str() },
	}}, false)
	return d
}

func readScope(v value) (scope policydoc.Scope) {
	v.object(schema{kind: "scope", required: []string{"hosts", "kinds"}, fields: map[string]func(value){
		"hosts":    func(v value) { scope.Hosts = v.strs() },
		"kinds":    func(v value) { scope.Kinds = v.strs() },
		"accounts": func(v value) { scope.Accounts = v.strs() },
		"agents":   func(v value) { scope.Agents = v.strs() },
		"commands": func(v value) { scope.Commands = v.strs() },
		"max_ttl":  func(v value) { scope.MaxTTL = v.duration() },
	}}, false)
	return scope
}
