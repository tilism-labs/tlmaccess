package policy

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

const routineCA = "routine"

// Head is the grants document that a server's next one follows: the head that the coordinator holds, or the ancestor of it
// that a reverted host runs. Its `delegated` maps are carried forward when the keys of the policy being signed vouch for
// them.
type Head struct {
	Hash   string
	Grants bundle.Grants
	// Signers are the distinct keys that signed the document, which the caller verified under the admin keys and the
	// threshold of the policy that the document ties to. A head with no signers vouches for nothing.
	Signers []ssh.PublicKey
	// Above is the version of the head that the service serves, when this is an ancestor of it that a reverted host runs,
	// and 0 otherwise. The next document takes a version above Above, so that the version of the chain only grows.
	Above uint64
	// Delegated says that delegates signed the documents between the owner document whose keys are Signers and the document
	// that the next one carries the `delegated` maps of.
	Delegated bool
	// Carry is the document whose `delegated` maps the next one carries, when that is not Grants: the delegated document
	// that the next one replaces. Nil means Grants.
	Carry *bundle.Grants
}

// Reverted reports whether h is an ancestor of the head that the service serves, which a host reverted to.
func (h Head) Reverted() bool { return h.Above > h.Grants.Version }

func (h Head) carried() bundle.Grants {
	if h.Carry != nil {
		return *h.Carry
	}
	return h.Grants
}

// NextVersion is the version of the document that follows h: above h's own and above [Head.Above]. It is the 1 owner of
// that rule.
func (h Head) NextVersion() uint64 { return max(h.Grants.Version, h.Above) + 1 }

// VersionAfter is the version of the next grants document of server: [Head.NextVersion] of server's head, and 1 for a server that has none. It
// is the 1 owner of that question, for the compile and for a host's anchor.
func VersionAfter(heads map[string]Head, server string) uint64 {
	if h, ok := heads[server]; ok {
		return h.NextVersion()
	}
	return 1
}

// IsOf reports whether h is a grants document that the next one of server of tenant can follow: its own server's and the
// tenant's, with a version and a hash. A head of another server would carry that server's delegated principals into the next
// document.
func (h Head) IsOf(tenant, server string) bool {
	return h.Grants.Server == server && h.Grants.Tenant == tenant && h.Grants.Version > 0 && h.Hash != ""
}

// HostGrants is the grants document of 1 server, parsed and as the canonical bytes that the admin keys sign.
type HostGrants struct {
	Server string
	Grants bundle.Grants
	Raw    []byte
	// Reverted says that the document follows an ancestor of the head that the service serves ([Head.Reverted]).
	Reverted bool
}

type piece struct {
	path string
	role bool
	add  func(*builder)
}

type spread struct{ placed, skipped int }

type reachKey struct{ path, agent, account, why string }

type grantsCompiler struct {
	f       File
	doc     policydoc.Doc
	heads   map[string]Head
	spreads map[string]spread
	reached map[reachKey][]string
	logins  []string
	out     []HostGrants
	found   []Finding
}

// CompileGrants compiles 1 grants document for each host of doc, following the server's head in heads or as a first document. It
// returns no document while a finding is not a [Finding.Warning], because a refusal leaves its host's document without the
// refused line and nothing may sign that.
func CompileGrants(f File, doc policydoc.Doc, heads map[string]Head) ([]HostGrants, []Finding) {
	c := &grantsCompiler{f: f, doc: doc, heads: heads, spreads: map[string]spread{}, reached: map[reachKey][]string{}, logins: policydoc.OwnerLogins(doc)}
	for h := range doc.Hosts.All() {
		c.host(h.Name, h.Value)
	}
	for _, path := range slices.Sorted(maps.Keys(c.spreads)) {
		if s := c.spreads[path]; s.skipped > 0 && s.placed == 0 {
			c.refuse(path, "every host it covers has a root account, where root can't log in, so it gives no line on any")
		}
	}
	c.warnReached()
	slices.SortStableFunc(c.found, func(a, b Finding) int { return a.Line - b.Line })
	if hasError(c.found) {
		return nil, c.found
	}
	return c.out, c.found
}

// WithHostCert is h with the host certificate field of its server, sealed again under doc. A document that follows another
// says `host_cert_keep`, so the host keeps its certificate and this device does not drop one that another device made.
func (h HostGrants) WithHostCert(doc policydoc.Doc, cert string) (HostGrants, error) {
	g := h.Grants
	g.HostCert, g.HostCertKeep = cert, cert == "" && g.Previous != ""
	g, raw, err := sealed(doc, g)
	if err != nil {
		return HostGrants{}, fmt.Errorf("host %s: %w", quote(h.Server), err)
	}
	return HostGrants{Server: h.Server, Grants: g, Raw: raw, Reverted: h.Reverted}, nil
}

// HeadGrants is the grants document of each server of doc, compiled as the first document of its server. A refusal of the
// compile is an error, because a document that no host would take is no judge of a record.
func HeadGrants(doc policydoc.Doc) ([]HostGrants, error) {
	out, found := CompileGrants(fileOf(doc), doc, nil)
	if hasError(found) {
		return nil, fmt.Errorf("the published policy does not compile to access rules: %s", found[0])
	}
	return out, nil
}

// refuse and warn report a finding of the compile at the line of path. A refusal is `Invalid`, because the file decodes
// and the owner's tool or a host would not take what it says.
func (c *grantsCompiler) refuse(path, format string, args ...any) {
	c.found = append(c.found, Finding{Line: c.f.lineOf(path), Message: fmt.Sprintf(format, args...) + " (Invalid)"})
}

func (c *grantsCompiler) warn(path, format string, args ...any) {
	c.found = append(c.found, Finding{Line: c.f.lineOf(path), Message: fmt.Sprintf(format, args...), Warning: true})
}

// Root can't log in on a host that has a root account, so a line for root there is left out with a warning, and the source
// is refused only when it has no line on any host.
func (c *grantsCompiler) skipRoot(path, server, account string, h policydoc.Host) bool {
	skip := account == names.RootAccount && !h.RootLogsIn()
	s := c.spreads[path]
	if skip {
		s.skipped++
		c.warn(path, "host %s has the root account %s, where root can't log in, so there is no line for root on it", quote(server), quote(h.RootAccount))
	} else {
		s.placed++
	}
	c.spreads[path] = s
	return skip
}

func (c *grantsCompiler) headOK(server string) bool {
	head, ok := c.heads[server]
	if !ok || head.IsOf(c.doc.Tenant, server) {
		return true
	}
	c.refuse(canon.PathKey("hosts", server), "the grants head of host %s is not a document of this tenant and host, with a version and a hash", quote(server))
	return false
}

// The rules of the format first judge a document that holds every role of the host, because an account reaches root through
// the sudo of any role and not only the roles that a grant names. Then the signed document, which holds only the named roles,
// is sealed.
func (c *grantsCompiler) host(server string, h policydoc.Host) {
	if !c.headOK(server) {
		return
	}
	roles := c.rolePieces(server, h)
	ps := c.pieces(server, h, c.doc.RootReaching(server))
	judged := slices.Concat(roles, ps)
	if c.refusal(server, h, judged, len(judged)) != nil {
		c.reportPiece(server, h, judged)
		return
	}
	g, b, err := c.build(server, h, ps)
	var raw []byte
	if err == nil {
		g, raw, err = sealed(c.doc, g)
	}
	if err != nil {
		c.refusedAt(canon.PathKey("hosts", server), server, err)
		return
	}
	c.warnMixes(server, b)
	c.warnLockout(server, h)
	c.out = append(c.out, HostGrants{Server: server, Grants: g, Raw: raw, Reverted: c.heads[server].Reverted()})
}

// sealed holds g to the host's rules of [bundle.NewGrantsDraft] and then ties it to the policy by [signer.CheckBundleTie].
// The returned bytes are what is signed.
func sealed(doc policydoc.Doc, g bundle.Grants) (bundle.Grants, []byte, error) {
	draft, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		return bundle.Grants{}, nil, err
	}
	sealedGrants, _ := draft.DraftGrants()
	if err := signer.CheckBundleTie(doc, sealedGrants); err != nil {
		return bundle.Grants{}, nil, err
	}
	return sealedGrants, raw, nil
}

// reportPiece finds the piece that refuses a host's document by halving, which is sound because a rule only refuses more as a
// document grows. A refusal that the roles alone cause is reported once, at the role's line.
func (c *grantsCompiler) reportPiece(server string, h policydoc.Host, ps []piece) {
	k := sort.Search(len(ps), func(k int) bool { return c.refusal(server, h, ps, k) != nil })
	err := c.refusal(server, h, ps, k)
	switch {
	case k == 0:
		c.refusedAt(canon.PathKey("hosts", server), server, err)
	case ps[k-1].role:
		c.report(Finding{Line: c.f.lineOf(ps[k-1].path), Message: withReason(err)})
	default:
		c.refusedAt(ps[k-1].path, server, err)
	}
}

func (c *grantsCompiler) refusedAt(path, server string, err error) {
	c.report(Finding{Line: c.f.lineOf(path), Message: fmt.Sprintf("host %s: %s", quote(server), withReason(err))})
}

func (c *grantsCompiler) report(f Finding) {
	if !slices.Contains(c.found, f) {
		c.found = append(c.found, f)
	}
}

func (c *grantsCompiler) refusal(server string, h policydoc.Host, ps []piece, n int) error {
	g, _, err := c.build(server, h, ps[:n])
	if err != nil {
		return err
	}
	_, _, err = bundle.NewGrantsDraft(g)
	return err
}

// pieces collects what the grants, the delegations and the head put in the document of the host named server, in the order
// that a refusal is found in: a rule that needs 2 pieces refuses at the later 1.
func (c *grantsCompiler) pieces(server string, h policydoc.Host, reach map[string]string) []piece {
	ps := []piece{}
	for i, g := range c.doc.Grants.All() {
		if !policydoc.MatchHost(g.On, server, h) {
			continue
		}
		if p, ok := c.grantPiece(canon.PathIndex("grants", i), g, server, h, reach); ok {
			ps = append(ps, p)
		}
	}
	for d := range c.doc.Delegations.All() {
		if _, own := c.ownDelegation(d.Name); !own && c.doc.CoversHost(d.Value.Scope.Hosts, server) {
			ps = append(ps, c.delegationPiece(d, server, h))
		}
	}
	return append(ps, c.carriedPieces(server)...)
}

// carriedPieces are the head's delegated principals that the next document carries: only those still in their delegation's
// scope, signed by the same delegation, and from a head whose signers vouch for them. Each kind of drop gives 1 warning that
// counts what it drops.
func (c *grantsCompiler) carriedPieces(server string) []piece {
	head := c.heads[server]
	from := head.carried()
	same := map[string]bool{}
	var carried []piece
	principals, rekeyed := 0, 0
	for a := range from.Accounts.All() {
		for d := range a.Value.Delegated.All() {
			if !c.stillDelegates(d.Name, a.Name, server) {
				continue
			}
			if head.Delegated {
				ok, asked := same[d.Name]
				if !asked {
					ok = c.sameDelegate(from, d.Name)
					same[d.Name] = ok
				}
				if !ok {
					rekeyed += d.Value.Len()
					continue
				}
			}
			carried = append(carried, piece{path: scopePath(d.Name, "accounts"), add: func(b *builder) { b.account(a.Name).delegated[d.Name] = d.Value }})
			principals += d.Value.Len()
		}
	}
	if rekeyed > 0 {
		var changed []string
		for _, id := range slices.Sorted(maps.Keys(same)) {
			if !same[id] {
				changed = append(changed, quote(id))
			}
		}
		c.warn(canon.PathKey("hosts", server), "host %s: %d delegated principals of its current access rules are dropped from the next ones, because the keys or the kind of the delegation %s changed since its delegate signed them", quote(server), rekeyed, strings.Join(changed, ", "))
	}
	if len(carried) > 0 && !c.vouches(head) {
		c.warn(canon.PathKey("hosts", server), "host %s: %d delegated principals of its current access rules are dropped from the next ones, because %s", quote(server), principals, unvouchedWhy)
		return nil
	}
	return carried
}

// sameDelegate reports whether delegation id has the same keys, compared by encoding, as the delegation that signed the carried
// lists, so that a delegate's key that the owner has replaced does not vouch for what the old key signed. The quorum is not compared.
func (c *grantsCompiler) sameDelegate(carried bundle.Grants, id string) bool {
	was, ok := carried.Delegations.Get(id)
	now, _ := c.doc.Delegations.Get(id)
	if !ok || !canon.ListHas(was.Scope.Kinds, kindPolicy) {
		return false
	}
	wasKeys, okWas := keyBlobs(was.Keys)
	nowKeys, okNow := keyBlobs(now.Keys)
	return okWas && okNow && slices.Equal(wasKeys, nowKeys)
}

func keyBlobs(lines canon.List[string]) ([]string, bool) {
	blobs := make([]string, 0, lines.Len())
	for _, line := range lines.All() {
		k, err := names.KeyLine(line)
		if err != nil {
			return nil, false
		}
		blobs = append(blobs, string(k.Marshal()))
	}
	slices.Sort(blobs)
	return slices.Compact(blobs), true
}

const unvouchedWhy = "fewer of this policy's admin keys signed that document than this policy and the policy it ties to ask"

// vouches reports whether enough of the head's signers, counted by [sshsig.SecretID] against the admin keys of c.doc and not
// of the policy this publish replaces, vouch for its delegated principals. Otherwise a thief of a removed key would have its
// principals signed by the keys that remain.
func (c *grantsCompiler) vouches(h Head) bool {
	admin := map[string]bool{}
	for _, k := range policydoc.NamespaceKeys(c.doc) {
		admin[sshsig.SecretID(k)] = true
	}
	vouching := map[string]bool{}
	for _, k := range h.Signers {
		if id := sshsig.SecretID(k); admin[id] {
			vouching[id] = true
		}
	}
	return uint64(len(vouching)) >= max(h.Grants.AdminThreshold, c.doc.AdminThreshold)
}

// rolePieces are the roles of the host as the host resolves them, which the rules of the format judge together because an
// account reaches root through the sudo of any role of the host.
func (c *grantsCompiler) rolePieces(server string, h policydoc.Host) []piece {
	ps := []piece{}
	for r := range c.doc.RolesOn(h) {
		ps = append(ps, piece{path: c.f.rolePath(server, r.Name), role: true, add: func(b *builder) { b.roles[r.Name] = r.Value }})
	}
	return ps
}

func (f File) rolePath(server, role string) string {
	if h, ok := f.Hosts.Get(server); ok {
		if _, own := h.Roles.Get(role); own {
			return canon.PathKey(canon.PathField(canon.PathKey("hosts", server), "roles"), role)
		}
	}
	return canon.PathKey("roles", role)
}

const shownHosts = 3

func hostWords(hosts []string) string {
	shown := hosts[:min(len(hosts), shownHosts)]
	quoted := make([]string, len(shown))
	for i, h := range shown {
		quoted[i] = quote(h)
	}
	words := strings.Join(quoted, ", ")
	if more := len(hosts) - len(shown); more > 0 {
		words += fmt.Sprintf(" and %d more", more)
	}
	if len(hosts) == 1 {
		return "host " + words
	}
	return "hosts " + words
}

func scopePath(id, field string) string {
	return canon.PathField(canon.PathField(canon.PathKey("delegations", id), "scope"), field)
}

// stillDelegates reports whether delegation id is still in the file with the `policy` kind and its scope still names the
// account and the server. The document would otherwise be refused, so the owner who narrows a delegation drops what it
// granted.
func (c *grantsCompiler) stillDelegates(id, account, server string) bool {
	d, _ := c.doc.Delegations.Get(id)
	return canon.ListHas(d.Scope.Kinds, kindPolicy) && canon.ListHas(d.Scope.Accounts, account) && c.doc.CoversHost(d.Scope.Hosts, server)
}

const (
	kindPolicy = "policy"
	kindCert   = "cert"
)

// grantPiece is what a grant covering the host puts in its document, and reports false, with its finding, for a grant that
// the host would never use. It warns of an agent's routine grant that gives root with no approval.
func (c *grantsCompiler) grantPiece(path string, g policydoc.Grant, server string, h policydoc.Host, reach map[string]string) (piece, bool) {
	agent, _ := c.doc.Agents.Get(g.Who)
	addAgent := func(b *builder) {
		if g.Who != policydoc.OwnerWho {
			b.agents[g.Who] = agent.Key
		}
	}
	switch g.Kind() {
	case policydoc.EnvelopeGrant:
		if !h.RootLogsIn() {
			c.refuse(path, "host %s has the root account %s, where root can't log in, so the envelope grant would open nothing there", quote(server), quote(h.RootAccount))
			return piece{}, false
		}
		return piece{path: path, add: func(b *builder) {
			addAgent(b)
			for _, command := range g.Commands.All() {
				b.line(names.RootAccount, bundle.Line{CA: routineCA, Principal: g.As + "@" + server, Command: command})
			}
		}}, true
	case policydoc.OwnerGrant, policydoc.ApprovalGrant:
		return piece{path: path, add: func(b *builder) { addAgent(b); b.account(g.As).admin[g.As+"@"+server] = true }}, !c.skipRoot(path, server, g.As, h)
	case policydoc.RoutineGrant:
	}
	var role policydoc.Role
	for r := range c.doc.RolesOn(h) {
		if r.Name == g.As {
			role = r.Value
			break
		}
	}
	// A role with sudo commands of its own states its reach, which is the owner's choice, and which of them open a shell is the
	// shell-escape warning's.
	if why, root := reach[role.Account]; root && role.Sudo.Len() == 0 {
		k := reachKey{path, g.Who, role.Account, why}
		c.reached[k] = append(c.reached[k], server)
	}
	line := bundle.Line{CA: routineCA, Principal: role.Account + "@" + server, Command: g.Command, From: agent.From}
	own, signsOwn := c.ownDelegation(g.Who)
	if signsOwn {
		line.CA = g.Who
	}
	return piece{path: path, add: func(b *builder) {
		addAgent(b)
		b.roles[g.As] = role
		switch {
		case signsOwn:
			b.delegations[g.Who] = own
			b.line(role.Account, line)
		case plainShell(g, agent):
			b.account(role.Account).routine[line.Principal] = true
		default:
			b.line(role.Account, line)
		}
	}}, true
}

// ownDelegation is the delegation of the agent called name when it signs its own logins with a ca_key ([agentDelegations]),
// whose lines are its grants' and never its scope's.
func (c *grantsCompiler) ownDelegation(name string) (policydoc.Delegation, bool) {
	if _, ok := c.f.AgentCAKeys.Get(name); !ok {
		return policydoc.Delegation{}, false
	}
	return c.doc.Delegations.Get(name)
}

// plainShell is whether the routine grant g of agent opens a plain shell: no command bounds it and no source address bounds the
// agent, so any certificate that the routine CA signs for the principal turns on a terminal as the account.
func plainShell(g policydoc.Grant, agent policydoc.Agent) bool {
	return g.Command == "" && agent.From == ""
}

// warnReached warns once for each grant and way of reaching root, with the servers that the grant has it on, because a grant
// on "*" would otherwise print 1 line for each server.
func (c *grantsCompiler) warnReached() {
	byGrant := func(a, b reachKey) int {
		return cmp.Or(cmp.Compare(a.path, b.path), cmp.Compare(a.agent, b.agent), cmp.Compare(a.account, b.account), cmp.Compare(a.why, b.why))
	}
	for _, k := range slices.SortedFunc(maps.Keys(c.reached), byGrant) {
		c.warn(k.path, "agent %s reaches root on %s as %s, because %s", quote(k.agent), hostWords(c.reached[k]), quote(k.account), k.why)
	}
}

func commandsOrNone(commands policydoc.List[string]) []string {
	out := []string{}
	for _, command := range commands.All() {
		out = append(out, command)
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

func (c *grantsCompiler) delegationPiece(d policydoc.Entry[policydoc.Delegation], server string, h policydoc.Host) piece {
	path := scopePath(d.Name, "accounts")
	scope := d.Value.Scope
	var lined []string
	if canon.ListHas(scope.Kinds, kindCert) {
		for _, a := range scope.Accounts.All() {
			if !c.skipRoot(path, server, a, h) {
				lined = append(lined, a)
			}
		}
	}
	return piece{path: path, add: func(b *builder) {
		b.delegations[d.Name] = d.Value
		for r := range c.doc.RolesOn(h) {
			if canon.ListHas(scope.Accounts, r.Value.Account) {
				b.roles[r.Name] = r.Value
			}
		}
		if !canon.ListHas(scope.Kinds, kindCert) {
			return
		}
		for a := range c.doc.Agents.All() {
			if scope.Agents.Len() == 0 || canon.ListHas(scope.Agents, a.Name) {
				b.agents[a.Name] = a.Value.Key
			}
		}
		for _, account := range lined {
			for _, command := range commandsOrNone(scope.Commands) {
				b.line(account, bundle.Line{CA: d.Name, Principal: account + "@" + server, Command: command})
			}
		}
	}}
}
