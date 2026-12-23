package publish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/changes"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/held"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/wire"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// removalBehind, keptNoDocument, grantsTooLarge, lagBehind and noDocumentBehind are what the owner is told of a server whose
// grants document did not go out with its policy.
const (
	removalBehind    = "a removal in this policy has not reached %s; revoke for anything urgent"
	keptNoDocument   = "the change that an earlier run kept has no access rules for %s, because that run could not follow its chain, or the helper declined to sign them, or they were too large to keep, or it was a build that did not keep them"
	grantsTooLarge   = "no access rules were made for %s, because the access rules of this policy need more of your admin keys than this device signs with and are over the cap of a kept change, so they can't go out while they need more keys; revoke for anything urgent"
	lagBehind        = "the access rules that the coordination service holds for %s follow an older policy than your published one"
	noDocumentBehind = "the coordination service holds no access rules for %s"
	resendAdvice     = "Their documents go with the next publish that can send them, and tlmaccess publish --republish makes one."
)

// unfollowed holds the servers whose chain this device can't follow, each with what the owner is told of it. Such a server
// gets no document in the publish, and the other servers' documents go out.
type unfollowed map[string]string

func (u unfollowed) notes() []string {
	out := make([]string, 0, len(u))
	for _, server := range slices.Sorted(maps.Keys(u)) {
		out = append(out, u[server])
	}
	return out
}

func notesFor(servers []string, format string) []string {
	out := make([]string, len(servers))
	for i, server := range servers {
		out[i] = fmt.Sprintf(format, server)
	}
	return out
}

// signedGrants is the signed grants document of 1 server and the request that sends it. Version and hash are the document's
// own, which the service's answer is held to.
type signedGrants struct {
	server   string
	version  uint64
	hash     string
	reverted bool
	req      *ownerv1.PublishGrantsRequest
}

func rawOf(docs []policy.HostGrants) [][]byte {
	out := make([][]byte, len(docs))
	for i, d := range docs {
		out[i] = d.Raw
	}
	return out
}

func signedGrantsOf(docs []policy.HostGrants, sigs [][]byte) []signedGrants {
	out := make([]signedGrants, len(docs))
	for i, d := range docs {
		out[i] = signedGrants{
			server: d.Server, version: d.Grants.Version, hash: bundle.RecordID(d.Raw), reverted: d.Reverted,
			req: &ownerv1.PublishGrantsRequest{Grants: &commonv1.Entry{Object: d.Raw, Sigs: [][]byte{sigs[i]}}},
		}
	}
	return out
}

// keptGrants is the documents of a change that an earlier run kept. Each entry must be labelled with the server that its
// document is for, because the floor of a server's chain is recorded under the label.
func keptGrants(c changes.Change) ([]signedGrants, error) {
	out := make([]signedGrants, len(c.Grants))
	for i, g := range c.Grants {
		doc, err := g.Document()
		if err != nil {
			return nil, fmt.Errorf("the access rules of %s in the kept change: %w", g.Server, err)
		}
		out[i] = signedGrants{server: g.Server, version: doc.Version, hash: bundle.RecordID(g.Request.GetGrants().GetObject()), req: g.Request}
	}
	return out, nil
}

// withHostCerts gives each document the host certificate that store holds for its server. It takes the store the caller
// keeps, so that the documents carry the certificates that are about to be saved.
func withHostCerts(store hosts.Hosts, doc policydoc.Doc, docs []policy.HostGrants) ([]policy.HostGrants, error) {
	out := make([]policy.HostGrants, len(docs))
	for i, d := range docs {
		var err error
		if out[i], err = d.WithHostCert(doc, store.HostCert(d.Server)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// maxLookback is how many policies of the chain, the head included, a served grants document may be looked for in. A step
// costs 1 fetch and 1 hash and no signature check, so the cap bounds fetches.
const maxLookback = 256

// policyChain is the owner's policy chain read back from the head that the follower verified. A policy is part of the
// chain when the version after it names its hash as `previous`, so a service that serves other bytes for a version is
// refused at the hash.
type policyChain struct {
	fetch policydoc.Fetch
	docs  []policydoc.Doc // newest first: docs[0] is the head
	limit int
}

func newPolicyChain(fetch policydoc.Fetch, head policydoc.Doc) *policyChain {
	return &policyChain{fetch: fetch, docs: []policydoc.Doc{head}, limit: maxLookback}
}

// tying is the newest policy of the chain that g ties to, reading older ones as it needs them. Every policy that g ties to has
// the admin keys and threshold of g, so which of them is returned does not change who may sign g.
func (c *policyChain) tying(ctx context.Context, g bundle.Grants) (policydoc.Doc, error) {
	for i := 0; ; i++ {
		if i == len(c.docs) {
			if err := c.readOlder(ctx); err != nil {
				return policydoc.Doc{}, err
			}
		}
		if signer.CheckBundleTie(c.docs[i], g) == nil {
			return c.docs[i], nil
		}
	}
}

func (c *policyChain) at(ctx context.Context, version uint64) (policydoc.Doc, error) {
	for i := 0; ; i++ {
		if i == len(c.docs) {
			if err := c.readOlder(ctx); err != nil {
				return policydoc.Doc{}, err
			}
		}
		switch d := c.docs[i]; {
		case d.Version == version:
			return d, nil
		case d.Version < version:
			return policydoc.Doc{}, fmt.Errorf("policy version %d is newer than the head, version %d", version, d.Version)
		}
	}
}

func (c *policyChain) readOlder(ctx context.Context) error {
	oldest := c.docs[len(c.docs)-1]
	switch {
	case oldest.Previous == "":
		return fmt.Errorf("it ties to none of the %d policies of this owner's chain, so it is not a document that this owner approved", len(c.docs))
	case len(c.docs) >= c.limit:
		return fmt.Errorf("it ties to none of the newest %d policies, and this device reads no further back, so it is not trusted. %s", len(c.docs), askOperator)
	}
	signed, ok, err := c.fetch(ctx, oldest.Version-1)
	switch {
	case err != nil:
		return err
	case !ok:
		return fmt.Errorf("the coordination service holds no policy version %d, which version %d follows", oldest.Version-1, oldest.Version)
	case policydoc.Hash(signed.Doc) != oldest.Previous:
		return fmt.Errorf("the coordination service serves another document as version %d than the one that version %d follows: %w", oldest.Version-1, oldest.Version, policydoc.ErrChain)
	}
	draft, err := policydoc.ParseDraft(signed.Doc)
	if err != nil {
		return err
	}
	c.docs = append(c.docs, draft.DraftDoc())
	return nil
}

// chainLines holds what the owner is told of each server whose next document does not simply follow the head of a host that
// this device has confirmed. Only a reverted server makes the publish lag.
type chainLines map[string]string

func (p Publisher) newServedReader(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, head policydoc.Doc) (servedReader, error) {
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return servedReader{}, err
	}
	return servedReaderOver(v, service, s, read, head), nil
}

func servedReaderOver(v sigdoc.Verifier, service *svc.Service, s *keys.State, read coordinator.Signer, head policydoc.Doc) servedReader {
	return servedReader{
		verifier: v, chain: newPolicyChain(fetcher(service, s.Tenant, read), head), tenant: s.Tenant,
		grantsAt: func(ctx context.Context, server, hash string) (*commonv1.Entry, bool, error) {
			return coordinator.GetGrantsAt(ctx, service, s.Tenant, read, server, hash)
		},
		steps: maxRevertSteps,
	}
}

// servedHeads is the head of the served chain, for each of servers that this device can follow. A server whose chain it can't
// follow is in stuck and does not hold back the others, because a removal must reach every server that it can. A served
// document below this device's floor is an error for the whole publish.
func (p Publisher) servedHeads(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, reader servedReader, servers []string) (heads map[string]servedHead, stuck unfollowed, err error) {
	heads, stuck, rose, err := readServedHeads(ctx, service, s, read, reader, servers)
	if err != nil {
		return nil, nil, err
	}
	if rose {
		if err := p.keepFloors(paths, *s); err != nil {
			return nil, nil, err
		}
	}
	return heads, stuck, nil
}

// readServedHeads is [Publisher.servedHeads] with nothing saved: rose is that a floor of s rose, and [Publisher.keepFloors]
// saves it.
func readServedHeads(ctx context.Context, service *svc.Service, s *keys.State, read coordinator.Signer, reader servedReader, servers []string) (heads map[string]servedHead, stuck unfollowed, rose bool, err error) {
	heads, stuck = make(map[string]servedHead, len(servers)), unfollowed{}
	for _, server := range servers {
		entry, ok, err := coordinator.GetGrants(ctx, service, s.Tenant, read, server)
		if err != nil {
			return nil, nil, false, fmt.Errorf("the access rules of %q could not be asked for: %w", server, err)
		}
		var served *keys.GrantsFloor
		var run []string
		if ok {
			h, err := reader.head(ctx, server, entry)
			if err != nil {
				stuck[server] = fmt.Sprintf("the access rules that the coordination service holds for %q can't be followed: %v", server, err)
				continue
			}
			heads[server], served, run = h, &keys.GrantsFloor{Version: h.root.grants.Version, Hash: h.root.hash, Policy: h.tied}, h.runHashes()
		}
		if err := s.CheckGrantsFloor(server, served, run); err != nil {
			return nil, nil, false, err
		}
		if served != nil {
			rose = s.AcceptedGrants(server, *served, run) || rose
		}
	}
	return heads, stuck, rose, nil
}

func (p Publisher) keepFloors(paths localstate.Paths, s keys.State) error {
	if err := keys.Saved(p.Admin.Err, keys.Save(paths.Owner, s)); err != nil {
		return fmt.Errorf("the access rules that the coordination service holds were verified, and this device could not record them: %w", err)
	}
	return nil
}

// chainHeads is the document that the next one follows for each server: the served head, unless the host's fresh verified
// report says that it reverted, and then the ancestor that the host runs. A host with no fresh report follows the served head,
// because holding the document back would keep a revocation from every host that is slow to report. The caller holds the owner
// lock.
func (p Publisher) chainHeads(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, head policydoc.Doc, servers []string) (heads map[string]policy.Head, bases baseChains, stuck unfollowed, lines chainLines, reports appliedReports, err error) {
	if len(servers) == 0 {
		return nil, nil, nil, nil, nil, nil
	}
	reader, err := p.newServedReader(ctx, paths, service, s, read, head)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	served, stuck, err := p.servedHeads(ctx, paths, service, s, read, reader, servers)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	latest, reports := make(map[string]enrol.Latest, len(servers)), make(appliedReports, len(servers))
	for _, server := range servers {
		l := enrol.ReadLatest(ctx, enrol.KeyDocRead{
			Service: service, Tenant: s.Tenant, Host: server, Read: read, Verifier: reader.verifier, Head: head, Kept: store[server].KeyDoc, Now: p.Admin.Now(),
		})
		latest[server] = l
		if l.Verified {
			reports[server] = l.Report
		}
	}
	heads, bases, lines, kept := make(map[string]policy.Head, len(served)), make(baseChains, len(served)), chainLines{}, false
	for _, server := range slices.Sorted(maps.Keys(served)) {
		l := latest[server]
		if l.NotFresh != nil { // every refusal of ReadLatest wraps enrol.ErrNoFreshReport, so none of them aborts the publish
			heads[server], bases[server], lines[server] = served[server].head, served[server].entries(), unconfirmedLine(server, served[server].head, l.NotFresh, service.Local())
			continue
		}
		report := l.Report
		if next, took := KeepInRecord(store, server, store[server], l.Kept); took {
			store[server], kept = next, true
		}
		base, chain, unconfirmed, err := reader.chainBase(ctx, server, served[server], report)
		if err != nil {
			stuck[server] = fmt.Sprintf("the document that the host of %q runs can't be placed on the chain that %s holds: %v", server, holderOf(service), err)
			continue
		}
		heads[server], bases[server] = base, chain
		switch {
		case unconfirmed != nil:
			lines[server] = unconfirmedLine(server, base, unconfirmed, service.Local())
		case base.Reverted():
			revert, _ := enrol.Reverted(report)
			lines[server] = revertedLine(server, base, revert.Undone.Version)
		}
	}
	if kept {
		if err := hosts.Save(paths.Owner, store); err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("the host key documents that the coordination service holds were verified, and this device could not record them: %w", err)
		}
	}
	return heads, bases, stuck, lines, reports, nil
}

type baseChains map[string][]signer.Entry

func (b baseChains) of(grants []policy.HostGrants) [][]signer.Entry {
	var runs [][]signer.Entry
	for _, g := range grants {
		if run, ok := b[g.Server]; ok {
			runs = append(runs, run)
		}
	}
	return runs
}

func revertedLine(server string, base policy.Head, undone uint64) string {
	return fmt.Sprintf("the host of %s reverted to version %d (%s) and refused or undid version %d, so its next access rules follow the ones that the host runs, as version %d.",
		server, base.Grants.Version, canon.Quote([]byte(base.Hash)), undone, base.NextVersion())
}

// holderOf names what holds the account's chain of policies: the coordination service, or this device for an account with no
// service.
func holderOf(service *svc.Service) string {
	if service.Local() {
		return "this device"
	}
	return "the coordination service"
}

// unconfirmedLine names where the access rules that the next ones follow are kept, which for an account with no service is this
// device.
func unconfirmedLine(server string, head policy.Head, cause error, local bool) string {
	from := "the service serves"
	if local {
		from = "this device published last"
	}
	return fmt.Sprintf("the host of %s is unconfirmed: %v. Its next access rules follow the ones that %s, as version %d.",
		server, cause, from, head.NextVersion())
}

func hostNames(doc policydoc.Doc) []string {
	names := make([]string, 0, doc.Hosts.Len())
	for h := range doc.Hosts.All() {
		names = append(names, h.Name)
	}
	return names
}

// refuseLagging is the error of a publish that sends no document while a server of head lags, so that the owner is never told
// that all is well while a removal has not reached a server. A reverted host is named whatever its document ties to, because
// the host runs the ancestor and not the head.
func (p Publisher) refuseLagging(head policydoc.Doc, heads map[string]policy.Head, stuck unfollowed, lines chainLines) error {
	var notes []string
	for _, server := range hostNames(head) {
		h, ok := heads[server]
		switch {
		case stuck[server] != "":
			notes = append(notes, stuck[server])
		case !ok:
			notes = append(notes, fmt.Sprintf(noDocumentBehind, server))
		case h.Reverted():
			notes = append(notes, lines[server])
		case signer.CheckBundleTie(head, h.Grants) != nil:
			notes = append(notes, fmt.Sprintf(lagBehind, server))
		}
	}
	if len(notes) == 0 {
		return nil
	}
	return p.behind(notes)
}

// refuseLaggingServers is [Publisher.refuseLagging] for the servers' documents as the service serves them now, for a policy
// adopted from a saved change. The change that kept its documents is removed once the policy is adopted, so nothing else
// says that they never went out.
func (p Publisher) refuseLaggingServers(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, head policydoc.Doc) error {
	heads, _, stuck, lines, _, err := p.chainHeads(ctx, paths, service, s, read, head, hostNames(head))
	if err != nil {
		return err
	}
	return p.refuseLagging(head, heads, stuck, lines)
}

// keepGrants holds the documents of pub for `tlmaccess host push`, and a keep that fails never stops the upload. Whatever
// finishes a change that waits for more admin keys must keep the finished document with this function, so that the 1-signature
// copy, which a host would refuse, is not left held.
func (p Publisher) keepGrants(paths localstate.Paths, doc policydoc.Doc, grants []signedGrants) {
	if err := held.KeepGrants(paths.Owner, doc, grantEntries(grants)); err != nil {
		sayKeepFailed(p.Admin.Err, "these access rules", err)
	}
}

// dropGrants removes the held copies of grants, which the coordination service refused, so that `tlmaccess host push` never
// sends a document that the service did not take.
func (p Publisher) dropGrants(paths localstate.Paths, grants []signedGrants) {
	if err := held.DropGrants(paths.Owner, grantEntries(grants)); err != nil {
		say(p.Admin.Err, "tlmaccess host push may still send access rules that the coordination service refused: %v\n", err)
	}
}

func grantEntries(grants []signedGrants) []*commonv1.Entry {
	entries := make([]*commonv1.Entry, len(grants))
	for i, g := range grants {
		entries[i] = g.req.GetGrants()
	}
	return entries
}

// sayKeepFailed says in 1 line that the keep of what did not hold. A prune that failed after the writes kept them, and
// the line says so, because nothing is then undeliverable.
func sayKeepFailed(w io.Writer, what string, err error) {
	var pruned *held.PruneError
	if errors.As(err, &pruned) {
		say(w, "tlmaccess host push has what this device signed, and the store could not be pruned: %v\n", pruned.Err)
		return
	}
	say(w, "tlmaccess host push can't deliver %s from this device: %v\n", what, err)
}

// sendGrants sends each server's grants document once the coordination service has the policy, and returns the hash that it
// took each as. A server that gets no document is behind the published policy, which is an error even though the policy
// stands.
func (p Publisher) sendGrants(ctx context.Context, service *svc.Service, paths localstate.Paths, s *keys.State, doc policydoc.Doc, pub publication, sign coordinator.Signer) (map[string]string, error) {
	if pub.declined {
		pending := slices.DeleteFunc(hostNames(doc), func(server string) bool { _, stuck := pub.stuck[server]; return stuck })
		return nil, p.behind(slices.Concat(pub.stuck.notes(), notesFor(pending, removalBehind)))
	}
	hashes := make(map[string]string, len(pub.grants))
	for i, g := range pub.grants {
		advice := resendFrom(pub.grants[i:], pub.resend)
		hash, err := p.sendOne(ctx, service, paths, s, g, doc.Version, advice, sign)
		var refusal *refusedUpload
		if errors.As(err, &refusal) {
			p.report.refuse(g.server)
			p.dropGrants(paths, []signedGrants{g})
			err = refusedGrants(g, refusal.why, advice)
		}
		if err != nil {
			return hashes, err
		}
		hashes[g.server] = hash
		say(p.Admin.Out, "Published the access rules of %s.\n", g.server)
	}
	if len(pub.stuck) > 0 {
		return hashes, p.behind(pub.stuck.notes())
	}
	return hashes, nil
}

// sendHeld uploads, before a later publish plans, the held grants documents above each server's floor that the service never
// took, oldest first, so the publish does not sign a fork beside one that `tlmaccess host push` delivered. Only a document that
// ties to the head and meets [heldQuorum] goes, and a refusal ends its server's run while only an upload with no verdict stops
// the publish. Nothing is sent while a change is kept in [localstate.PendingPublishFile].
func (p Publisher) sendHeld(ctx context.Context, service *svc.Service, paths localstate.Paths, s *keys.State, read, sign coordinator.Signer) error {
	switch kept, err := localstate.PendingPublishExists(paths.Owner); {
	case err != nil:
		return err
	case kept:
		return nil
	}
	parsed, err := p.StateHead(ctx, paths, *s)
	switch {
	case errors.Is(err, policydoc.ErrExpired):
		return nil
	case err != nil:
		return err
	}
	head := parsed.Doc()
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return err
	}
	policies := newPolicyChain(fetcher(service, s.Tenant, read), head)
	for _, server := range hostNames(head) {
		chain, skipped, err := held.Load(paths.Owner, s.Tenant, server)
		if err != nil {
			say(p.Admin.Err, "tlmaccess publish could not read the access rules that this device holds for %s, so it sends none of them: %v\n", server, err)
			continue
		}
		for _, f := range skipped {
			say(p.Admin.Err, "tlmaccess publish did not send the held file %s for %s: %v\n", canon.Quote([]byte(filepath.Base(f.File))), server, f.Why)
		}
		floor := s.Grants[server]
		above := slices.DeleteFunc(slices.Clone(chain.Grants), func(d held.Document) bool { return d.Version <= floor.Version })
		if len(above) == 0 {
			continue
		}
		follows, err := policies.floorRule(ctx, head, floor)
		if err != nil {
			say(p.Admin.Err, "tlmaccess publish did not send the access rules that this device holds for %s, because the policy that they were made for could not be read: %v\n", server, err)
			continue
		}
		for _, d := range above {
			g, doc, err := heldGrants(server, d)
			if err != nil {
				return err
			}
			if signer.CheckBundleTie(head, doc) != nil {
				break
			}
			next, err := heldQuorum(ctx, v, follows, g)
			if err != nil {
				say(p.Admin.Err, "tlmaccess publish did not send the access rules of %s, which this device holds: %v%s\n", server, err, quorumAdvice(err))
				break
			}
			_, err = p.sendOne(ctx, service, paths, s, g, head.Version, "Run tlmaccess publish again to send it", sign)
			var refusal *refusedUpload
			if errors.As(err, &refusal) {
				p.report.refuse(server)
				say(p.Admin.Err, "the coordination service refused version %d of the access rules of %s, which this device holds and may have pushed: %s. The host may be on access rules that the service lacks; tlmaccess status shows it.\n", g.version, server, refusal.why)
				break
			}
			if err != nil {
				return err
			}
			say(p.Admin.Out, "Sent the access rules of %s, which this device held and the coordination service lacked.\n", server)
			follows = next
		}
	}
	return nil
}

// heldQuorum counts the owner signatures of the held document g under the admin keys, threshold and recovery keys of
// follows, the document that g follows, as the service does. A document that falls short would be stored as a candidate and
// recorded as the floor, so every later publish would fail with [keys.ErrGrantsRollback].
func heldQuorum(ctx context.Context, v sigdoc.Verifier, follows bundle.Head, g signedGrants) (bundle.Head, error) {
	entry := g.req.GetGrants()
	_, verified, err := sigdoc.Verify(ctx, v, follows.AdminKeys, 1, ownerKind, entry.GetObject(), entry.GetSigs(), unchanged) // OwnerQuorum counts the quorum below
	if err != nil {
		return bundle.Head{}, err
	}
	next, err := bundle.Parse(verified)
	if err != nil {
		return bundle.Head{}, err
	}
	if err := bundle.OwnerQuorum(follows, next); err != nil {
		return bundle.Head{}, err
	}
	return next.Head(), nil
}

func quorumAdvice(err error) string {
	var recovery *bundle.RecoveryError
	switch {
	case errors.As(err, &recovery) && recovery.Designation:
		return ". No key can sign it, because a server takes a first recovery key only from the first access rules that it applies"
	case recovery != nil:
		return ". A recovery key of this owner has to sign it first"
	case errors.Is(err, bundle.ErrQuorum):
		return ". Another device of this owner has to sign it first"
	}
	return ""
}

// floorRule is the admin keys, recovery keys and threshold that the first held document above floor is counted under, those of the policy that the floor ties to. A floor
// that records no policy is an error, since counting under the head's rule could send a document that the service stores as a candidate.
func (c *policyChain) floorRule(ctx context.Context, head policydoc.Doc, floor keys.GrantsFloor) (bundle.Head, error) {
	tied := head
	if floor.Version > 0 {
		if floor.Policy == 0 {
			return bundle.Head{}, fmt.Errorf("the floor records version %d and no policy that it ties to", floor.Version)
		}
		var err error
		if tied, err = c.at(ctx, floor.Policy); err != nil {
			return bundle.Head{}, err
		}
	}
	recovery, err := sshsig.ParseKeys(tied.RecoveryKeys())
	if err != nil {
		return bundle.Head{}, err
	}
	threshold := int(tied.AdminThreshold) //nolint:gosec // G115: the threshold is at most 15
	return bundle.Head{AdminKeys: policydoc.NamespaceKeys(tied), Threshold: threshold, RecoveryKeys: recovery, AdminThreshold: threshold}, nil
}

func heldGrants(server string, d held.Document) (signedGrants, bundle.Grants, error) {
	env, err := wire.Parse(d.Line)
	if err != nil {
		return signedGrants{}, bundle.Grants{}, fmt.Errorf("the access rules of %s that this device holds: %w", server, err)
	}
	draft, err := bundle.ParseDraft(bundle.KindGrants, env.Object)
	if err != nil {
		return signedGrants{}, bundle.Grants{}, fmt.Errorf("the access rules of %s that this device holds: %w", server, err)
	}
	doc, _ := draft.DraftGrants()
	return signedGrants{
		server: server, version: d.Version, hash: d.Hash,
		req: &ownerv1.PublishGrantsRequest{Grants: &commonv1.Entry{Object: env.Object, Sigs: env.Sigs}},
	}, doc, nil
}

func (p Publisher) behind(notes []string) error {
	for _, note := range notes {
		say(p.Admin.Out, "%s\n", note)
	}
	return fmt.Errorf("the policy is published, and %d of its servers got no access rules with it. %s", len(notes), resendAdvice)
}

// sendOne uploads 1 grants document and records it as the floor of its server's chain once the service has it; only STORED and
// DUPLICATE count, and the answered hash must be the document's own. A refusal is returned as a [*refusedUpload] and the held
// copy is left, because whether to drop it depends on whose document it is. It is the 1 place where a grants document lands, so
// it is where the app form's `posted_to` is collected ([appReport]).
func (p Publisher) sendOne(ctx context.Context, service *svc.Service, paths localstate.Paths, s *keys.State, g signedGrants, policyVersion uint64, advice string, sign coordinator.Signer) (string, error) {
	resp, err := coordinator.PublishGrants(ctx, p.waiter(), service, s.Tenant, sign, g.req)
	switch {
	case coordinator.Unauthenticated(err):
		return "", coordinator.RefusedToken(fmt.Sprintf("the access rules of %s", g.server), advice, err)
	case err != nil:
		return "", fmt.Errorf("the access rules of %s could not be sent. %s: %w", g.server, advice, err)
	}
	// The wire client refuses an unspecified or unknown verdict, and one that disagrees with the refusal or the hash, so only
	// the verdicts that take the document and REFUSED get here.
	if resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED {
		return "", &refusedUpload{why: resp.GetRefusal()}
	}
	if resp.GetHash() != g.hash {
		return "", fmt.Errorf("the coordination service answered another hash than the one that this device sent for the access rules of %s, and nothing is recorded. %s", g.server, advice)
	}
	p.report.post(g.server)
	s.AcceptedGrants(g.server, keys.GrantsFloor{Version: g.version, Hash: g.hash, Policy: policyVersion}, nil)
	if err := keys.Saved(p.Admin.Err, keys.Save(paths.Owner, *s)); err != nil {
		return "", fmt.Errorf("the coordination service holds the access rules of %s, and this device could not record it: %w", g.server, err)
	}
	return g.hash, nil
}

// refusedUpload is the service's REFUSED verdict on a grants document, with its reason, which [Publisher.sendOne] returns
// for its caller to word.
type refusedUpload struct{ why ownerv1.Refusal }

func (e *refusedUpload) Error() string {
	return "the coordination service refused the access rules with " + e.why.String()
}

func resendFrom(unsent []signedGrants, next string) string {
	names := make([]string, len(unsent))
	for i, g := range unsent {
		names[i] = g.server
	}
	if next == "" {
		next = "Run tlmaccess publish to send the documents that this device holds, or tlmaccess publish --republish to sign them again"
	}
	return fmt.Sprintf("The policy is published, and these servers hold no new access rules: %s. %s", strings.Join(names, ", "), next)
}

// refusedGrants is the 1 error for a grants document that the service refused, with advice for refusals the owner can act on.
// REFUSAL_QUORUM needs a document signed by enough admin keys that the service holds. REFUSAL_SCOPE replaces the advice to
// publish again, which would be refused the same way, because only `tlmaccess host add` sends a host key document.
func refusedGrants(g signedGrants, why ownerv1.Refusal, advice string) error {
	meaning := ""
	switch {
	case why == ownerv1.Refusal_REFUSAL_SCOPE:
		return fmt.Errorf("the coordination service refused version %d of the access rules of %s with %s, which means that it holds no host key document for this server. Run tlmaccess host add %s to send one, because tlmaccess publish is refused the same way until then", g.version, g.server, why, g.server)
	case why == ownerv1.Refusal_REFUSAL_QUORUM:
		meaning = ", which means that they lack the signatures of enough admin keys of the access rules that the service holds for this server now. They go out only when admin keys that those rules list sign them, and a host that no such key can reach is removed and enrolled again"
	case why == ownerv1.Refusal_REFUSAL_CHAIN && g.reverted:
		meaning = ", which means that the service already moved the head of this server for the host's revert, and the host has not applied or refused that document yet. Publish again after the host's next report"
	case why == ownerv1.Refusal_REFUSAL_CHAIN:
		meaning = ", which means that the head moved since this device read it, by another publish or by a recovery. Publishing again fetches the head"
	case why == ownerv1.Refusal_REFUSAL_LIMIT:
		meaning = ", which means that the access rules of all your servers would hold more than 16 MiB together. Remove grants or servers to make room"
	}
	return fmt.Errorf("the coordination service refused version %d of the access rules of %s with %s%s. %s", g.version, g.server, why, meaning, advice)
}
