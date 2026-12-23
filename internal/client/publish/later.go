package publish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/changes"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/gate"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/hostcert"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// scratchDir is the verifier's working directory in the owner state directory, private to the user and out of the shared
// temporary directory that [sshsig.NewOpenSSHVerifier] refuses.
const scratchDir = "verify"

const republishAdvice = "Run tlmaccess publish --republish to sign it again with a new expiry."

func expiryOf(doc policydoc.Doc) string { return time.Unix(doc.Expires, 0).UTC().Format(time.RFC3339) }

// expiryWarning is how long before the policy's expiry status says it is near. Nothing publishes for the owner, and at the expiry
// the servers stop every routine login and this device stops signing agents' and the owner's own logins at once.
const expiryWarning = 30 * 24 * time.Hour

// expiringNote is what status says of a policy that expires within [expiryWarning] of now, and nothing for one that expires
// later or has expired, which status says otherwise.
func expiringNote(doc policydoc.Doc, now time.Time) string {
	left := time.Unix(doc.Expires, 0).Sub(now)
	if left <= 0 || left > expiryWarning {
		return ""
	}
	return fmt.Sprintf("The policy expires at %s, in %d days, and then agents' logins and your own tlmaccess login stop. %s",
		expiryOf(doc), int(left.Hours()/24), republishAdvice)
}

// laterPlan plans the policy after the first over the head that this device last recorded, signed in the 1 approval of
// `sign-publish`. It reports adopted when the head was the saved pair's own policy and there is nothing to sign, and at most 1
// of e, m and d is set.
func (p Publisher) laterPlan(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, e *Enrolment, m policyMove, d *policy.Device) (pl plan, adopted bool, err error) {
	readKey, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return plan{}, false, err
	}
	read := readKey.Read
	was := s.Head.Hash
	head, v, expired, err := p.followHead(ctx, paths, service, s, read)
	if err != nil {
		return plan{}, false, err
	}
	if m != nil && expired {
		return plan{}, false, errHeadExpired(head.Doc())
	}
	if p.onlyHead != "" && head.Hash() != p.onlyHead {
		return plan{}, false, fmt.Errorf("%w: the head is not the one that policy.yaml was held to. Run host add again", ErrHeadMoved)
	}
	en, err := p.enrollingOf(ctx, paths, s.Tenant, e, head)
	if err != nil {
		return plan{}, false, err
	}
	vet := func(compiled) error { return nil }
	move := m
	if e != nil && e.CA != nil {
		// Only a set CA is a move: a nil *CAMove in the interface would not be nil.
		move = e.CA
	}
	switch {
	case en != nil:
		vet = func(c compiled) error { return en.vet(head.Doc(), c) }
	case m != nil:
		vet = func(c compiled) error { return m.vet(head.Doc(), c) }
	}
	adopted, err = p.adopt(ctx, paths, head, was, expired)
	switch {
	case err != nil:
		return plan{}, false, err
	case adopted:
		return plan{head: head}, true, p.refuseLaggingServers(ctx, paths, service, s, read, head.Doc())
	}
	return plan{
		name: nameLater,
		compile: func() (compiled, error) {
			return p.compileNext(ctx, paths, service, s, read, head, expired, vet, move, d, e == nil && m == nil && d == nil, p.hostedDefaultFor(head.Doc(), readKey.Call, v))
		},
		sign: func(g *gate.Gate, c compiled) (signatures, error) {
			g.WithFollow(signerChain(ctx, v, fetcher(service, s.Tenant, read), head, c.bases.of(c.grants)))
			sigs, err := p.signLater(ctx, g, paths, c, en)
			return sigs, followAdvice(err, s.SignerLabel())
		},
		check: func(ctx context.Context, kept changes.Change) error {
			// A removal's pair drops keys that the state never stages, such as the routine CA, so it is held to its record by
			// hash and to the chain alone.
			if removalPair(*s, kept) {
				_, err := p.chained(ctx, paths, kept.Pair, head)
				return err
			}
			return p.checkSavedNext(ctx, paths, service, kept.Pair, *s, read, head, d)
		},
		missing: func(doc policydoc.Doc, grants int, signers, policySigners []ssh.PublicKey) (int, []string, string) {
			missing, short := changes.Lacking(head.Doc(), doc, grants, signers, policySigners)
			return missing, changes.Unsigned(head.Doc(), signers), changes.Awaits(head.Doc(), doc, short)
		},
		threshold: head.Doc().AdminThreshold,
		recovery:  changes.RecoveryKeys(head.Doc()),
		checkForeign: func(ctx context.Context, kept changes.Change) error {
			_, err := p.chained(ctx, paths, kept.Pair, head)
			return err
		},
		resign: func(id string) string {
			v := head.Doc().Version + 1
			return fmt.Sprintf("A signer app that keeps a baseline won't sign version %d a second time. Run tlmaccess change cancel %s to drop the change. Once another device's version %d is the head, tlmaccess publish moves a signer that follows the chain onto it and signs the version after it. Until then, only a signer that keeps no baseline can sign a new version %d",
				v, id, v, v)
		},
		call:         readKey.Call,
		read:         read,
		tokenRefused: fmt.Sprintf("The signed pair is kept in %s, and tlmaccess publish sends it again with a new token", filepath.Join(paths.Owner, localstate.PendingPublishFile)),
		enrolling:    en,
		head:         head,
		expired:      expired,
	}, false, nil
}

// removalUnkept refuses a new pair while s holds the record of a removal ([keys.State.Removal]) and the pending file holds no
// pair. A version compiled before the removal's pair lands would keep every key that the drops drop, and a helper that keeps
// no baseline would sign it. The error is [ErrRemovalHold].
func removalUnkept(s keys.State) error {
	if s.Removal == nil {
		return nil
	}
	return fmt.Errorf("%w. It removes the device %s, and the app's Remove… or tlmaccess key revoke %s --json finishes it", ErrRemovalHold, canon.Quote([]byte(s.Removal.Label)), s.Removal.Label)
}

// ErrRemovalHold holds every new pair while a removal that this device started is not finished ([removalUnkept]).
var ErrRemovalHold = errors.New("removing a device has started on this device and isn't finished, so no publish signs a version beside it")

// WaitRemoval is the `waiting_for` value of `publish --json` that [ErrRemovalHold] ends a run at.
const WaitRemoval = "removal"

// signLater has the gate sign the next policy, its key list and the grants documents of its servers in 1 approval. Each
// certificate is checked as the host will check it before anything is kept, so that a failure before `sign-publish` leaves
// hosts.json as it was.
func (p Publisher) signLater(ctx context.Context, g *gate.Gate, paths localstate.Paths, c compiled, en *enrolling) (signatures, error) {
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return signatures{}, err
	}
	pub := gate.Publish{Policy: c.policy, KeyList: c.keyList, Entries: c.carry.requestEntries(), Records: c.records}
	p.postsFull(paths.Owner, postsOf(pub.Records))
	if en != nil {
		doc, err := en.keyDoc(ctx, store, p.Admin.Now())
		if err != nil {
			return signatures{}, err
		}
		pub.HostKeys = [][]byte{doc}
	}
	approval, docs, reissued, err := p.reissueCerts(g, store, c.doc, pub, c.grants)
	if err != nil {
		return signatures{}, err
	}
	pub.Grants = rawOf(docs)
	var signed gate.Signed
	if reissued {
		if err = hosts.Save(paths.Owner, store); err != nil {
			return signatures{}, err
		}
		signed, err = g.SignApproved(approval, pub.Grants)
	} else {
		signed, err = g.SignPublish(pub)
	}
	switch {
	case errors.Is(err, signer.ErrExtrasDeclined):
		return signatures{policy: signed.Policy, keyList: signed.KeyList, records: signed.Records, declined: true}, nil
	case err != nil && signed.Policy == nil:
		return signatures{}, err
	}
	// An error with the pair is a record that failed after the batch signed the documents, which the caller keeps.
	return signatures{policy: signed.Policy, keyList: signed.KeyList, grants: signedGrantsOf(docs, signed.Grants), hostKeys: signedKeyDocs(pub.HostKeys, signed.HostKeys), records: signed.Records}, err
}

// sentRest is the bytes of the `sign-publish` request of c besides the pair and the dropped keys' records, measured before
// anything is signed. It takes the documents and certificates from [requestDocs], as [Publisher.reissueCerts] does, so that
// the floor measures what signLater sends.
func (p Publisher) sentRest(paths localstate.Paths, s *keys.State, c compiled) (int, error) {
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return 0, err
	}
	built, err := p.buildCerts(store, c.doc, p.Admin.Now())
	if err != nil {
		return 0, err
	}
	docs, certs, err := requestDocs(store, c.doc, c.grants, built)
	if err != nil {
		return 0, err
	}
	if len(certs) == 0 {
		return requestRest(docs, nil, nil)
	}
	ca, err := s.SignerKey()
	if err != nil {
		return 0, err
	}
	return requestRest(docs, slices.Collect(maps.Values(certs)), ca)
}

// requestDocs are the grants documents that a publish of grants sends and the certificates of built that it asks the gate
// to sign. With certificates to sign, the documents are those of `sign-host-certs`; with none, they are those of
// `sign-publish` and certs is empty.
func requestDocs(store hosts.Hosts, doc policydoc.Doc, grants []policy.HostGrants, built map[string]*ssh.Certificate) (docs []policy.HostGrants, certs map[string]*ssh.Certificate, err error) {
	certs = carriedCerts(built, grants)
	if len(certs) == 0 {
		docs, err = withHostCerts(store, doc, grants)
		return docs, nil, err
	}
	docs, err = requestGrants(doc, grants, certs)
	return docs, certs, err
}

// requestGrants are the documents grants as the request of `sign-host-certs` carries them, with `host_cert_keep` for a host that
// is not certified and follows another. A certificate held for a host that is not certified is left out, because the helper signs
// the follow-on with no prompt only when each `host_cert` in it is one that it signed.
func requestGrants(doc policydoc.Doc, grants []policy.HostGrants, certified map[string]*ssh.Certificate) ([]policy.HostGrants, error) {
	out := make([]policy.HostGrants, len(grants))
	for i, d := range grants {
		out[i] = d
		if certified[d.Server] != nil {
			continue
		}
		var err error
		if out[i], err = d.WithHostCert(doc, ""); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// reissueCerts has the gate sign a new certificate for each host of doc that [hosts.BuildCerts] certifies and that has a
// document in grants, and puts each in store once [hostcert.CheckHostCert] accepts it. An error leaves store holding the
// certificates that passed, and the caller does not save it.
func (p Publisher) reissueCerts(g *gate.Gate, store hosts.Hosts, doc policydoc.Doc, pub gate.Publish, grants []policy.HostGrants) (approval gate.Approval, followOn []policy.HostGrants, reissued bool, err error) {
	now := p.Admin.Now()
	built, err := p.buildCerts(store, doc, now)
	if err != nil {
		return gate.Approval{}, nil, false, err
	}
	for _, host := range hostNames(doc) {
		_, enrolled := store[host]
		if _, certified := built[host]; enrolled && !certified {
			say(p.Admin.Out, "%s keeps its host certificate, which this device can't renew because it hasn't confirmed %s's key. Run tlmaccess host add %s on this device to confirm it.\n", host, host, host)
		}
	}
	request, carried, err := requestDocs(store, doc, grants, built)
	if err != nil {
		return gate.Approval{}, nil, false, err
	}
	if len(carried) == 0 {
		return gate.Approval{}, request, false, nil
	}
	order := slices.Sorted(maps.Keys(carried))
	certs := make([]*ssh.Certificate, 0, len(order))
	for _, host := range order {
		cert := carried[host]
		if cert == nil {
			return gate.Approval{}, nil, false, fmt.Errorf("no certificate was built for host %s", host)
		}
		certs = append(certs, cert)
	}
	pub.Grants = rawOf(request)
	if approval, err = g.SignHostCerts(certs, pub); err != nil {
		return gate.Approval{}, nil, false, fmt.Errorf("signing the host certificates: %w", err)
	}
	admins := policydoc.NamespaceKeys(doc)
	for i, host := range order {
		pinned, err := names.KeyLine(store[host].Key)
		if err != nil {
			return gate.Approval{}, nil, false, fmt.Errorf("the pinned key of host %s: %w", host, err)
		}
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(certs[i])))
		if err := hostcert.CheckHostCert(line, pinned, admins, now); err != nil {
			return gate.Approval{}, nil, false, fmt.Errorf("the host certificate that was made for host %s: %w", host, err)
		}
		kept := store[host]
		kept.HostCert = line
		store[host] = kept
	}
	followOn = slices.Clone(request)
	for i, d := range request {
		if carried[d.Server] == nil {
			continue
		}
		if followOn[i], err = d.WithHostCert(doc, store.HostCert(d.Server)); err != nil {
			return gate.Approval{}, nil, false, err
		}
	}
	return approval, followOn, true, nil
}

func (p Publisher) buildCerts(store hosts.Hosts, doc policydoc.Doc, now time.Time) (map[string]*ssh.Certificate, error) {
	if p.buildCertsOverride != nil {
		return p.buildCertsOverride(store, doc, now)
	}
	return hosts.BuildCerts(store, doc, now)
}

// carriedCerts are the certificates of built whose server has a document in grants. The helper holds each certificate's
// key ID to the servers of the bundles it is shown, and a certificate that no document carries reaches no host.
func carriedCerts(built map[string]*ssh.Certificate, grants []policy.HostGrants) map[string]*ssh.Certificate {
	carried := maps.Clone(built)
	for host := range carried {
		if !slices.ContainsFunc(grants, func(d policy.HostGrants) bool { return d.Server == host }) {
			delete(carried, host)
		}
	}
	return carried
}

// adopt decides what a kept change that holds the same policy as head, the head that this device follows, means. The change is
// refused unless at least 1 signature of its policy is by a key that signed the head ([changes.SignedByAny]). An adopted
// change is removed and nothing is signed or sent, because a signer that keeps a baseline would refuse to sign the version
// again.
func (p Publisher) adopt(ctx context.Context, paths localstate.Paths, head policydoc.Parsed, was string, expired bool) (bool, error) {
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	kept, err := changes.Read(ctx, file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	case !bytes.Equal(kept.Pair.GetPolicy().GetObject(), head.Bytes()):
		return false, nil
	}
	if err := changes.SignedByAny(kept, head.Keys()); err != nil {
		return false, fmt.Errorf("the policy in %s is the head, and it can't be recorded as this device's own: %w. Run tlmaccess change cancel %s to drop it and go on", file, err, kept.ID())
	}
	if err := os.Remove(file); err != nil {
		return false, fmt.Errorf("the policy in %s is the head, and the file could not be removed: %w", file, err)
	}
	if head.Hash() == was {
		say(p.Admin.Out, "The saved pair in %s is your published policy, which this device recorded already, so it is removed.\n", file)
		return false, nil
	}
	say(p.Admin.Out, "The coordination service already holds the policy of the change that this device kept, so this device follows it now and the change is removed, and nothing was signed or sent.\n")
	if expired {
		say(p.Admin.Out, "It expired at %s. %s\n", expiryOf(head.Doc()), republishAdvice)
	}
	return true, nil
}

// policyMove is a publish that writes only fields of the next policy that no other publish changes, the routine CA
// ([CAMove]) or the console ([ConsoleMove]), in 1 approval. vet holds the compile over head to the move before the owner is
// asked.
type policyMove interface {
	setOn(src *policy.Sources) error
	vet(head policydoc.Doc, c compiled) error
}

// moveOf is the move that a saved pair makes, or nil for a pair that makes none. Each move refuses a pair that changes more
// than its own fields, so a pair that moves both is refused.
func moveOf(head, saved policydoc.Doc) (policyMove, error) {
	ca, err := caMoveOf(head, saved)
	if err != nil {
		return nil, err
	}
	console, err := consoleMoveOf(head, saved)
	switch {
	case err != nil:
		return nil, err
	case ca != nil && console != nil:
		return nil, ErrConsoleMoveDiffers
	case ca != nil:
		return ca, nil
	case console != nil:
		return console, nil
	}
	return nil, nil //nolint:nilnil // no move is the answer, which is no failure
}

// checkSavedNext holds a pair that an earlier run saved to head with the rules that the coordination service and the hosts
// hold it to, as the owner state and hosts.json are now, so that nothing changed since the signing is slipped into an old
// approval. A pair that adds the device d is held to [policy.DeviceSources], and [keptDevicePair] comes first, because only
// it knows the pair to be the device's.
func (p Publisher) checkSavedNext(ctx context.Context, paths localstate.Paths, service *svc.Service, req *ownerv1.PublishPolicyRequest, s keys.State, read coordinator.Signer, head policydoc.Parsed, d *policy.Device) error {
	saved, err := p.chained(ctx, paths, req, head)
	if err != nil {
		return err
	}
	move, err := moveOf(head.Doc(), saved.Doc())
	if err != nil {
		return err
	}
	if p.removing == "" {
		p.removing = removedCAHost(head.Doc(), saved.Doc())
	}
	// The pair that is the head with this device's seal key added, and nothing else, is held to [policy.SealOnlySources]. Any
	// other pair is held to sources that add no seal key, so that one that carries the seal key beside another change is
	// refused.
	var src policy.Sources
	if d != nil {
		src = policy.DeviceSources(s, head.Doc(), head.Hash(), p.Admin.Now(), p.Life, *d)
	} else if sealOnly(s, head.Doc(), saved.Doc()) {
		src = policy.SealOnlySources(s, head.Doc(), head.Hash(), p.Admin.Now(), p.Life)
	} else if src, err = p.nextSources(ctx, service, s, read, head, saved.Doc().Hosts.Len(), move, false); err != nil {
		return err
	}
	if err := policy.CheckCurrent(saved.Doc(), req.GetPolicy().GetObject(), src); err != nil {
		return err
	}
	return p.checkHostDelegations(paths, head.Doc(), saved.Doc())
}

// sealOnly reports whether saved is the head with this device's seal key on its read key and nothing else. A policy that holds
// the head's own content is no seal publish even when the state's seal key is the head's, so a republish is held to the state
// like any other pair.
func sealOnly(s keys.State, head, saved policydoc.Doc) bool {
	sealed := head
	sealed.ReadKeys = policy.WithOwnSealKey(sealed.ReadKeys, s)
	seal, err := policy.Unchanged(sealed, saved)
	if err != nil || !seal {
		return false
	}
	same, err := policy.Unchanged(head, saved)
	return err == nil && !same
}

// checkHostDelegations holds the delegations of next that name a host to hosts.json and head ([policy.CheckHostDelegations]),
// for new and saved pairs alike. A hosts.json that can't be read is an error that wraps no [policy.ErrHostDelegation],
// because no verdict was reached.
func (Publisher) checkHostDelegations(paths localstate.Paths, head, next policydoc.Doc) error {
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return fmt.Errorf("%s could not be read: %w", hosts.File, err)
	}
	recorded, err := store.DelegateKeys()
	if err != nil {
		return fmt.Errorf("%s could not be read: %w", hosts.File, err)
	}
	return policy.CheckHostDelegations(head, next, recorded)
}

// chained is the policy of req as the dual verifier reads it, when at least 1 admin key of head signed it and it follows head
// and has not expired. [policydoc.Check] may answer [policydoc.ErrQuorum], its last refusal, so every other rule held.
func (p Publisher) chained(ctx context.Context, paths localstate.Paths, req *ownerv1.PublishPolicyRequest, head policydoc.Parsed) (policydoc.Parsed, error) {
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return policydoc.Parsed{}, err
	}
	saved, err := parseSigned(ctx, v, policydoc.NamespaceKeys(head.Doc()), req.GetPolicy())
	if err != nil {
		return policydoc.Parsed{}, err
	}
	if err := policydoc.Check(head, saved, p.Admin.Now()); err != nil && !errors.Is(err, policydoc.ErrQuorum) {
		return policydoc.Parsed{}, err
	}
	return saved, nil
}

// parseSigned reads the policy in entry by [policydoc.Admit]: signed by at least 1 of trusted, the keys of the head that it
// follows, and read with the signatures of its own admin keys as well.
func parseSigned(ctx context.Context, v sigdoc.Verifier, trusted []ssh.PublicKey, entry *commonv1.Entry) (policydoc.Parsed, error) {
	return policydoc.Admit(ctx, v, trusted, 1, policydoc.Signed{Doc: entry.GetObject(), Sigs: entry.GetSigs()})
}

// verifier is p.Verifier, or else an OpenSSH verifier over the ssh-keygen on the PATH, with a scratch directory that only
// this user can enter. A call into the app ([signer.InProcess]) uses the app's own second check through the call's
// callback, and reads no PATH and makes no directory.
func (p Publisher) verifier(ctx context.Context, paths localstate.Paths) (sigdoc.Verifier, error) {
	if p.Verifier != nil {
		return p.Verifier, nil
	}
	if signer.InProcess(ctx) {
		return sshsig.NewVerifierWithSecondCheck(ctx, signer.CallbackCheck(ctx))
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return nil, fmt.Errorf("following your published policy needs ssh-keygen to check its signatures: %w", err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		return nil, err
	}
	scratch := filepath.Join(paths.Owner, scratchDir)
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		return nil, err
	}
	return sshsig.NewOpenSSHVerifier(ctx, keygen, scratch)
}

// OpenVerifier is [Publisher.verifier] for a reader outside this package, such as `tlmaccess host push` reading a host's report
// under the key document that this device kept.
func (p Publisher) OpenVerifier(ctx context.Context, paths localstate.Paths) (sigdoc.Verifier, error) {
	return p.verifier(ctx, paths)
}

func (p Publisher) compileOverHead(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, followed policydoc.Parsed, move policyMove, seal bool) (out policy.Compiled, heads map[string]policy.Head, bases baseChains, stuck unfollowed, lines chainLines, reports appliedReports, err error) {
	out, err = p.compileFile(paths, func(servers []string) (policy.Sources, map[string]policy.Head, error) {
		src, err := p.nextSources(ctx, service, *s, read, followed, len(servers), move, seal)
		if err != nil {
			return policy.Sources{}, nil, err
		}
		heads, bases, stuck, lines, reports, err = p.chainHeads(ctx, paths, service, s, read, followed.Doc(), servers)
		return src, heads, err
	})
	return out, heads, bases, stuck, lines, reports, err
}

type overCompiled struct {
	out     policy.Compiled
	heads   map[string]policy.Head
	bases   baseChains
	stuck   unfollowed
	lines   chainLines
	reports appliedReports
	removes bool
	same    bool
	// device is the line that the owner reads before the change's difference from the head, for a publish whose approval names
	// more than that difference does. It is "" for any other.
	device string
}

// overHead is [Publisher.compileOverHead] with the server that no chain takes left out, held to the service's keys, the host
// delegations and the dropped hosts before [Publisher.compileNext] asks whether it changes anything.
func (p Publisher) overHead(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, followed policydoc.Parsed, move policyMove, seal bool) (overCompiled, error) {
	out, heads, bases, stuck, lines, reports, err := p.compileOverHead(ctx, paths, service, s, read, followed, move, seal)
	if err != nil {
		return overCompiled{}, err
	}
	return p.holdOver(paths, followed.Doc(), overCompiled{out: out, heads: heads, bases: bases, stuck: stuck, lines: lines, reports: reports})
}

// sealOverHead is [Publisher.overHead] for the publish that adds only this device's seal key, compiled from the head's own file
// so that nothing in policy.yaml or the staged changes reaches it. The result is held to [policy.Unchanged] against the head
// with the seal key, so a field that the sources fail to carry is refused before the owner's approval.
func (p Publisher) sealOverHead(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, followed policydoc.Parsed) (overCompiled, error) {
	head := followed.Doc()
	sealed := head
	sealed.ReadKeys = policy.WithOwnSealKey(sealed.ReadKeys, *s)
	src := policy.SealOnlySources(*s, head, followed.Hash(), p.Admin.Now(), p.Life)
	return p.overHeadAlone(ctx, paths, service, s, read, followed, src, sealed, "the seal key")
}

// deviceOverHead is [Publisher.overHead] for the publish that adds the device d's admin key and read key as 1 unit and nothing
// else, compiled from the head alone as [Publisher.sealOverHead] is.
func (p Publisher) deviceOverHead(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, followed policydoc.Parsed, d policy.Device) (overCompiled, error) {
	head := followed.Doc()
	src := policy.DeviceSources(*s, head, followed.Hash(), p.Admin.Now(), p.Life, d)
	r, err := p.overHeadAlone(ctx, paths, service, s, read, followed, src, d.AddedTo(head), "the device's keys")
	if err != nil {
		return overCompiled{}, err
	}
	if r.device, err = deviceWords(d); err != nil {
		return overCompiled{}, err
	}
	return r, nil
}

// overHeadAlone compiles a publish that makes 1 change to the head from src over the head's own file, so that nothing in
// policy.yaml or the staged changes reaches it. The result is held to [policy.Unchanged] against only before it is returned, so
// a field that src fails to carry is refused before the owner's approval.
func (p Publisher) overHeadAlone(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, followed policydoc.Parsed, src policy.Sources, only policydoc.Doc, change string) (overCompiled, error) {
	head := followed.Doc()
	r, err := p.overHeadFile(ctx, paths, service, s, read, head, head, src, change)
	if err != nil {
		return overCompiled{}, err
	}
	switch same, err := policy.Unchanged(only, r.out.Doc); {
	case err != nil:
		return overCompiled{}, err
	case !same:
		return overCompiled{}, fmt.Errorf("nothing was signed, because the policy with %[1]s would change more than %[1]s", change)
	}
	return r, nil
}

// overHeadFile compiles head from the fields of file joined with src, so that nothing in policy.yaml or the owner state's staged
// changes reaches it. The result is held to the rules of every later policy ([Publisher.holdOver]).
func (p Publisher) overHeadFile(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, head, file policydoc.Doc, src policy.Sources, change string) (overCompiled, error) {
	heads, bases, stuck, lines, reports, err := p.chainHeads(ctx, paths, service, s, read, head, hostNames(head))
	if err != nil {
		return overCompiled{}, fmt.Errorf("nothing was signed, because %w", err)
	}
	out, err := policy.CompileHead(file, src, heads)
	if err != nil {
		return overCompiled{}, fmt.Errorf("nothing was signed, because your published policy could not be made again with %s: %w", change, err)
	}
	return p.holdOver(paths, head, overCompiled{out: out, heads: heads, bases: bases, stuck: stuck, lines: lines, reports: reports})
}

// holdOver holds r, a compile of the next policy over head, to the rules that come before [Publisher.compileOver] asks
// whether it changes anything, and fills what they find in r.
func (p Publisher) holdOver(paths localstate.Paths, head policydoc.Doc, r overCompiled) (overCompiled, error) {
	// A server with no head to follow was compiled as a first document, which no chain takes.
	r.out.Grants = slices.DeleteFunc(r.out.Grants, func(g policy.HostGrants) bool { _, unfollowable := r.stuck[g.Server]; return unfollowable })
	doc := r.out.Doc
	if n := doc.Hosts.Len(); n > 0 && (doc.NarrowingKey == "" || doc.SyncKeys.Len() == 0) && !p.noService() {
		return overCompiled{}, fmt.Errorf("nothing was signed, because the file names %d servers, and the coordination service gave no narrowing or sync key for them", n)
	}
	if err := p.checkHostDelegations(paths, head, doc); err != nil {
		return overCompiled{}, fmt.Errorf("nothing was signed, because %w", err)
	}
	var err error
	if r.removes, err = p.checkDropped(head, doc); err != nil {
		return overCompiled{}, err
	}
	if r.same, err = policy.Unchanged(head, doc); err != nil {
		return overCompiled{}, err
	}
	return r, nil
}

// compileNext refuses a delegation that a host holds and that this device can't vouch for ([Publisher.checkHostDelegations]) before it asks whether the file changes
// anything, so that a republish of the head is held as well. It signs nothing and opens no admin key.
func (p Publisher) compileNext(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, followed policydoc.Parsed, expired bool, vet func(compiled) error, move policyMove, add *policy.Device, gain bool, hosted *hostedDefault) (compiled, error) {
	var r overCompiled
	var err error
	// A publish that moves the CA or adds a device has its own change, and the hosted CA is bound only for the head's plain one.
	// An account with no service has no hosted CA, and its agents sign their own logins.
	var hostedMove *CAMove
	var declined *hostedDeclined
	if hosted != nil && move == nil && add == nil && !service.Local() {
		var bindErr error
		if hostedMove, declined, bindErr = p.hostedMoveOf(ctx, paths, service, *s, followed, *hosted); bindErr != nil {
			return compiled{}, bindErr
		}
		if hostedMove != nil {
			move = hostedMove
		}
	}
	if add != nil {
		r, err = p.deviceOverHead(ctx, paths, service, s, read, followed, *add)
	} else {
		r, err = p.overHead(ctx, paths, service, s, read, followed, move, false)
	}
	if declined != nil {
		err = p.tellDeclined(*declined, err)
	}
	if err == nil && hostedMove != nil {
		err = p.holdHostedCA(followed.Doc(), r.out.Doc, *hostedMove)
	}
	if err == nil && gain && r.same && p.gainSealKey(ctx, paths, s, followed.Doc()) {
		quiet := p
		quiet.Admin.Out = io.Discard
		r, err = quiet.overHead(ctx, paths, service, s, read, followed, move, true)
	}
	if err != nil {
		return compiled{}, err
	}
	return p.compileOver(ctx, paths, service, s, read, followed, expired, r, vet)
}

// compileOver is the rest of [Publisher.compileNext] over r. The app form calls it with the result that it classified, so that
// what it signs is what it found staged.
func (p Publisher) compileOver(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, followed policydoc.Parsed, expired bool, r overCompiled, vet func(compiled) error) (compiled, error) {
	head := followed.Doc()
	out, heads, bases, stuck, lines, removes, same := r.out, r.heads, r.bases, r.stuck, r.lines, r.removes, r.same
	doc := out.Doc
	if same && !p.Republish {
		if err := p.refuseLagging(head, heads, stuck, lines); err != nil {
			return compiled{}, err
		}
	}
	switch {
	case same && !p.Republish && expired:
		say(p.Admin.Out, "Your policy file matches the published policy, which expired at %s. %s\n", expiryOf(head), republishAdvice)
		return compiled{}, errNothing
	case same && !p.Republish:
		say(p.Admin.Out, "Nothing to publish: your policy file matches the published policy.\n")
		return compiled{}, errNothing
	}
	// An unchanged file has ended above, where refuseLagging names each reverted server itself, so the owner reads
	// each line once and only of a publish that sends documents.
	for _, server := range slices.Sorted(maps.Keys(lines)) {
		say(p.Admin.Out, "%s\n", lines[server])
	}
	if err := p.checkAllKeys(head, doc); err != nil {
		return compiled{}, fmt.Errorf("nothing was signed, because %w", err)
	}
	// Err, because every --json form discards Out or holds its document there, and a terminal shows both.
	if err := checkServerAccounts(p.Admin.Err, head, r); err != nil {
		return compiled{}, err
	}
	diff, err := policy.Diff(head, doc)
	if err != nil {
		return compiled{}, fmt.Errorf("nothing was signed, because %w", err)
	}
	keyList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(out.Raw)))
	if err != nil {
		return compiled{}, err
	}
	c := compiled{policy: out.Raw, keyList: keyList, doc: doc, grants: out.Grants, bases: bases, stuck: stuck}
	if err := vet(c); err != nil {
		return compiled{}, err
	}
	c, capNote := p.holdToCap(head, c)
	if c.carry, err = p.carryOf(ctx, paths, service, s, read, followed, c); err != nil {
		return compiled{}, err
	}
	if c.carry != nil && c.carry.withoutGrants {
		capNote = grantsNotKeptBeside
	}
	carried, err := c.carry.text(head)
	if err != nil {
		return compiled{}, err
	}
	need := changes.Need(head, doc, len(c.grants))
	danger, err := p.forcedRemovalDanger(ctx, paths, service, s, read, followed, removes)
	if err != nil {
		return compiled{}, fmt.Errorf("nothing was signed, because %w", err)
	}
	c.ask, err = p.confirm(nameLater, s.HelperSignsAlone(), func(w io.Writer) error {
		showChange(w, head, doc, diff, same, need, carried.lead, r.device)
		for _, warning := range policy.PlainShellWarnings(head, doc) {
			say(w, "%s\n", warning)
		}
		if capNote != "" {
			say(w, "%s\n", capNote)
		}
		if danger != "" {
			say(w, "%s\n", danger)
		}
		if c.carry == nil {
			return nil
		}
		for _, line := range carried.tail() {
			say(w, "%s\n", line)
		}
		if err := p.carryChoice(c.carry, head); err != nil {
			return err
		}
		return p.showAnswer(w, head, c.carry)
	})
	if err != nil || c.carry == nil {
		return c, err
	}
	// The answer can keep fewer records than the note before the question was decided for, and those may fit beside the
	// grants documents after all.
	c.records = c.carry.pairs
	_, withoutGrants := p.carryFits(c, c.records)
	c.overCap = c.overCap || withoutGrants
	return c, nil
}

// ErrDropsHost is a policy that lacks a host of the head that has not confirmed a rollback, which no publish signs except
// the removal of that host. The coordination service forgets a dropped host, and a host still under tlmaccess's sshd would keep
// its last access with nothing to revoke it.
var ErrDropsHost = errors.New("publish: nothing was signed, because the policy drops a host that has not confirmed a rollback")

// checkDropped refuses a doc that lacks a host of head other than the one that p.removing names, and reports whether doc
// drops p.removing. A saved pair is not held to it again, because the check passed when the pair was signed.
func (p Publisher) checkDropped(head, doc policydoc.Doc) (removes bool, err error) {
	var strays []string
	for _, name := range hostNames(head) {
		if _, kept := doc.Hosts.Get(name); kept {
			continue
		}
		if name == p.removing {
			removes = true
			continue
		}
		strays = append(strays, name)
	}
	if len(strays) == 0 {
		return removes, nil
	}
	cmds := make([]string, len(strays))
	for i, name := range strays {
		cmds[i] = "tlmaccess host remove " + name
	}
	return false, fmt.Errorf("%w: %s. Run %s", ErrDropsHost, strings.Join(strays, ", "), strings.Join(cmds, " and "))
}

// checkAllKeys refuses a compiled policy whose threshold needs every one of its admin keys, unless the head has the same
// threshold and number of keys, and then it warns. Refusing that would block every publish of such an owner, a removal among
// them.
func (p Publisher) checkAllKeys(head, doc policydoc.Doc) error {
	err := keys.CheckAllKeys(int(doc.AdminThreshold), doc.AdminKeys.Len()) //nolint:gosec // G115: the threshold is at most 15
	if err != nil && doc.AdminThreshold == head.AdminThreshold && doc.AdminKeys.Len() == head.AdminKeys.Len() {
		say(p.Admin.Out, "Warning: %v.\n", err)
		return nil
	}
	return err
}

// nextSources is the 1 owner of when the service's keys are taken, so that a saved pair is held to what a new one would be
// made from. move is the 1 place that puts the CA or console fields of a document anywhere but the head's own
// ([CAMove.setOn], [ConsoleMove.setOn]).
func (p Publisher) nextSources(ctx context.Context, service *svc.Service, s keys.State, read coordinator.Signer, head policydoc.Parsed, servers int, move policyMove, seal bool) (policy.Sources, error) {
	src := policy.NextSources(s, head.Doc(), head.Hash(), p.Admin.Now(), p.Life)
	if seal {
		src.ReadKeys = policy.WithOwnSealKey(src.ReadKeys, s)
	}
	if move != nil {
		if err := move.setOn(&src); err != nil {
			return policy.Sources{}, err
		}
	}
	dropRemovedCAHost(&src, p.removing)
	if servers == 0 {
		return src, nil
	}
	offered, err := coordinator.GetCoordinatorKeys(ctx, service, s.Tenant, read)
	if err != nil {
		return policy.Sources{}, fmt.Errorf("the policy names servers, which carry the coordination service's keys, and they could not be fetched: %w", err)
	}
	src.NarrowingKey, src.SyncKeys = offered.GetNarrowingKey(), policydoc.NewList(offered.GetSyncKeys()...)
	return src, nil
}

// dropRemovedCAHost takes the CA host out of src when it names removed and keeps the routine CA, because a relay key on a
// machine that the policy no longer lists must lose its standing at CAService.
func dropRemovedCAHost(src *policy.Sources, removed string) {
	if removed != "" && src.CAHost.Name == removed {
		src.CAHost = policydoc.CAHost{}
	}
}

// removedCAHost is the host that saved takes out when head names it as its CA's, so that the check of a saved pair holds it
// to the sources that made it. It is "" for any other pair.
func removedCAHost(head, saved policydoc.Doc) string {
	name := head.CAHost.Name
	if name == "" {
		return ""
	}
	if _, kept := saved.Hosts.Get(name); kept {
		return ""
	}
	return name
}

// showChange marks and then counts what widens access, so that a mark that scrolled away is still told. When need is more than
// the 1 key that this device signs with, the owner is told first that the change is kept until the others sign it. headlines
// ([carryText.lead]) come before every other line, because each is access that a key's revocation held back.
func showChange(w io.Writer, head, next policydoc.Doc, diff []policy.Change, same bool, need int, headlines []string, device string) {
	for _, line := range headlines {
		say(w, "%s\n", line)
	}
	if device != "" {
		say(w, "%s\n", device)
	}
	say(w, "This policy expires %s.\n", time.Unix(next.Expires, 0).UTC().Format(time.RFC3339))
	if need > 1 {
		say(w, "This change needs %d of your admin keys, and this device signs 1 now, so it is kept on this device and nothing is sent until the others have signed it.\n", need)
	}
	switch {
	case len(diff) == 0 && same:
		say(w, "It changes nothing in the policy, and gives it a new expiry.\n")
		return
	case len(diff) == 0:
		say(w, "It changes only the order of entries, which grants nothing new.\n")
		return
	}
	widening := 0
	for _, c := range diff {
		say(w, "%s\n", c)
		if c.Widens {
			widening++
		}
	}
	say(w, "%d of the policy's changes widen access.\n", widening)
}
