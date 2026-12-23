package publish

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/kept"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/client/ownerchange"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// StatusAsk is what `tlmaccess status` asks of an owner device: the servers to show, or every server of the head when it names
// none. StopAtLapse ends the call at a lapsed head before any server's report is read, and with Kept a kept pair that can't be
// read fails the call.
type StatusAsk struct {
	Hosts       []string
	StopAtLapse bool
	Kept        bool
	Checklist   bool
	Retired     bool
}

const noPolicyYet = "No policy is published yet, so there is no server to show."

const (
	unknownFact   = "unknown"
	neverReported = "never"
	noPin         = "no pin on this device"
)

// Status is what `tlmaccess status` shows an owner. Info needs no look; Expired, "" for a head that has not lapsed, and Notes come
// before the servers, Expired first, and each needs a look. Servers has 1 line for each server that was asked for, in the order of
// their names.
type Status struct {
	Info            []string
	Expired         string
	Notes           []string
	Servers         []ServerLine
	At              time.Time
	Account         keys.Account
	Head            *Head
	Unlearned       *Unlearned
	Kept            *KeptChange
	Removing        *Removing
	Restore         []RestoreItem
	Retired         []RetiredDir
	SignIns         []SignIn
	SignInsUnlisted string
	SignIn          *SignInList
	Console         string
	SignOuts        []SignOut
	SignOutsListed  bool
	RoutineCA       *RoutineCA
}

// consoleOf is the console's origin that the account names: the console_url of head, a lapsed one included, or while the
// device holds no head, the console that the account token named at sign-up. It is never read from the coordination service,
// so status makes no call for it.
func consoleOf(s keys.State, head *policydoc.Doc) string {
	if head != nil {
		return head.Services.ConsoleURL
	}
	return s.ConsoleURL
}

// SignIn is 1 ACTIVITY_KIND_SESSION_STARTED row of the activity log. A row whose detail this device can't read is still
// listed, with its time and session, because it is still a sign-in that opened a console session.
type SignIn struct {
	At        time.Time
	SessionID string
	Readable  bool
	ownerchange.SignIn
}

// errBadSessionID is a sign-in row whose subject is not a session's public ID, which is 32 lower-case hex digits.
var errBadSessionID = errors.New("a sign-in row names a session whose ID is not 32 lower-case hex digits")

// signInsOf returns the sign-ins that s lists for tenant, newest first, and the [Status.SignInsUnlisted] sentence when the
// call fails or a row's session ID breaks its grammar, which refuses the whole page. Every sign-in row is listed whether or
// not its detail can be read.
func signInsOf(ctx context.Context, s *svc.Service, tenant string, read coordinator.Signer) ([]SignIn, string) {
	page, err := coordinator.ListActivity(ctx, s, tenant, read, ownerv1.ActivityKind_ACTIVITY_KIND_SESSION_STARTED)
	if err != nil {
		return nil, "The coordination service didn't list the sign-ins: " + quoteCause(err)
	}
	out := []SignIn{}
	for _, e := range page.GetEvents() {
		if e.GetKind() != ownerv1.ActivityKind_ACTIVITY_KIND_SESSION_STARTED {
			continue
		}
		if !names.ValidHex16(e.GetSubject()) {
			return nil, "The coordination service didn't list the sign-ins: " + errBadSessionID.Error()
		}
		in, ok := ownerchange.SignInOf(e.GetDetail())
		out = append(out, SignIn{At: time.Unix(int64(e.GetAt()), 0).UTC(), SessionID: e.GetSubject(), Readable: ok, SignIn: in}) //nolint:gosec // G115: the wire client holds at to 2^53-1
	}
	return out, ""
}

// RetiredDir is a state directory that a recovery with --fresh-state retired on this device: its absolute path, the time of
// the swap in its name, and whether `tlmaccess state remove-retired` would remove it now.
type RetiredDir struct {
	Dir       string
	Since     time.Time
	Removable bool
}

// retiredOf reads files alone and makes no call. A directory that the test refuses is not removable whatever the reason, because
// status only shows it, and the command that removes it says why.
func retiredOf(owner string, acct keys.Account, head policydoc.Doc) ([]RetiredDir, error) {
	dirs, err := localstate.RetiredDirs(owner)
	if err != nil {
		return nil, err
	}
	out := make([]RetiredDir, 0, len(dirs))
	for _, dir := range dirs {
		since, _ := localstate.RetiredSince(owner, dir)
		out = append(out, RetiredDir{Dir: dir, Since: since, Removable: retiredRemovable(dir, acct, head)})
	}
	return out, nil
}

// retiredRemovable tests `removable` of the retired state directory dir, opened as `tlmaccess state remove-retired` opens it
// ([localstate.OpenPrivateRoot]), so a dir that the command refuses as a link or as reachable by others is not removable.
func retiredRemovable(dir string, acct keys.Account, head policydoc.Doc) bool {
	root, err := localstate.OpenPrivateRoot(dir)
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	_, err = keys.CheckRetiredRemovable(root, dir, acct, head)
	return err == nil
}

// Removing is the removal that `tlmaccess key revoke` started on this device: the label of the lost device and the labels of the
// devices that the owner keeps.
type Removing struct {
	Label string
	Keep  []string
}

// removingOf is the [Removing] of the record in s, and nil when s holds none. It is the 1 test of whether s holds a removal's
// record.
func removingOf(s keys.State) *Removing {
	if s.Removal == nil {
		return nil
	}
	return &Removing{Label: s.Removal.Label, Keep: slices.Clone(s.Removal.Keep)}
}

// Clean reports whether nothing in s needs a look, which is the only status that exits 0.
func (s Status) Clean() bool {
	return s.Expired == "" && len(s.Notes) == 0 && !slices.ContainsFunc(s.Servers, func(l ServerLine) bool { return len(l.Look) > 0 })
}

// ServerLine is what status knows of 1 server; each fact is [unknownFact] where it could not be learned. A line is clean only
// when Look is empty, and Info, such as the residual of its platform, never makes it need a look.
type ServerLine struct {
	Name     string
	Applied  string
	Expected string
	Reported string
	Pin      string
	Look     []string
	Info     []string

	Listed          bool
	State           State
	Tags            []string
	HostKey         string
	PinKind         hosts.Pin
	ExpectedVersion *uint64
	Report          *ReportFact
	LookFindings    []enrol.Finding
	InfoFindings    []enrol.Finding
	CAReady         bool
}

// statusHosts is the servers of ask, each held to the host grammar before anything is read, sorted and with no repeat. A name
// that is none, or that an option parser would read as a flag, is a [UsageError].
func statusHosts(asked []string) ([]string, error) {
	for _, h := range asked {
		if !names.ValidLowerHost(h) {
			return nil, &UsageError{fmt.Errorf("%s is not a host name in lower case", canon.Quote([]byte(h)))}
		}
	}
	return slices.Compact(slices.Sorted(slices.Values(asked))), nil
}

type statusRead struct {
	followed  ReadFollow
	service   *svc.Service
	tenant    string
	read      coordinator.Signer
	verifier  sigdoc.Verifier
	head      policydoc.Doc
	servers   []string
	reader    servedReader
	served    map[string]servedHead
	stuck     unfollowed
	store     hosts.Hosts
	keyDocs   map[string]*hosts.KeptKeyDoc
	headHash  string
	expired   string
	records   *recordsCheck // the records digest check, which [Publisher.Status] sets before the reports
	parsed    policydoc.Parsed
	anchor    policydoc.Anchor
	dismissed []keys.Dismissal
	walked    *keys.RemovalWalk
}

// Status reads what each server of the head applied, from the host's own signed report. Each HOST is checked before any read, every service call runs with no lock held on a
// snapshot of the state, and results are written only if no stored file moved since. Expected comes from the head alone, so a withheld document or old report never reads clean.
func (p Publisher) Status(ctx context.Context, ask StatusAsk) (Status, error) {
	asked, err := statusHosts(ask.Hosts)
	if err != nil {
		return Status{}, err
	}
	now := p.Admin.Now()
	st := Status{At: now}
	var local statusLocal
	snap, err := p.Admin.TakeSnapshot(ctx, func(paths localstate.Paths, s keys.State) (err error) {
		local, err = p.readStatusLocal(ctx, paths, s, ask, &st)
		return err
	})
	if err != nil {
		return Status{}, err
	}
	if local.noHead {
		if err := snap.Keep(ctx, func() error { return p.statusFirst(ctx, snap.Paths, snap.State, local, &st) }); err != nil {
			return Status{}, err
		}
		return st, nil
	}
	f, err := p.followForStatus(ctx, snap.Paths, &snap.State, local, asked, ask.Checklist)
	if err != nil {
		return Status{}, err
	}
	st.Notes, st.Expired, st.Console = local.notes, f.expired, consoleOf(snap.State, &f.head)
	if note := expiringNote(f.head, now); note != "" && f.expired == "" {
		st.Notes = append(st.Notes, note)
	}
	if ask.StopAtLapse && f.expired != "" {
		return st, p.keepStatus(ctx, snap, f, nil, nil)
	}
	if st.Head, err = newHead(f.head, f.headHash); err != nil {
		return Status{}, err
	}
	ca := routineCAOf(f.head)
	st.RoutineCA = &ca
	f.records = newRecordsCheck(local.kept, f.verifier, f.service, f.tenant, f.head, f.read, p.listCap(), now, p.Admin.Now, keyDocsOf(f.store, f.keyDocs))
	f.records.queue, f.records.changed = local.queue, local.queued
	// Sign-ins are the Console's, and an account with no service has none.
	if !f.service.Local() {
		st.SignIns, st.SignInsUnlisted = signInsOf(ctx, f.service, f.tenant, f.read)
		st.SignIn = signInListOf(ctx, f.service, f.tenant, f.read, f.head)
		st.SignOuts, st.SignOutsListed = signOutsOf(ctx, f.service, f.tenant, f.read)
	}
	var keeps []keyDocKeep
	reads := make([]hostRead, 0, len(f.servers))
	for _, name := range f.servers {
		read := f.readHost(ctx, name, now)
		reads = append(reads, read)
		if read.keep != nil {
			keeps = append(keeps, *read.keep)
		}
	}
	f.records.spendFirst()
	for _, read := range reads {
		line := f.finish(ctx, read)
		line.CAReady = read.reported && p.hostCAWouldTake(snap.Paths, f.head, line.Name, read.report)
		st.Servers = append(st.Servers, line)
	}
	var checked *checklistKeep
	if ask.Checklist && f.expired == "" {
		if checked, err = p.checklist(ctx, f, &st); err != nil {
			return Status{}, err
		}
	}
	if ask.Retired && f.expired == "" {
		if st.Retired, err = retiredOf(snap.Paths.Owner, st.Account, f.head); err != nil {
			return Status{}, err
		}
	}
	if err := p.keepStatus(ctx, snap, f, keeps, checked); err != nil {
		return Status{}, err
	}
	f.records.unkept(st.Servers)
	return st, nil
}

// statusLocal holds the kept set as nil when it can't be read ([kept.Load]), so that no host's check of its records runs and
// nothing is written over it.
type statusLocal struct {
	noHead  bool
	service *svc.Service
	read    coordinator.Signer
	notes   []string
	store   hosts.Hosts
	kept    *kept.Set
	queue   keepQueue
	queued  bool
}

// readStatusLocal is step 2 of [Publisher.Status], under the snapshot's hold: it fills what st takes from the state alone and
// asks the network nothing.
func (p Publisher) readStatusLocal(ctx context.Context, paths localstate.Paths, s keys.State, ask StatusAsk, st *Status) (statusLocal, error) {
	var err error
	if ask.Kept {
		if st.Kept, err = keptChange(ctx, paths); err != nil {
			return statusLocal{}, err
		}
	}
	later, err := laterState(s)
	if err != nil {
		return statusLocal{}, err
	}
	if st.Account, err = keys.StoredAccount(s.Tenant, s.CoordinatorURL, s.CoordinatorPin); err != nil {
		return statusLocal{}, err
	}
	st.Removing = removingOf(s)
	local := statusLocal{noHead: !later}
	if local.noHead {
		st.Console = consoleOf(s, nil)
	}
	if local.service, err = s.Service(); err != nil {
		return statusLocal{}, err
	}
	readKey, err := p.Admin.OpenReadKey(ctx, paths.Owner, s)
	if err != nil {
		return statusLocal{}, err
	}
	local.read = readKey.Read
	if local.noHead {
		return local, nil
	}
	switch waits, err := localstate.PendingPublishExists(paths.Owner); {
	case err != nil:
		return statusLocal{}, err
	case waits:
		local.notes = append(local.notes, fmt.Sprintf("A policy that this device signed waits in %s. Run tlmaccess publish.", filepath.Join(paths.Owner, localstate.PendingPublishFile)))
	}
	if local.service.Local() && s.Head != nil {
		note, err := backupNote(paths.Owner, s.Head.Version)
		if err != nil {
			return statusLocal{}, err
		}
		if note != "" {
			local.notes = append(local.notes, note)
		}
	}
	if local.store, err = hosts.Load(paths.Owner); err != nil {
		return statusLocal{}, err
	}
	if set, err := kept.Load(paths.Owner); err == nil {
		local.kept = set
		local.queue, local.queued = p.queuedForStatus(paths.Owner, s.Tenant, set)
	}
	return local, nil
}

// followForStatus runs with no lock held, on the snapshot's copy s of a state that has a published policy, which the follow
// and the floors change. A server of asked that the head does not name is shown and not read.
func (p Publisher) followForStatus(ctx context.Context, paths localstate.Paths, s *keys.State, local statusLocal, asked []string, checklist bool) (statusRead, error) {
	followed, err := p.followToRead(ctx, paths, local.service, s, local.read)
	if err != nil {
		return statusRead{}, err
	}
	head := followed.head.Doc()
	var lapsed string
	if followed.expired {
		lapsed = fmt.Sprintf("The policy expired at %s. %s", expiryOf(head), republishAdvice)
	}
	f := statusRead{
		service: local.service, tenant: s.Tenant, read: local.read, head: head, servers: asked, headHash: followed.head.Hash(),
		expired: lapsed, followed: followed, store: local.store, keyDocs: s.HostKeyDocs,
	}
	if len(asked) == 0 {
		f.servers = slices.Sorted(slices.Values(hostNames(head)))
	}
	named := slices.DeleteFunc(slices.Clone(f.servers), func(name string) bool { _, ok := head.Hosts.Get(name); return !ok })
	f.verifier, f.reader = followed.v, servedReaderOver(followed.v, local.service, s, local.read, head)
	if f.served, f.stuck, _, err = readServedHeads(ctx, local.service, s, local.read, f.reader, named); err != nil {
		return statusRead{}, err
	}
	if checklist {
		f.parsed, f.dismissed, f.walked, f.anchor = followed.head, slices.Clone(s.Dismissed), s.RemovalWalk, followed.record.Anchor
	}
	return f, nil
}

// keepStatus writes the follow, the floors of f and what [Publisher.keepAfterReads] keeps, under the snapshot's second hold. A
// state that moved keeps nothing and is no error, and neither is another command's lock, which 1 line on stderr names.
func (p Publisher) keepStatus(ctx context.Context, snap *keys.Snapshot, f statusRead, keeps []keyDocKeep, checked *checklistKeep) error {
	err := snap.Keep(ctx, func() error {
		if err := p.KeepRead(ctx, snap.Paths, &snap.State, f.followed); err != nil {
			return err
		}
		return p.keepAfterReads(snap.Paths, &snap.State, f, keeps, checked)
	})
	switch {
	case keys.SayDropped(p.Admin.Err, "status", notKept(keeps, checked), err):
	case err != nil:
		return fmt.Errorf("the servers were read, and %s could not be kept: %w", notKept(keeps, checked), err)
	}
	return nil
}

// expectation is the document that the head says a server runs. hash is empty when there is none, and look says why.
type expectation struct {
	version uint64
	hash    string
	look    string
}

// expectation is what the service serves for name, read as [Publisher.refuseLagging] reads it, so status adds no rule of its
// own.
func (f statusRead) expectation(name string) expectation {
	served, ok := f.served[name]
	switch {
	case f.stuck[name] != "":
		return expectation{look: f.stuck[name]}
	case !ok:
		return expectation{look: fmt.Sprintf(noDocumentBehind, name)}
	case signer.CheckBundleTie(f.head, served.head.Grants) != nil:
		return expectation{look: fmt.Sprintf(removalBehind, name)}
	}
	return expectation{version: served.head.Grants.Version, hash: served.head.Hash}
}

type hostRead struct {
	line     ServerLine
	keep     *keyDocKeep
	reported bool
	report   hostreport.AppliedReport
	read     enrol.KeyDocRead
	fresh    error
	want     expectation
	pin      hosts.Pin
	withheld []enrol.Finding
}

// readHost runs with no lock held. A fresh report that verified has its mark noted ([recordsCheck.before]), so that the kept
// set is pruned by every such mark before the run takes in any list.
func (f statusRead) readHost(ctx context.Context, name string, now time.Time) hostRead {
	record, recorded := f.store[name]
	kept := record.KeyDoc
	if !recorded {
		kept = f.keyDocs[name]
	}
	r := hostRead{line: ServerLine{
		Name: name, Applied: unknownFact, Expected: unknownFact, Reported: unknownFact, Pin: pinText(record.Pin),
		Tags: []string{}, HostKey: fingerprintOf(record.Key), PinKind: record.Pin,
	}, pin: record.Pin}
	line := &r.line
	host, named := f.head.Hosts.Get(name)
	if !named {
		line.Look = []string{fmt.Sprintf("not a server of the policy (version %d)", f.head.Version)}
		return r
	}
	line.Listed, line.Tags = true, tagsOf(host)
	r.want = f.expectation(name)
	if r.want.hash != "" {
		line.Expected, line.ExpectedVersion = strconv.FormatUint(r.want.version, 10), &r.want.version
	} else {
		line.look(StateWaiting, r.want.look)
	}
	r.read = enrol.KeyDocRead{Service: f.service, Tenant: f.tenant, Host: name, Read: f.read, Verifier: f.verifier, Head: f.head, Kept: kept, Now: now}
	report, doc, err := enrol.ReadReport(ctx, r.read)
	if err != nil {
		if errors.Is(err, enrol.ErrNoKeyDoc) || errors.Is(err, enrol.ErrNoReport) {
			line.Reported = neverReported
		}
		line.look(unreadLook(err))
		f.records.missed(name)
		return r
	}
	r.reported, r.report = true, report
	r.keep = f.keepOf(name, recorded, kept, doc)
	f.records.readKeyDoc(name, doc)
	at := time.Unix(int64(report.TS), 0).UTC() //nolint:gosec // G115: the decoder holds ts to 2^53-1
	line.Applied, line.Reported = appliedText(report), ago(now.Sub(at))
	line.Report = &ReportFact{At: at}
	if report.Hash != "" {
		line.Report.Applied = &report.Version
	}
	r.fresh = enrol.Fresh(report, now)
	// With no service a server reports only to the push that reads its answer, so its newest report is the last push's, which
	// no service could replay, and its age says when that push was and not that the server stopped.
	if errors.Is(r.fresh, enrol.ErrStale) && f.service.Local() {
		r.fresh = nil
	}
	switch {
	case errors.Is(r.fresh, enrol.ErrStale):
		line.look(StateStale, "not reporting since "+at.Format(time.RFC3339))
	case r.fresh != nil:
		line.look(StateClockAhead, "its clock is ahead: its newest report is dated "+at.Format(time.RFC3339))
	}
	// A stale report may be one that the service replays, so what it runs is not compared with what the owner removed.
	if served, ok := f.served[name]; ok && !errors.Is(r.fresh, enrol.ErrStale) {
		r.withheld = f.reader.withheld(ctx, name, served, report)
	}
	if r.fresh == nil {
		f.records.before(name, doc, report)
	}
	return r
}

// finish must run once every server's report was read and the kept set pruned by their marks. It checks the server's records
// for a fresh report ([recordsCheck.judge]) and gives the line.
func (f statusRead) finish(ctx context.Context, r hostRead) ServerLine {
	if !r.reported {
		return r.line
	}
	withheld, notes := r.withheld, []enrol.Finding(nil)
	if r.fresh == nil {
		looks, info := f.records.judge(ctx, f, r.line.Name, r.read, r.report)
		withheld, notes = append(withheld, looks...), info
	} else {
		f.records.missed(r.line.Name)
	}
	line := r.line.withReport(r.report, r.want, r.pin, withheld, notes)
	if line.State == "" {
		line.State = StateCurrent
	}
	return line
}

type keyDocKeep struct {
	name     string
	doc      *hosts.KeptKeyDoc
	recorded bool
}

// keepOf returns nil when there is nothing to keep, as for a `host add` record whose upload keeps the document. Any other doc
// is kept under the version of the head that verified it, which [keepsUnderReads] holds to the head at the save.
func (f statusRead) keepOf(name string, recorded bool, kept, doc *hosts.KeptKeyDoc) *keyDocKeep {
	if (recorded && kept == nil) || doc == kept {
		return nil
	}
	return &keyDocKeep{name: name, doc: doc, recorded: recorded}
}

// keepAfterReads pins no host, even one whose grants document carries a certificate: a pin is a plain known_hosts line that
// nothing drops, so a certificate that a stolen admin key signed before its revoke would outlive the revoke as a pin.
func (p Publisher) keepAfterReads(paths localstate.Paths, s *keys.State, f statusRead, keeps []keyDocKeep, checked *checklistKeep) error {
	docsKept, guardErr := keepsUnderReads(paths, *s, f.headHash)
	if err := f.records.keep(paths.Owner, f.head, guardErr == nil && docsKept); err != nil {
		say(p.Admin.Err, "this device could not keep what tlmaccess status found of the records that it checks each server by, so those servers can't be checked this time: %v\n", err)
		f.records.keepFailed = true
	} else {
		p.dropQueued(paths.Owner, f.records.keptQueue())
	}
	changed := checked != nil && checked.apply(s)
	kept, err := keepGuarded(paths, s, f, keeps)
	if err != nil {
		return err
	}
	if !changed && !kept {
		return nil
	}
	return keys.Saved(p.Admin.Err, keys.Save(paths.Owner, *s))
}

// notKept is the words for what was to be kept of keeps and checked, for a line that says it was not. It is "what this status
// read" when neither was to be kept, so the words are never empty.
func notKept(keeps []keyDocKeep, checked *checklistKeep) string {
	var what []string
	if len(keeps) > 0 {
		what = append(what, "the host key documents that verified")
	}
	if checked != nil {
		what = append(what, checked.what...)
	}
	if len(what) == 0 {
		return "what this status read"
	}
	return joinAnd(what)
}

// keepGuarded keeps each document of keeps in s and reports whether s changed, for the caller to save. It changes nothing when
// the guard says no.
func keepGuarded(paths localstate.Paths, s *keys.State, f statusRead, keeps []keyDocKeep) (changed bool, err error) {
	if keep, err := keepsUnderReads(paths, *s, f.headHash); err != nil || !keep {
		return false, err
	}
	unrecorded, err := keepInRecords(paths, keeps)
	if err != nil {
		return false, err
	}
	for _, k := range unrecorded {
		if newerKeyDoc(s.HostKeyDocs[k.name], k.doc) {
			s.KeepHostKeyDoc(k.name, k.doc)
			changed = true
		}
	}
	return changed, nil
}

// keepsUnderReads reports whether status may keep documents: the owner mode is done, s records no recovery's lost keys, no keys
// that `key revoke` marked and no removal that it started, and s holds the head whose hash is headHash. Otherwise the head may
// still list a key that the owner is dropping, so a document kept then could be a thief's.
func keepsUnderReads(paths localstate.Paths, s keys.State, headHash string) (bool, error) {
	stored, err := machine.Read(paths.Mode)
	if err != nil {
		return false, err
	}
	dropping := len(s.RecoveryLost) != 0 || len(s.Removing) != 0 || removingOf(s) != nil
	return stored[machine.Owner] == machine.Done && !dropping && s.Head != nil && s.Head.Hash == headHash, nil
}

// keepInRecords puts each document of keeps whose host hosts.json holds a record of in that record, and returns the
// keeps of the hosts that had no record at the read either. A host whose record another command dropped since stays
// dropped.
func keepInRecords(paths localstate.Paths, keeps []keyDocKeep) (unrecorded []keyDocKeep, err error) {
	if len(keeps) == 0 {
		return nil, nil
	}
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return nil, err
	}
	changed := false
	for _, k := range keeps {
		record, held := store[k.name]
		if !held {
			if !k.recorded {
				unrecorded = append(unrecorded, k)
			}
			continue
		}
		if next, took := KeepInRecord(store, k.name, record, k.doc); took {
			store[k.name], changed = next, true
		}
	}
	if changed {
		if err := hosts.Save(paths.Owner, store); err != nil {
			return nil, err
		}
	}
	return unrecorded, nil
}

// newerKeyDoc is the 1 owner of the floor comparison, so that a host key document's floor never falls.
func newerKeyDoc(kept, next *hosts.KeptKeyDoc) bool { return kept == nil || next.Floor > kept.Floor }

func (l ServerLine) withReport(report hostreport.AppliedReport, want expectation, pin hosts.Pin, withheld, notes []enrol.Finding) ServerLine {
	looks, info := enrol.FindingSet(report)
	looks, info = append(looks, withheld...), append(info, notes...)
	for _, f := range looks {
		l.Look = append(l.Look, f.Line())
	}
	for _, f := range info {
		l.inform(f)
	}
	l.LookFindings = looks
	if len(looks) > 0 {
		l.holds(StateNeedsLook)
	}
	if want.hash == "" {
		return l
	}
	switch verdict, doubt := enrol.Judge(report, want.hash, pin); {
	case verdict == enrol.NotConfirmed:
		l.look(StateUnconfirmed, doubt)
	case verdict == enrol.Applied:
	case report.Hash == "":
		l.look(StateBehind, fmt.Sprintf("has applied no access rules, and version %d is expected", want.version))
	case report.Version < want.version:
		l.look(StateBehind, fmt.Sprintf("applied version %d, which is below the expected version %d", report.Version, want.version))
	case report.Version > want.version:
		l.look(StateAhead, fmt.Sprintf("runs version %d, which is above the version %d that the service serves, so the service serves an older document than the host runs", report.Version, want.version))
	default:
		l.look(StateOtherDocument, fmt.Sprintf("runs another document at version %d than the one that is expected", want.version))
	}
	return l
}

// inform adds f to the information of l, which never makes l need a look.
func (l *ServerLine) inform(f enrol.Finding) {
	l.Info, l.InfoFindings = append(l.Info, f.Line()), append(l.InfoFindings, f)
}

// unreadLook clips and quotes what the service said and the cause of a document that did not verify, because words that are not
// this device's reach them. Causes that this device knows are said in fixed words, because the clip would cut the verifier's
// own prefix.
func unreadLook(err error) (State, string) {
	var call *enrol.CallError
	var bad *enrol.VerifyError
	switch {
	case errors.Is(err, enrol.ErrNoKeyDoc):
		return StateNotEnrolled, "never enrolled at the coordination service"
	case errors.Is(err, enrol.ErrNoReport):
		return StateNoReport, "never reported"
	case errors.As(err, &call):
		return StateUnreadable, "could not be read: " + canon.Quote([]byte(call.Err.Error()))
	case errors.Is(err, sshsig.ErrUntrustedKey):
		return StateUnverifiable, "unverifiable: it is not signed by a key that is trusted for it"
	case errors.Is(err, enrol.ErrKeyDocScope):
		return StateUnverifiable, "unverifiable: its key document is for another tenant or host"
	case errors.Is(err, enrol.ErrReportHost):
		return StateUnverifiable, "unverifiable: its report is for another host"
	case errors.As(err, &bad):
		return StateUnverifiable, "unverifiable: " + canon.Quote([]byte(bad.Err.Error()))
	}
	return StateUnverifiable, "unverifiable: " + canon.Quote([]byte(err.Error()))
}

func pinText(pin hosts.Pin) string {
	if pin == "" {
		return noPin
	}
	return string(pin)
}

func versionText(version uint64) string { return fmt.Sprintf("version %d", version) }

func appliedText(report hostreport.AppliedReport) string {
	if report.Hash == "" {
		return "nothing"
	}
	return versionText(report.Version)
}

func ago(d time.Duration) string {
	if d < 0 {
		return span(-d) + " ahead"
	}
	return span(d) + " ago"
}

func span(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}
