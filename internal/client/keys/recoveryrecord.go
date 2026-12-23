package keys

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
)

// The recovery record keeps the publishes that the recovery key signed, so that a rerun resends the same bytes and never signs a
// second document at one version. The index in state.json is the commit point, and [Save] deletes every record file it does not
// name, so no caller holds a [State] value across a writer call. The directory is never reached through a link.

// ErrRecordHeld is returned when a writer is asked to record a publish in place of one that the recovery key signed. The
// record holds those bytes until the caller lets go of them, because a document built again would be a second one signed at
// that version.
var ErrRecordHeld = errors.New("the recovery record holds a publish that the recovery key signed, which is let go of before another is recorded")

// Recovery is the index of the recovery record: the drops, the recovery publish, and the marks that stay beside them. The marks
// outlive the publishes, so every writer and every letting go of a publish keeps them ([State.recordOf]).
type Recovery struct {
	Drops   *RecordedDrops   `json:"drops,omitempty"`
	Publish *RecordedPublish `json:"publish,omitempty"`
	// CutRefused is each key whose cut record the coordination service refused. A later answer that it stored the record or
	// holds it already clears the entry.
	CutRefused []RefusedCut `json:"cut_refused,omitempty"`
	// Refused is the server of each grants document that the coordination service refused, which the finished recovery's
	// report names. A later answer that it stored or holds that server's grants document of the same publish or of a later
	// one that the record holds clears the server.
	Refused []string `json:"refused,omitempty"`
	// Done is that the recovery is finished and its report was written, so a rerun prints the same report instead of
	// taking the steps again.
	Done bool `json:"done,omitempty"`
	// Methods is the owner's choice of the sign-in methods that the recovery drops, with the removal that the recovery key
	// signed last. It stands beside the publishes because the methods are dropped after the record has let go of the
	// recovery publish.
	Methods *RecordedMethods `json:"methods,omitempty"`
}

// RecordedMethods is the owner's choice of the sign-in methods that a recovery drops, each pick as it was shown. A removal
// is built from its pick alone, because the recovery key signs only what the owner saw, and Removal is kept so that a rerun
// resends those bytes and never signs a second document under 1 change ID.
type RecordedMethods struct {
	Picks   []ShownMethod    `json:"picks,omitempty"`
	Removal *RecordedRemoval `json:"removal,omitempty"`
}

// ShownMethod is a sign-in method as the owner is shown it before a pick. Its fields are what the `--confirm-methods` hash
// covers, and the JSON keys and their order are fixed by that hash's rule.
type ShownMethod struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Email        string `json:"email"`
	Login        string `json:"login"`
	PasskeyLabel string `json:"passkey_label"`
	Subject      string `json:"subject"`
	Credential   string `json:"credential"`
	KeyHash      string `json:"key_hash"`
}

func (m RecordedMethods) IDs() []string {
	ids := make([]string, 0, len(m.Picks))
	for _, p := range m.Picks {
		ids = append(ids, p.ID)
	}
	return ids
}

// RecordedRemoval is a signed `remove` of the method whose ID is Method: the canonical document and the recovery key's
// armored signature over it. Both are public, so state.json holds them as they are.
type RecordedRemoval struct {
	Method string `json:"method"`
	Doc    []byte `json:"doc"`
	Sig    []byte `json:"sig"`
}

const maxRemovalSig = 4096

// ErrMethodsChosen is a choice of methods recorded over one that the record holds, which no run changes, because some of
// its removals may have been applied.
var ErrMethodsChosen = errors.New("the recovery record holds a choice of sign-in methods already, which a later run doesn't change")

func (s State) RecordedMethods() *RecordedMethods {
	if s.Recovery == nil {
		return nil
	}
	return s.Recovery.Methods
}

// RecordMethods records picks, the methods that the owner picked as they were shown, as the recovery's choice of methods,
// which [ErrMethodsChosen] refuses while one is recorded. The caller saves.
func (s *State) RecordMethods(picks []ShownMethod) error {
	if s.RecordedMethods() != nil {
		return ErrMethodsChosen
	}
	next := s.recordWithMethods(&RecordedMethods{Picks: slices.Clone(picks)})
	if err := s.checkNext(next); err != nil {
		return err
	}
	s.Recovery = next
	return nil
}

// RecordRemoval records r as the removal that the recovery key signed last, in place of any other. Its method must be 1 that
// the recorded choice drops. The caller saves.
func (s *State) RecordRemoval(r RecordedRemoval) error {
	held := s.RecordedMethods()
	if held == nil {
		return errors.New("the recovery record holds no choice of sign-in methods, so no removal is recorded")
	}
	next := s.recordWithMethods(&RecordedMethods{Picks: held.Picks, Removal: &r})
	if err := s.checkNext(next); err != nil {
		return err
	}
	s.Recovery = next
	return nil
}

func (s State) recordWithMethods(m *RecordedMethods) *Recovery {
	next := s.recordOf(s.drops(), s.publish())
	if next == nil {
		next = &Recovery{}
	}
	next.Methods = m
	return next
}

// LetGoMethods lets go of the choice of methods and its removal. The caller saves.
func (s *State) LetGoMethods() {
	if s.Recovery == nil {
		return
	}
	s.Recovery.Methods = nil
	s.Recovery = s.recordOf(s.drops(), s.publish())
}

func (s State) drops() *RecordedDrops {
	if s.Recovery == nil {
		return nil
	}
	return s.Recovery.Drops
}

func (s State) publish() *RecordedPublish {
	if s.Recovery == nil {
		return nil
	}
	return s.Recovery.Publish
}

func (m *RecordedMethods) validate() error {
	ids := m.IDs()
	for i, id := range ids {
		switch {
		case !names.ValidHex16(id):
			return errors.New("an ID of the chosen sign-in methods is not 32 lower-case hexadecimal digits")
		case slices.Contains(ids[:i], id):
			return errors.New("the chosen sign-in methods name 1 method twice")
		}
	}
	r := m.Removal
	if r == nil {
		return nil
	}
	if !slices.Contains(ids, r.Method) {
		return errors.New("the recorded removal is of a sign-in method that the choice doesn't drop")
	}
	c, err := readauth.ParseMethodChange(r.Doc)
	switch {
	case err != nil:
		return fmt.Errorf("the recorded removal: %w", err)
	case c.Op != readauth.OpRemove:
		return errors.New("the recorded removal is not a remove document")
	case len(r.Sig) == 0 || len(r.Sig) > maxRemovalSig:
		return fmt.Errorf("the recorded removal's signature is %d bytes, and it holds 1 to %d", len(r.Sig), maxRemovalSig)
	}
	return nil
}

// The policy fields whose keys a cut record revokes: the admin keys and the break-glass keys. CutFieldAgents is the drops'
// tail cut of a removal's agents record, which cuts no key.
const (
	CutFieldAdmin      = "admin_keys"
	CutFieldBreakGlass = "break_glass"
	CutFieldAgents     = "agents"
)

// RefusedCut names a refused cut record: the policy field that holds the key, its label, which is empty for a break-glass
// key, and its fingerprint, which tells keys apart where labels can't. A cut of [CutFieldAgents] has neither.
type RefusedCut struct {
	Field       string `json:"field"`
	Label       string `json:"label,omitempty"`
	Fingerprint string `json:"fingerprint"`
}

func (r *Recovery) marked() bool {
	return len(r.CutRefused) > 0 || len(r.Refused) > 0 || r.Done || r.Methods != nil
}

// recordOf is the only place that builds an index, so that no writer drops a mark by building one from the publishes alone.
func (s State) recordOf(drops *RecordedDrops, publish *RecordedPublish) *Recovery {
	next := &Recovery{Drops: drops, Publish: publish}
	if held := s.Recovery; held != nil {
		next.CutRefused, next.Refused, next.Done, next.Methods = held.CutRefused, held.Refused, held.Done, held.Methods
	}
	if drops == nil && publish == nil && !next.marked() {
		return nil
	}
	return next
}

// holdsPublish reports whether r names the drops or the recovery publish, which keeps a writer from recording over it
// ([ErrRecordHeld]).
func (r *Recovery) holdsPublish() bool { return r != nil && (r.Drops != nil || r.Publish != nil) }

// RecordedDrops are the drops, unsigned until [State.SaveSignedDrops] makes them [RecordedDrops.Signed], and only signed drops
// are sent again by a rerun. The head they were built on is version Version-1, so no head is kept beside them.
type RecordedDrops struct {
	Version uint64   `json:"version"`
	Hash    string   `json:"hash"`
	KeyList string   `json:"keylist"`
	Records []string `json:"records,omitempty"`
	// Carried is how many of Records, at their start, are owner records that sign again what the owner keeps of the lost keys'
	// records, and Cuts how many, at their end, are cut records, which post after the drops' policy and its grants documents.
	// The bytes of a record don't say which it is, so the record does.
	Carried int `json:"carried,omitempty"`
	Cuts    int `json:"cuts,omitempty"`
	// Lines is the hash of the file of the drops' description that their build made ([RecoveryLines]). It is kept and not
	// made again, because the records that the coordination service serves can change while the owner says yes to the
	// recorded bytes.
	Lines string `json:"lines"`
	// Facts is the hash of the file of the structured drops object that their build made ([RecoveryFacts]). It is kept and
	// not made again for the same reason that the lines are.
	Facts    string            `json:"facts"`
	Grants   []RecordedGrants  `json:"grants,omitempty"`
	Signed   bool              `json:"signed,omitempty"`
	HostKeys []RecordedHostKey `json:"host_keys,omitempty"`
	Entries  []string          `json:"entries,omitempty"`
}

// Split is the IDs of the records of d in the 2 groups that post apart: those that post before the policy, and then the cuts.
// d is drops that a [State] loaded or saved, whose Cuts its validation holds to the number of records.
func (d RecordedDrops) Split() (others, cuts []string) {
	at := len(d.Records) - d.Cuts
	return d.Records[:at], d.Records[at:]
}

// RecordedPublish is the recovery publish: the policy and the key list with every signature over them, and the grants
// documents that the recovery key signed.
type RecordedPublish struct {
	Version uint64           `json:"version"`
	Hash    string           `json:"hash"`
	KeyList string           `json:"keylist"`
	Grants  []RecordedGrants `json:"grants,omitempty"`
	// EachAlone is that the helper signed the pair each on its own and not by `sign-recovery-publish`, so that it stored
	// nothing of the publish.
	EachAlone bool `json:"each_alone,omitempty"`
}

type RecordedGrants struct {
	Server string `json:"server"`
	Hash   string `json:"hash"`
}

// DropsSignatures are the recovery key's signatures over the drops, 1 per document, which [State.SaveSignedDrops] puts into
// their files. Records and HostKeys are the signatures of the waiting drops' records and of a removal's host key documents,
// in their order.
type DropsSignatures struct {
	Policy, KeyList []byte
	Records         [][]byte
	HostKeys        [][]byte
}

// KeptRecord is a kept ID of the drops' records. Device marks a lost device's record, which a served retire may end, and not a
// cut or a carried record, which is let go of only when no record under its ID verifies, because the bytes can't tell them
// apart.
type KeptRecord struct {
	ID     string `json:"id"`
	Device bool   `json:"device,omitempty"`
}

func (s State) KeptIDs() []string {
	ids := make([]string, len(s.RecoveryKept))
	for i, k := range s.RecoveryKept {
		ids[i] = k.ID
	}
	return ids
}

// EntryKind is the kind of document that a recovery file holds, which sets the cap that the file is read under.
type EntryKind int

const (
	PolicyEntry EntryKind = iota
	KeyListEntry
	GrantsEntry
	RecordEntry
	// LinesEntry is the description of the drops ([RecordedDrops.Lines]), which no one signs: its object is the lines, each
	// ended by 1 LF, so its size is the one that [DescriptionBytes] measures.
	LinesEntry
	// FactsEntry is the structured drops object ([RecordedDrops.Facts]), which no one signs: its object is the JSON that the
	// caller made, which this package keeps and never reads into fields.
	FactsEntry
	HostKeyEntry
	RequestEntry
)

// ErrFactsTooLarge is a structured drops object past [MaxFactsBytes], and ErrFactsEmpty one of no bytes, which
// [State.SaveWaitingDrops] refuses before it writes a file.
var (
	ErrFactsTooLarge = errors.New("the structured description of the drops passes the size that the recovery record keeps, so nothing was recorded")
	ErrFactsEmpty    = errors.New("the drops have no structured description, so nothing was recorded")
)

// MaxRecoverDocBytes is the most bytes of the document of the app's `init --recover --json` as jsondoc writes it, which is
// the apps' reader cap.
const MaxRecoverDocBytes = 64 << 20

// linesShare is the most bytes of the document's lines. A line of n bytes of printable ASCII, which jsondoc escapes only
// at `"` and `\`, is at most 2n+3 bytes encoded with its quotes and comma, which is at most 3 times its n+1.
const linesShare = 3*(MaxLinesBytes+LinesBeside) + 2

// restShare is the most bytes of the document past its lines and the structured drops object, most of which is the 74 bytes
// that each record ID of `drops.records` takes encoded. 2 MiB holds the at most 1,858,644 bytes of those IDs and the other
// keys.
const restShare = 2 << 20

// factsMargin is the room that the 3 shares leave in [MaxRecoverDocBytes].
const factsMargin = 1 << 20

// MaxFactsBytes is the most bytes of the structured drops object as jsondoc writes it, which is its share of
// [MaxRecoverDocBytes]. When the `carried`, `regains` and `loses_again` lists would pass it, the build empties them and sets
// `short`, and the short object always fits.
const MaxFactsBytes = MaxRecoverDocBytes - linesShare - restShare - factsMargin

// ErrLinesTooLarge is a description of the drops past a cap of their lines ([LinesFit]), which [State.SaveWaitingDrops] refuses
// before it writes a file.
var ErrLinesTooLarge = errors.New("the description of the drops passes the size that the recovery record keeps, so nothing was recorded")

// MaxLinesBytes is the most bytes of a description of a dropped key's records by [DescriptionBytes], the helper's floor
// ([signer.MaxAfterPair]). The carried bytes can't bound the lines in its place, because a listed record that carries nothing
// still has its lines.
const MaxLinesBytes = signer.MaxAfterPair

// LinesBeside is the room that the file of the lines keeps past [MaxLinesBytes] for the lines of the drop that a recovery
// records beside the carry's description, which the size of that description leaves out. 1 MiB is more than 10 times their
// bound, so a --drop-carry run past the floor always fits its file.
const LinesBeside = 1 << 20

// DescriptionBytes is the size of lines as a description is measured: their UTF-8 bytes with each line ended by 1 LF.
func DescriptionBytes(lines []string) int {
	n := 0
	for _, line := range lines {
		n += len(line) + 1
	}
	return n
}

// LinesFit refuses lines whose [DescriptionBytes] pass most with [ErrLinesTooLarge], with both sizes.
func LinesFit(lines []string, most int) error {
	if n := DescriptionBytes(lines); n > most {
		return fmt.Errorf("%w: it is %d bytes, past %d", ErrLinesTooLarge, n, most)
	}
	return nil
}

func (k EntryKind) limits() (object int, file int64) {
	switch k {
	case PolicyEntry:
		return policydoc.MaxDocument, commonv1.GrantsEntryWireMax
	case KeyListEntry:
		return policydoc.MaxKeyList, commonv1.GrantsEntryWireMax
	case GrantsEntry:
		return commonv1.MaxGrantsObject, commonv1.GrantsEntryWireMax
	case RecordEntry, RequestEntry:
		return commonv1.MaxRecordObject, commonv1.RecordEntryWireMax
	case HostKeyEntry:
		return hostreport.MaxKeyDoc, commonv1.RecordEntryWireMax
	case LinesEntry:
		const lines = MaxLinesBytes + LinesBeside
		return lines, (lines+2)/3*4 + 1<<10
	case FactsEntry:
		return MaxFactsBytes, (MaxFactsBytes+2)/3*4 + 1<<10
	}
	panic("keys: unknown kind of recovery file")
}

const fileSuffix = ".json"

// fileName is the name of the recovery file of the document whose hash is hash, the hash's hex digits. hash is a valid
// hash, so the name holds no path separator.
func fileName(hash string) string { return strings.TrimPrefix(hash, "sha256:") + fileSuffix }

// requestPrefix begins the name of each file of a [RequestEntry], which holds the signatures that the coordination service
// served. The drops may keep the same record as a [RecordEntry], whose file the yes signs in place, so the 2 files are
// never 1.
const requestPrefix = "request-"

func (k EntryKind) fileName(hash string) string {
	if k == RequestEntry {
		return requestPrefix + fileName(hash)
	}
	return fileName(hash)
}

// writtenByThisFile reports whether name is an [EntryKind.fileName] or a temporary file of [localstate.WriteFile] that a
// crash left. The sweep removes no other name.
func writtenByThisFile(name string) bool {
	hex, ok := strings.CutSuffix(strings.TrimPrefix(name, requestPrefix), fileSuffix)
	return localstate.IsTemp(name) || (ok && names.ValidPreviousHash("sha256:"+hex))
}

func hashOf(object []byte) string { return bundle.RecordID(object) }

var errRootNotDir = errors.New("is a link or a file")

// recoveryRoot is the path of the recovery directory of dir, refused with [errRootNotDir] when it is a link or not a
// directory. Every use of the directory starts here, so a link planted for it is never followed out of the owner state.
func recoveryRoot(dir string) (string, error) {
	root := filepath.Join(dir, localstate.RecoveryDir)
	fi, err := os.Lstat(root) //nolint:gosec // G703: root is below the owner state directory, and a link there is refused below
	switch {
	case errors.Is(err, os.ErrNotExist):
		return root, nil
	case err != nil:
		return "", err
	case !fi.IsDir():
		return "", fmt.Errorf("%s %w, and the recovery record is never read, written or deleted through one. Move it away, and run the command again", root, errRootNotDir)
	}
	return root, nil
}

// RecoveryEntry reads the file of the document whose hash is hash, under the cap of its kind. It refuses a file that is not
// there or is not a regular file (a link included), one over the cap, one that is not a wire entry within its kind's limits,
// and one whose object does not hash to its name. A file is trusted by its hash alone.
func RecoveryEntry(dir, hash string, kind EntryKind) (*commonv1.Entry, error) {
	if !names.ValidPreviousHash(hash) {
		return nil, fmt.Errorf("keys: %q is not the hash of a recovery document", hash)
	}
	name := kind.fileName(hash)
	objectMax, fileMax := kind.limits()
	raw, err := readRecoveryFile(dir, name, fileMax)
	if err != nil {
		return nil, fmt.Errorf("keys: the recovery record's file %s: %w", name, err)
	}
	e := new(commonv1.Entry)
	if err := protojson.Unmarshal(raw, e); err != nil {
		return nil, fmt.Errorf("keys: the recovery record's file %s is not an entry: %w", name, err)
	}
	if err := commonv1.ValidateEntry(e, objectMax); err != nil {
		return nil, fmt.Errorf("keys: the recovery record's file %s: %w", name, err)
	}
	if hashOf(e.GetObject()) != hash {
		return nil, fmt.Errorf("keys: the recovery record's file %s holds an object that is not the document it is named for", name)
	}
	return e, nil
}

// readRecoveryFile reads the file called name of the recovery directory, which is a regular file that no link was followed to,
// in a directory that is not a link ([recoveryRoot]).
func readRecoveryFile(dir, name string, limit int64) ([]byte, error) {
	root, err := recoveryRoot(dir)
	if err != nil {
		return nil, err
	}
	return localstate.ReadRegularFile(filepath.Join(root, name), limit)
}

// RecoveryPolicy is [RecoveryEntry] for a policy at version, and returns the parsed policy beside its entry. It refuses a
// policy that does not parse and one of another version, so that an index and its file never disagree.
func RecoveryPolicy(dir string, version uint64, hash string) (*commonv1.Entry, policydoc.Doc, error) {
	e, err := RecoveryEntry(dir, hash, PolicyEntry)
	if err != nil {
		return nil, policydoc.Doc{}, err
	}
	doc, err := parsePolicy(e.GetObject())
	if err != nil {
		return nil, policydoc.Doc{}, fmt.Errorf("keys: the recovery record's file %s: %w", fileName(hash), err)
	}
	if doc.Version != version {
		return nil, policydoc.Doc{}, fmt.Errorf("keys: the recovery record's file %s holds a policy of version %d, and the record holds version %d", fileName(hash), doc.Version, version)
	}
	return e, doc, nil
}

// RecoveryLines is [RecoveryEntry] for the description of the drops, returned as its lines. It refuses a file whose object
// does not end its last line with a LF.
func RecoveryLines(dir, hash string) ([]string, error) {
	e, err := RecoveryEntry(dir, hash, LinesEntry)
	if err != nil {
		return nil, err
	}
	text, ok := strings.CutSuffix(string(e.GetObject()), "\n")
	if !ok {
		return nil, fmt.Errorf("keys: the recovery record's file %s holds no whole lines", fileName(hash))
	}
	return strings.Split(text, "\n"), nil
}

// RecoveryFacts is [RecoveryEntry] for the structured drops object, as the bytes that [State.SaveWaitingDrops] took.
func RecoveryFacts(dir, hash string) ([]byte, error) {
	e, err := RecoveryEntry(dir, hash, FactsEntry)
	if err != nil {
		return nil, err
	}
	return e.GetObject(), nil
}

func linesObject(lines []string) []byte {
	var b strings.Builder
	b.Grow(DescriptionBytes(lines))
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func parsePolicy(object []byte) (policydoc.Doc, error) {
	draft, err := policydoc.ParseDraft(object)
	if err != nil {
		return policydoc.Doc{}, err
	}
	return draft.DraftDoc(), nil
}

// storeEntry holds e to the limits of kind and writes it to the file named for the hash of its object. A file that exists is
// replaced whole, which is how [State.SaveSignedDrops] adds signatures to a document that it recorded unsigned.
func storeEntry(dir string, kind EntryKind, e *commonv1.Entry) error {
	objectMax, _ := kind.limits()
	if err := commonv1.ValidateEntry(e, objectMax); err != nil {
		return fmt.Errorf("keys: a document of the recovery record: %w", err)
	}
	raw, err := protojson.Marshal(e)
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	root, err := recoveryRoot(dir)
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	if err := localstate.WriteFile(filepath.Join(root, kind.fileName(hashOf(e.GetObject()))), raw); err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	return nil
}

// indexGrants is the index of the grants documents of reqs: for each, its server and its hash. It writes nothing, so that
// a writer can check its index before it writes a file.
func indexGrants(reqs []*ownerv1.PublishGrantsRequest) ([]RecordedGrants, error) {
	out := make([]RecordedGrants, 0, len(reqs))
	for _, req := range reqs {
		draft, err := bundle.ParseDraft(bundle.KindGrants, req.GetGrants().GetObject())
		if err != nil {
			return nil, fmt.Errorf("keys: a set of access rules of the recovery record: %w", err)
		}
		doc, _ := draft.DraftGrants()
		out = append(out, RecordedGrants{Server: doc.Server, Hash: hashOf(req.GetGrants().GetObject())})
	}
	return out, nil
}

func storeGrants(dir string, reqs []*ownerv1.PublishGrantsRequest) error {
	for _, req := range reqs {
		if err := storeEntry(dir, GrantsEntry, req.GetGrants()); err != nil {
			return err
		}
	}
	return nil
}

// checkNext refuses next, the index that a writer is about to save, when [Save] would refuse it. A writer calls it before
// its first file, so that a refusal leaves no file and no change to s.
func (s State) checkNext(next *Recovery) error {
	s.Recovery = next
	return s.validateToSave()
}

// WaitingDrops are drops that the owner has yet to say yes to: the policy and its key list, the records with no signature,
// and the lines and the structured object that describe them. Carried and Records post before the policy and Cuts after it,
// and the record keeps them in that order.
type WaitingDrops struct {
	Policy, KeyList        []byte
	Carried, Records, Cuts [][]byte
	Lines                  []string
	Facts                  []byte
	HostKeys               []WaitingHostKey
	Entries                []*commonv1.Entry
}

// SaveWaitingDrops records w in place of any waiting drops that the record holds. It refuses with [ErrRecordHeld] when the record
// holds signed drops or a recovery publish, with [ErrLinesTooLarge] when the lines pass their file's cap, and with
// [ErrFactsTooLarge] or [ErrFactsEmpty] when the structured object passes [MaxFactsBytes] or is empty.
func (s *State) SaveWaitingDrops(dir string, w WaitingDrops) error {
	if s.RecordHeld() {
		return ErrRecordHeld
	}
	doc, err := parsePolicy(w.Policy)
	if err != nil {
		return fmt.Errorf("keys: the drops' policy: %w", err)
	}
	if err := LinesFit(w.Lines, MaxLinesBytes+LinesBeside); err != nil {
		return err
	}
	if err := factsFit(w.Facts); err != nil {
		return err
	}
	records, lines := slices.Concat(w.Carried, w.Records, w.Cuts), linesObject(w.Lines)
	drops := &RecordedDrops{
		Version: doc.Version, Hash: hashOf(w.Policy), KeyList: hashOf(w.KeyList), Carried: len(w.Carried), Cuts: len(w.Cuts), Lines: hashOf(lines),
		Facts: hashOf(w.Facts), HostKeys: indexHostKeys(w.HostKeys), Entries: indexEntries(w.Entries),
	}
	for _, r := range records {
		drops.Records = append(drops.Records, hashOf(r))
	}
	next := s.recordOf(drops, nil)
	if err := s.checkNext(next); err != nil {
		return err
	}
	if err := storeEntry(dir, PolicyEntry, &commonv1.Entry{Object: w.Policy}); err != nil {
		return err
	}
	if err := storeEntry(dir, KeyListEntry, &commonv1.Entry{Object: w.KeyList}); err != nil {
		return err
	}
	for _, r := range records {
		if err := storeEntry(dir, RecordEntry, &commonv1.Entry{Object: r}); err != nil {
			return err
		}
	}
	if err := storeEntry(dir, LinesEntry, &commonv1.Entry{Object: lines}); err != nil {
		return err
	}
	if _, err := StoreFacts(dir, w.Facts); err != nil {
		return err
	}
	if err := storeRemovalFiles(dir, w); err != nil {
		return err
	}
	s.Recovery = next
	return Save(dir, *s)
}

// SaveSignedDrops is the owner's yes: in 1 write it puts the recovery key's signatures into the files of the waiting drops,
// records the signed grants documents, marks the drops signed and adds their records' IDs to [State.RecoveryKept]. It
// replaces the signatures and never adds to them, so a run that crashed and signs again leaves the same files. It refuses
// when the record holds no waiting drops or sigs lacks 1 signature for each record.
func (s *State) SaveSignedDrops(dir string, sigs DropsSignatures, grants []*ownerv1.PublishGrantsRequest) error {
	waiting := s.waitingDrops()
	if waiting == nil {
		return errors.New("keys: the recovery record holds no waiting drops to sign")
	}
	if len(sigs.Records) != len(waiting.Records) {
		return fmt.Errorf("keys: %d signatures for the %d records of the drops", len(sigs.Records), len(waiting.Records))
	}
	if len(sigs.HostKeys) != len(waiting.HostKeys) {
		return fmt.Errorf("keys: %d signatures for the %d host key documents of the drops", len(sigs.HostKeys), len(waiting.HostKeys))
	}
	recorded, err := indexGrants(grants)
	if err != nil {
		return err
	}
	signed := *waiting
	signed.Grants, signed.Signed = recorded, true
	next := s.recordOf(&signed, nil)
	if err := s.checkNext(next); err != nil {
		return err
	}
	if err := signFile(dir, PolicyEntry, waiting.Hash, sigs.Policy); err != nil {
		return err
	}
	if err := signFile(dir, KeyListEntry, waiting.KeyList, sigs.KeyList); err != nil {
		return err
	}
	for i, id := range waiting.Records {
		if err := signFile(dir, RecordEntry, id, sigs.Records[i]); err != nil {
			return err
		}
	}
	if err := signHostKeys(dir, waiting.HostKeys, sigs.HostKeys); err != nil {
		return err
	}
	if err := storeGrants(dir, grants); err != nil {
		return err
	}
	s.Recovery = next
	others, _ := signed.Split()
	devices := others[signed.Carried:]
	for _, id := range signed.Records {
		if !slices.Contains(s.KeptIDs(), id) {
			s.RecoveryKept = append(s.RecoveryKept, KeptRecord{ID: id, Device: slices.Contains(devices, id)})
		}
	}
	return Save(dir, *s)
}

func (s *State) waitingDrops() *RecordedDrops {
	if s.Recovery == nil || s.Recovery.Drops == nil || s.Recovery.Drops.Signed {
		return nil
	}
	return s.Recovery.Drops
}

// signFile makes sig the only signature of the file of the document whose hash is hash. It reads the file through
// [RecoveryEntry] first, so that signatures are never added to a file that is not the recorded document.
func signFile(dir string, kind EntryKind, hash string, sig []byte) error {
	e, err := RecoveryEntry(dir, hash, kind)
	if err != nil {
		return err
	}
	e.Sigs = [][]byte{sig}
	return storeEntry(dir, kind, e)
}

// SaveRecoveryPublish records the recovery publish: the pair as the request that sends it, the grants documents that the
// recovery key signed, and whether the helper signed the pair each on its own. It refuses with [ErrRecordHeld] when the
// record holds a recovery publish.
func (s *State) SaveRecoveryPublish(dir string, pair *ownerv1.PublishPolicyRequest, grants []*ownerv1.PublishGrantsRequest, eachAlone bool) error {
	if s.Recovery != nil && s.Recovery.Publish != nil {
		return ErrRecordHeld
	}
	doc, err := parsePolicy(pair.GetPolicy().GetObject())
	if err != nil {
		return fmt.Errorf("keys: the recovery publish's policy: %w", err)
	}
	recorded, err := indexGrants(grants)
	if err != nil {
		return err
	}
	var drops *RecordedDrops
	if s.Recovery != nil {
		drops = s.Recovery.Drops
	}
	next := s.recordOf(drops, &RecordedPublish{
		Version: doc.Version, Hash: hashOf(pair.GetPolicy().GetObject()), KeyList: hashOf(pair.GetKeylist().GetObject()),
		Grants: recorded, EachAlone: eachAlone,
	})
	if err := s.checkNext(next); err != nil {
		return err
	}
	if err := storeEntry(dir, PolicyEntry, pair.GetPolicy()); err != nil {
		return err
	}
	if err := storeEntry(dir, KeyListEntry, pair.GetKeylist()); err != nil {
		return err
	}
	if err := storeGrants(dir, grants); err != nil {
		return err
	}
	s.Recovery = next
	return Save(dir, *s)
}

// LetGoDrops lets go of the drops and of the recovery publish built on them, but not the kept IDs, which outlive the record,
// or the marks. The caller saves.
func (s *State) LetGoDrops() { s.Recovery = s.recordOf(nil, nil) }

// LetGoPublish lets go of the recovery publish and keeps the drops and the marks. The caller saves.
func (s *State) LetGoPublish() {
	var drops *RecordedDrops
	if s.Recovery != nil {
		drops = s.Recovery.Drops
	}
	s.Recovery = s.recordOf(drops, nil)
}

// MarkRefused marks server as one whose grants document the coordination service refused, or clears its mark when refused
// is false. A state with no record is left as it is, and the caller saves.
func (s *State) MarkRefused(server string, refused bool) {
	if s.Recovery == nil {
		return
	}
	s.Recovery.Refused = marked(s.Recovery.Refused, server, refused, func(a, b string) bool { return a == b })
	s.Recovery = s.recordOf(s.Recovery.Drops, s.Recovery.Publish)
}

// MarkCutRefused marks cut as a cut record that the coordination service refused, or clears its mark when refused is false. A
// cut is matched by its fingerprint, which is empty only for the 1 agents cut.
func (s *State) MarkCutRefused(cut RefusedCut, refused bool) {
	if s.Recovery == nil {
		return
	}
	s.Recovery.CutRefused = marked(s.Recovery.CutRefused, cut, refused, func(a, b RefusedCut) bool { return a.Fingerprint == b.Fingerprint })
	s.Recovery = s.recordOf(s.Recovery.Drops, s.Recovery.Publish)
}

// marked never writes into the array of marks it is given, and it is nil when no mark is left, so that a record of no
// marks is no record ([State.recordOf]).
func marked[T any](marks []T, mark T, on bool, same func(a, b T) bool) []T {
	i := slices.IndexFunc(marks, func(m T) bool { return same(m, mark) })
	switch {
	case on && i < 0:
		marks = append(slices.Clip(marks), mark)
	case !on && i >= 0:
		marks = slices.Delete(slices.Clone(marks), i, i+1)
	}
	if len(marks) == 0 {
		return nil
	}
	return marks
}

// LetGoKept lets go of the kept IDs ids. An ID that is not kept is ignored, and the caller saves.
func (s *State) LetGoKept(ids ...string) {
	s.RecoveryKept = slices.DeleteFunc(s.RecoveryKept, func(k KeptRecord) bool { return slices.Contains(ids, k.ID) })
	if len(s.RecoveryKept) == 0 {
		s.RecoveryKept = nil
	}
}

// KeepTerminalRecord keeps id, the lost device's record that the terminal's revoke posted, only while the terminal's form of a
// recovery runs, so that the app's form that takes the state over posts no second record for the same keys. The caller saves.
func (s *State) KeepTerminalRecord(id string) {
	if s.RecoveryForm != RecoveryFormTerminal || !s.ChoiceRecorded() || slices.Contains(s.KeptIDs(), id) {
		return
	}
	s.RecoveryKept = append(s.RecoveryKept, KeptRecord{ID: id, Device: true})
}

func (s *State) ClearRecoveryKept() { s.RecoveryKept = nil }

// MarkRecoveryDone ends the recovery of s: it lets go of both publishes, the kept IDs, the recorded choice of lost devices and
// the choice of sign-in methods, and sets the Done mark beside the refused cuts and servers, which stay until a new recovery
// starts. The caller saves, so the mark and every letting go are 1 write.
func (s *State) MarkRecoveryDone() {
	s.LetGoMethods()
	s.Recovery = s.recordOf(nil, nil)
	if s.Recovery == nil {
		s.Recovery = &Recovery{}
	}
	s.Recovery.Done = true
	s.ClearRecoveryKept()
	s.ClearRecoveryLost()
}

func (r *Recovery) files() []string {
	var hashes []string
	if d := r.Drops; d != nil {
		hashes = append(hashes, d.Hash, d.KeyList, d.Lines, d.Facts)
		hashes = append(hashes, d.Records...)
		hashes = appendGrants(hashes, d.Grants)
		hashes = append(hashes, d.hostKeyHashes()...)
	}
	if p := r.Publish; p != nil {
		hashes = append(hashes, p.Hash, p.KeyList)
		hashes = appendGrants(hashes, p.Grants)
	}
	out := make([]string, 0, len(hashes))
	for _, h := range hashes {
		out = append(out, fileName(h))
	}
	if d := r.Drops; d != nil {
		for _, id := range d.Entries {
			out = append(out, RequestEntry.fileName(id))
		}
	}
	return out
}

func appendGrants(dst []string, grants []RecordedGrants) []string {
	for _, g := range grants {
		dst = append(dst, g.Hash)
	}
	return dst
}

// validateRecovery holds the index of s to its own rules and not to its files, which [RecoveryEntry] checks as it reads them.
func (s State) validateRecovery() error {
	for _, id := range s.KeptIDs() {
		if !names.ValidPreviousHash(id) {
			return fmt.Errorf("the kept ID %q is not a hash", id)
		}
	}
	for _, label := range s.RecoveryLostDevices {
		if !names.ValidAccount(label) {
			return fmt.Errorf("the lost device's label %q is not a name that a policy holds", label)
		}
	}
	r := s.Recovery
	if r == nil {
		return nil
	}
	if r.Drops == nil && r.Publish == nil && !r.marked() {
		return errors.New("the record holds neither drops nor a recovery publish nor a mark")
	}
	if err := checkCuts(r.CutRefused); err != nil {
		return err
	}
	if err := checkNamed("the server of a refused set of access rules", r.Refused, names.ValidHost); err != nil {
		return err
	}
	if m := r.Methods; m != nil {
		if err := m.validate(); err != nil {
			return err
		}
	}
	if d := r.Drops; d != nil {
		if err := checkPublish("the drops", d.Version, d.Hash, d.KeyList, d.Grants); err != nil {
			return err
		}
		if !d.Signed && len(d.Grants) > 0 {
			return errors.New("the drops hold sets of access rules before the recovery key signed them")
		}
		if !names.ValidPreviousHash(d.Lines) {
			return errors.New("the drops name no file of their lines")
		}
		if !names.ValidPreviousHash(d.Facts) {
			return errors.New("the drops name no file of their structured description")
		}
		if d.Carried < 0 || d.Cuts < 0 || d.Carried+d.Cuts > len(d.Records) {
			return fmt.Errorf("the drops hold %d records, fewer than their %d carried records and %d cuts", len(d.Records), d.Carried, d.Cuts)
		}
		for _, id := range d.Records {
			if !names.ValidPreviousHash(id) {
				return fmt.Errorf("the drops' record ID %q is not a hash", id)
			}
		}
		if err := d.validateRemovalFiles(); err != nil {
			return err
		}
	}
	if p := r.Publish; p != nil {
		if err := checkPublish("the recovery publish", p.Version, p.Hash, p.KeyList, p.Grants); err != nil {
			return err
		}
		if d := r.Drops; d != nil {
			switch {
			case !d.Signed:
				return fmt.Errorf("the recovery publish at version %d is recorded over drops that the recovery key has not signed", p.Version)
			case p.Version <= d.Version:
				return fmt.Errorf("the recovery publish at version %d is not above the signed drops at version %d", p.Version, d.Version)
			}
		}
	}
	return nil
}

func checkNamed(what string, named []string, valid func(string) bool) error {
	for i, n := range named {
		switch {
		case !valid(n):
			return fmt.Errorf("%s, %q, is not a name that a policy holds", what, n)
		case slices.Contains(named[:i], n):
			return fmt.Errorf("%s, %q, is marked twice", what, n)
		}
	}
	return nil
}

func checkCuts(cuts []RefusedCut) error {
	for i, c := range cuts {
		if err := checkCut(c); err != nil {
			return err
		}
		if slices.ContainsFunc(cuts[:i], func(o RefusedCut) bool { return o.Fingerprint == c.Fingerprint }) {
			return fmt.Errorf("the key of a refused cut, %s, is marked twice", c.Fingerprint)
		}
	}
	return nil
}

func checkCut(c RefusedCut) error {
	switch {
	case c.Field == CutFieldAgents:
		if c.Label != "" || c.Fingerprint != "" {
			return fmt.Errorf("a refused cut of the agents names no key, and this one holds the label %q and the fingerprint %q", c.Label, c.Fingerprint)
		}
	case c.Field != CutFieldAdmin && c.Field != CutFieldBreakGlass:
		return fmt.Errorf("a refused cut's field, %q, is not a field whose keys a cut revokes", c.Field)
	case !names.ValidFingerprint(c.Fingerprint):
		return fmt.Errorf("a refused cut's fingerprint, %q, is not a fingerprint", c.Fingerprint)
	case c.Label != "" && !names.ValidAccount(c.Label):
		return fmt.Errorf("a refused cut's label, %q, is not a name that a policy holds", c.Label)
	}
	return nil
}

func checkPublish(what string, version uint64, hash, keyList string, grants []RecordedGrants) error {
	if version < 2 {
		return fmt.Errorf("in %s, the version is %d, and a recovery publishes above version 1", what, version)
	}
	if !names.ValidPreviousHash(hash) || !names.ValidPreviousHash(keyList) {
		return fmt.Errorf("in %s, the policy or the key list is not named by a hash", what)
	}
	seen := map[string]bool{}
	for _, g := range grants {
		switch {
		case !names.ValidHost(g.Server):
			return fmt.Errorf("in %s, a set of access rules is for %q, which is not a host name", what, g.Server)
		case seen[g.Server]:
			return fmt.Errorf("in %s, 2 sets of access rules are for server %s", what, g.Server)
		case !names.ValidPreviousHash(g.Hash):
			return fmt.Errorf("in %s, the access rules for server %s are not named by a hash", what, g.Server)
		}
		seen[g.Server] = true
	}
	return nil
}

// sweepRecovery deletes the files under the recovery directory of dir that s does not name and [writtenByThisFile] knows, and
// leaves any other entry. A link or file at the directory is refused with nothing deleted, and an entry is removed itself, so a
// link's target stays.
func sweepRecovery(dir string, s State) error {
	root, err := recoveryRoot(dir)
	if errors.Is(err, errRootNotDir) && !s.Recovery.holdsPublish() {
		return nil
	}
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	named := map[string]bool{}
	if s.Recovery != nil {
		for _, name := range s.Recovery.files() {
			named[name] = true
		}
	}
	var errs []error
	for _, e := range entries {
		if !e.IsDir() && !named[e.Name()] && writtenByThisFile(e.Name()) {
			errs = append(errs, os.Remove(filepath.Join(root, e.Name())))
		}
	}
	return errors.Join(errs...)
}
