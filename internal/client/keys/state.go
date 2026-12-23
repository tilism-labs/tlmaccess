// Package keys is the owner's keys on this device: the admin keys kept in state.json, the device's read key, the key
// and backup steps of `tlmaccess init owner`, and the `tlmaccess key` commands. Every signature an admin key makes here
// passes the gate in internal/client/gate.
package keys

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/followerstore"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

// stateVersion is the version of a state at a service, and localStateVersion that of one with no service
// ([State.Local]). A release from before accounts with no service reads only version 1 and refuses a later one with
// [ErrNewerState], so it never dials local.invalid for a local state.
const (
	stateVersion      = 1
	localStateVersion = 2
)

// kindDevice is both the kind and the storage of a key that another owner device holds, whose signer this device does
// not know.
const kindDevice = "device"

// kindRecovery is the policydoc kind of a recovery key, whose admin changes `tlmaccess status` flags. An owner setup ends with 2,
// under [recoveryLabels], which [Admin.checkLabel] keeps from every other key.
const kindRecovery = "recovery"

type State struct {
	Version int   `json:"version"`
	Keys    []Key `json:"keys"`
	// ReadKey is the public key line of the device's read key, whose private half is sealed in the owner state directory
	// ([SealedReadKeyFile]). It is kept apart from the admin keys.
	ReadKey string `json:"read_key,omitempty"`
	// ReadKeyStore is the name of the [secretstore.Store] that sealed the read key, the only store that opens it again, or
	// [appReadKeyStore] or [helperReadKeyStore] for a read key that the tlmaccess app or a signer helper holds. A state with a
	// ReadKey and no ReadKeyStore is from before the read key was sealed, and [Admin.readKeyStore] refuses it.
	ReadKeyStore string `json:"read_key_store,omitempty"`
	// ReadKeySigner is the pinned config of the helper that holds the read key, and is set exactly when ReadKeyStore is
	// [helperReadKeyStore].
	ReadKeySigner *signer.Config `json:"read_key_signer,omitempty"`
	// ReadKeyStaged is that no accepted policy holds ReadKey yet, as on a device that recovered. [Admin.OpenReadKey] then has
	// an admin key sign this device's tokens, because the coordination service takes a token only from a key of the head.
	ReadKeyStaged bool `json:"read_key_staged,omitempty"`
	// SealKey is the public half of the device's seal key, whose private half is sealed by the read key's store
	// ([SealedSealKeyFile]). On a device whose seal key is its signer's ([State.SealKeyBySigner]) it is the signer's last
	// answer to `seal-pub`, which nothing trusts: the invite check asks the signer again ([Admin.CheckHelperSealKey]).
	SealKey string `json:"seal_key,omitempty"`
	// Published is whether a policy has been published. Until then a key added waits for the first publish; after it,
	// the keys change through a signed policy.
	Published bool `json:"published,omitempty"`

	// Tenant, CoordinatorURL and CoordinatorPin name the account and the coordination service that `init owner` was given in
	// its token. The pin is a leaf pin or a CA pin, and since state.json holds no root for a CA pin, every dial takes the
	// root from the handshake ([Account.Service]).
	Tenant         string `json:"tenant,omitempty"`
	CoordinatorURL string `json:"coordinator_url,omitempty"`
	CoordinatorPin string `json:"coordinator_pin,omitempty"`
	// ConsoleURL is the console origin of the account token, which the first publish writes as the policy's console_url, and is
	// empty for a token that had none. Until the first publish lands, a rerun of the same account's token is compared with it
	// ([State.changesConsole]).
	ConsoleURL string `json:"console_url,omitempty"`
	// NewAccount is set by `init owner` on the device that made the account and cleared when the coordination service
	// accepts the first policy. While it is set the device may sign a policy of version 1 and no other.
	NewAccount bool `json:"new_account,omitempty"`
	// RecoveryReplaced is that `init owner --replace-recovery-keys` replaced the recovery keys before any policy was published,
	// so the first publish can word the coordinator's refusal of a tenant made from the old pair. It stays once set, because
	// nothing in the state shows which flags a tenant was made from.
	RecoveryReplaced bool  `json:"recovery_replaced,omitempty"`
	Head             *Head `json:"head,omitempty"`
	// DroppedAdmins is the key lines of the admin keys that a recorded head held and a later recorded head dropped, each
	// once by [secretID], so that a host key document such a key signed is told from one no head ever trusted. A key added
	// and dropped in 1 follow is not recorded, so its document is refused as one that no admin key signed.
	DroppedAdmins []string `json:"dropped_admins,omitempty"`
	// Require is the admin threshold that `key require` asks the next publish to carry, or 0 for the head's own.
	Require uint64 `json:"require,omitempty"`
	// Grants is the newest grants document of each server that this device sent or verified, which is the floor of that
	// server's chain. A document that the service serves below it, at it with another hash, or tied to an older policy, is
	// a rollback.
	Grants map[string]GrantsFloor `json:"grants,omitempty"`
	// Removing is the key lines that `key revoke` has marked for the next publish to leave out of the policy. Only
	// [State.Follow] clears a mark, once the verified head holds the key no longer, and a marked admin key never signs again
	// on this device.
	Removing []string `json:"removing,omitempty"`
	// RecoveryLost is the key lines of the admin keys that the owner chose as lost in `init --recover`, kept until that recovery
	// is done. A rerun whose head no longer holds the chosen key knows its revoke landed and asks nothing more.
	RecoveryLost []string `json:"recovery_lost,omitempty"`
	// RecoveryLostDevices is the labels of the lost admin keys, so that a head that no longer holds a lost admin key is still
	// held to the read keys of its device, which name it by label alone.
	RecoveryLostDevices []string `json:"recovery_lost_devices,omitempty"`
	// RecoveryChosen is that the owner's choice of lost devices is recorded, so that a choice of none is told apart from no
	// choice.
	RecoveryChosen bool `json:"recovery_chosen,omitempty"`
	// RecoveryDropCarry is the owner's --drop-carry, recorded with the recovery's drops so that every later build of them
	// carries nothing, after a moved head or expired drops included, until the recovery is done.
	RecoveryDropCarry bool      `json:"recovery_drop_carry,omitempty"`
	Recovery          *Recovery `json:"recovery,omitempty"`
	// RecoveryForm is [RecoveryFormApp] or [RecoveryFormTerminal] on a state that `tlmaccess init --recover` wrote in that form. Nothing
	// clears it, because status reads it only while the owner mode is not done.
	RecoveryForm string `json:"recovery_form,omitempty"`
	// RetiredDir is the absolute path of the state directory that this device's recovery with --fresh-state retired, or empty
	// when it retired none.
	RetiredDir string `json:"retired_dir,omitempty"`
	// Removal is the record of the removal that `tlmaccess key revoke` started, which `status --json` shows as `removing`. That
	// form's run is its 1 writer and its 1 clearer.
	Removal     *RemovalRecord `json:"removal,omitempty"`
	Dismissed   []Dismissal    `json:"restore_dismissed,omitempty"`
	RemovalWalk *RemovalWalk   `json:"removal_walk,omitempty"`
	// RecoveryKept is the IDs of the drops' records, written in the same write as the signed drops and outliving the records. A
	// record whose ID is kept is never signed or carried again, so the app's form posts none that the terminal's form posted.
	RecoveryKept []KeptRecord `json:"recovery_kept,omitempty"`
	// HostKeyDocs is the host key document that this device keeps for each host that hosts.json holds no record of, so that a
	// device that enrolled no server still holds each server's document. A host with a record in hosts.json keeps its document
	// there instead ([State.DropHostKeyDoc]).
	HostKeyDocs map[string]*hosts.KeptKeyDoc `json:"host_key_docs,omitempty"`
	// NotNewer are the hosts whose uploaded key document the coordination service refused with `NotNewer`, and that no later STORED
	// or DUPLICATE has cleared. A removal re-vouches none of them.
	NotNewer []string `json:"not_newer,omitempty"`
	// ConsoleSite is the origin of the last console that this device signed a browser in to, or empty when none. A sign-in to
	// any other origin asks the owner to confirm it before the touch, so that a console that a stolen key moved shows on every
	// other device.
	ConsoleSite string `json:"console_site,omitempty"`
}

// MarkNotNewer records host as one whose upload the coordination service refused with `NotNewer`. A host that is recorded
// already keeps its place. The caller saves.
func (s *State) MarkNotNewer(host string) {
	if !slices.Contains(s.NotNewer, host) {
		s.NotNewer = append(slices.Clip(s.NotNewer), host)
	}
}

// ClearNotNewer forgets host's `NotNewer` refusal. It reports whether s held it, so that the caller saves s only when it
// changed.
func (s *State) ClearNotNewer(host string) bool {
	i := slices.Index(s.NotNewer, host)
	if i < 0 {
		return false
	}
	s.NotNewer = slices.Delete(slices.Clone(s.NotNewer), i, i+1)
	if len(s.NotNewer) == 0 {
		s.NotNewer = nil
	}
	return true
}

// CheckConsoleSite holds site to the rule of a console_url, [policydoc.ValidConsoleURL], so that the pin and the policy
// can't drift apart. An empty site passes.
func CheckConsoleSite(site string) error {
	if site == "" {
		return nil
	}
	if err := policydoc.ValidConsoleURL(site); err != nil {
		return fmt.Errorf("the console origin is not a console_url: %w", err)
	}
	return nil
}

// KeepHostKeyDoc makes doc the host key document that s keeps for host. Whether doc replaces the one kept is the caller's to
// decide, by its floor. The caller saves.
func (s *State) KeepHostKeyDoc(host string, doc *hosts.KeptKeyDoc) {
	if s.HostKeyDocs == nil {
		s.HostKeyDocs = map[string]*hosts.KeptKeyDoc{}
	}
	s.HostKeyDocs[host] = doc
}

// DropHostKeyDoc forgets the host key document that s keeps for host and reports whether s kept one, so that the caller saves s
// only when it changed.
func (s *State) DropHostKeyDoc(host string) bool {
	if _, kept := s.HostKeyDocs[host]; !kept {
		return false
	}
	delete(s.HostKeyDocs, host)
	return true
}

// Head is a document that the coordination service accepted, a policy or a server's grants document: its version and its
// Hash, which the next document names as its Previous.
type Head struct {
	Version uint64 `json:"version"`
	Hash    string `json:"hash"`
	// Threshold is the policy's admin threshold, which is at least 1 in every policy; [Load] refuses a head without one.
	Threshold uint64 `json:"threshold"`
}

// headThreshold is the admin threshold of the head policy, or the first threshold when there is no head yet.
func (s *State) headThreshold() uint64 {
	if s.Head == nil {
		return FirstThreshold
	}
	return s.Head.Threshold
}

type Key struct {
	Label string `json:"label"`
	// Pub is the key's line in its 1 spelling, without a comment.
	Pub string `json:"pub"`
	// Storage is how the key is held, as [signer.Storage] reports it; a helper's report is unverified, so no decision
	// branches on Storage. Kind is branched on only for kindDevice and kindRecovery, which this CLI sets itself.
	Storage string        `json:"storage"`
	Kind    string        `json:"kind"`
	Signer  signer.Config `json:"signer"`
	Checked int64         `json:"checked,omitempty"`
	// Staged is that the key was added after a policy was published. A publish takes it into the policy, and
	// [State.Accepted] clears it once the coordination service has the policy that holds it.
	Staged bool `json:"staged,omitempty"`
}

// hasSigner reports whether this device can sign with the key: it is neither another device's key nor the offline recovery
// key.
func (k Key) hasSigner() bool { return k.Kind != kindDevice && k.Kind != kindRecovery }

// otherDevices reports whether k's signer is on another device, so that nothing here can open it: a key of [kindDevice], or a
// recovery key that [State.Follow] took from the head, which records no signer.
func (k Key) otherDevices() bool { return k.Kind == kindDevice || k.Signer.Kind == "" }

// MarkRemoving marks the keys of lines, admin or read keys of the head, so that the next publish drops them and no admin
// key among them signs again here. A line that is no key is an error and nothing is marked; the caller saves.
func (s *State) MarkRemoving(lines ...string) error {
	return addKeys(&s.Removing, lines, "marked for removal")
}

// IsRemoving reports whether the key of line is marked by [State.MarkRemoving], by [sshsig.SecretID]. A line that is no
// key is not marked.
func (s State) IsRemoving(line string) bool { return containsKey(s.Removing, line) }

// RecordLost records lost as the admin keys that the owner chose as lost in a recovery, each with its label, and the choice with
// them: no key is the choice of none. A key whose line is no key or whose label is no account name is an error and nothing is
// recorded. The caller saves.
func (s *State) RecordLost(lost ...policydoc.AdminKey) error {
	lines := make([]string, len(lost))
	for i, k := range lost {
		if !names.ValidAccount(k.Label) {
			return fmt.Errorf("keys: the label %q of a key recorded as lost is not an account name", k.Label)
		}
		lines[i] = k.Key
	}
	if err := addKeys(&s.RecoveryLost, lines, "recorded as lost"); err != nil {
		return err
	}
	for _, k := range lost {
		if !slices.Contains(s.RecoveryLostDevices, k.Label) {
			s.RecoveryLostDevices = append(s.RecoveryLostDevices, k.Label)
		}
	}
	s.RecoveryChosen = true
	return nil
}

// addKeys appends the lines whose key dst does not hold yet. A line that is no key is an error, and nothing is appended.
func addKeys(dst *[]string, lines []string, what string) error {
	for _, l := range lines {
		if secretID(l) == "" {
			return fmt.Errorf("keys: %q is not a key that can be %s", l, what)
		}
	}
	for _, l := range lines {
		if !containsKey(*dst, l) {
			*dst = append(*dst, l)
		}
	}
	return nil
}

// IsRecoveryLost reports whether the key of line is recorded by [State.RecordLost], by [sshsig.SecretID]. A line that is no
// key is not recorded.
func (s State) IsRecoveryLost(line string) bool { return containsKey(s.RecoveryLost, line) }

func (s State) ChoiceRecorded() bool { return s.RecoveryChosen || len(s.RecoveryLost) > 0 }

// ClearRecoveryLost forgets the keys and labels that [State.RecordLost] recorded and the choice, with the owner's --drop-carry
// ([State.RecoveryDropCarry]), which a recovery does as it ends. The caller saves.
func (s *State) ClearRecoveryLost() {
	s.RecoveryLost, s.RecoveryLostDevices, s.RecoveryChosen, s.RecoveryDropCarry = nil, nil, false, false
}

func containsKey(lines []string, line string) bool {
	id := secretID(line)
	return id != "" && slices.ContainsFunc(lines, func(l string) bool { return secretID(l) == id })
}

// signerIndex is the index in s.Keys of the key that signs for this device, or -1 when none can. It is the first key with
// a signer that is neither staged nor marked for removal, because the key that is being revoked must never sign its own
// removal. Only when there is none does the recovery key sign.
func (s State) signerIndex() int {
	usable := func(k Key) bool { return !k.Staged && !s.IsRemoving(k.Pub) }
	if i := slices.IndexFunc(s.Keys, func(k Key) bool { return k.hasSigner() && usable(k) }); i >= 0 {
		return i
	}
	return slices.IndexFunc(s.Keys, func(k Key) bool { return k.Kind == kindRecovery && !k.otherDevices() && usable(k) })
}

// Asking is the line that the owner reads before the key that signs for this device signs what, the line of the gate that
// [Admin.SigningGate] opens over that key. A state with no such key says only what is signed, and SigningGate then
// refuses.
func (s State) Asking(what string) string {
	i := s.signerIndex()
	if i < 0 {
		return signer.Config{}.Asking(what)
	}
	return s.Keys[i].Signer.Asking(what)
}

// HelperSignsAlone reports whether the policy of a publish is signed by an exec helper, so that the helper's own approval is
// the only place that the owner reads what is signed. Any other key shows nothing, so the owner's answer at the terminal
// stays.
func (s State) HelperSignsAlone() bool {
	i := s.signerIndex()
	return i >= 0 && s.Keys[i].Signer.CanBatch()
}

// AppHoldsKeys reports whether the tlmaccess app holds this device's keys: an exec helper signs for it and a helper or the app
// holds its read key. A terminal setup whose signer is an exec helper of its own, with a sealed read key, is not the app's.
func (s State) AppHoldsKeys() bool {
	return s.HelperSignsAlone() && (s.ReadKeyStore == helperReadKeyStore || s.ReadKeyStore == appReadKeyStore)
}

func (s State) SignerLabel() string {
	if i := s.signerIndex(); i >= 0 {
		return s.Keys[i].Label
	}
	return ""
}

// SignsWithKeyFile reports whether the key that signs for this device is a key file, which tlmaccess signs with itself
// once its passphrase is typed, so no platform prompt or touch approves its signature.
func (s State) SignsWithKeyFile() bool {
	i := s.signerIndex()
	return i >= 0 && s.Keys[i].Signer.Kind == signer.KindFile
}

// SignerKey is the public key that state.json records for the key that signs for this device, which is the CA key of each
// host certificate that a publish signs. It is errNoSigner when none can sign.
func (s State) SignerKey() (ssh.PublicKey, error) {
	i := s.signerIndex()
	if i < 0 {
		return nil, errNoSigner
	}
	pub, err := names.KeyLine(s.Keys[i].Pub)
	if err != nil {
		return nil, fmt.Errorf("the public key recorded for %s: %w", s.Keys[i].Label, err)
	}
	return pub, nil
}

// FirstPolicyDevice is the label that the account's first policy gives this device's read key, or "" when s has no key.
// The state does not say which key is this device's, so the first key's label stands for it.
func (s State) FirstPolicyDevice() string {
	if len(s.Keys) == 0 {
		return ""
	}
	return s.Keys[0].Label
}

var ErrNewerState = errors.New("the owner state was written by a newer Tilism Access. Upgrade this Tilism Access")

// Load reads the owner state in dir. A state that is not there has no keys. A field it does not know is refused, so a
// misspelt or newer file is never half read.
func Load(dir string) (State, error) {
	raw, err := os.ReadFile(filepath.Join(dir, localstate.StateFile)) //nolint:gosec // G304: a fixed name in the owner state directory
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, fmt.Errorf("keys: %w", err)
	}
	return checkedState(raw, dir)
}

// loadIn is [Load] of the state in root. A state that is not there is an error that [errors.Is] matches with [fs.ErrNotExist].
func loadIn(root *os.Root) (State, error) {
	f, err := localstate.OpenRegularIn(root, localstate.StateFile)
	if err != nil {
		return State{}, err
	}
	raw, err := io.ReadAll(f)
	if err = errors.Join(err, f.Close()); err != nil {
		return State{}, fmt.Errorf("keys: %w", err)
	}
	return checkedState(raw, root.Name())
}

// checkedState is [parseState] of raw, the state in dir, refused with [ErrModesDisagree] when it runs with no service
// ([State.Local]) and the head in dir's follower record names a coordinator. Every reader of the owner state asks this 1
// answer, so a state edited into local mode stops every command. The reverse can't be told from a head, whose
// coordinator_url is optional at a service, and a state at a service never reads the record here, so managed loads are as
// they were.
//
// The head's coordinator is read without its signatures checked: this checks that 2 files of 1 directory agree, and
// whoever can write one can write the other. Every decision that trusts the head verifies it first.
func checkedState(raw []byte, dir string) (State, error) {
	s, err := parseState(raw)
	if err != nil || !s.Local() {
		return s, err
	}
	saved, ok, err := followerstore.New(filepath.Join(dir, localstate.FollowerFile)).Load(context.Background())
	switch {
	case err != nil:
		return State{}, err
	case !ok || saved.Version == 0:
		return s, nil
	}
	var head struct {
		Services struct {
			CoordinatorURL string `json:"coordinator_url"`
		} `json:"services"`
	}
	if err := json.Unmarshal(saved.Signed.Doc, &head); err != nil {
		return State{}, fmt.Errorf("keys: the stored head policy can't be read: %w", err)
	}
	if head.Services.CoordinatorURL != "" {
		return State{}, ErrModesDisagree
	}
	return s, nil
}

// ErrModesDisagree is an owner state with no service over a signed head that names a coordinator. Only an edit of the state
// makes that, and following it would answer a managed account's calls from this device's own files.
var ErrModesDisagree = errors.New("this device's owner state and the signed policy it follows disagree on whether your account runs with Tilism Access's service, so nothing runs. Restore the owner state from your backup or from the device that made it")

func parseState(raw []byte) (State, error) {
	var s State
	if err := localstate.DecodeJSON(raw, &s); err != nil {
		return State{}, fmt.Errorf("keys: %s is not a state this Tilism Access reads: %w", localstate.StateFile, err)
	}
	if s.Version > localStateVersion || s.Version == localStateVersion && !s.Local() {
		return State{}, ErrNewerState
	}
	if err := s.validate(); err != nil {
		return State{}, fmt.Errorf("keys: %s is not a state this Tilism Access reads: %w", localstate.StateFile, err)
	}
	return s, nil
}

// validate holds s to the rules of a state that this tlmaccess reads and writes. [Load] runs it on what it reads and [Save]
// on what it writes, so that no state is saved that no load reads.
func (s State) validate() error {
	if s.Head != nil && s.Head.Threshold == 0 {
		return errors.New("it holds a head with no threshold")
	}
	if err := s.validateReadHelper(); err != nil {
		return err
	}
	if err := checkNamed("a host whose upload was refused as not newer", s.NotNewer, names.ValidHost); err != nil {
		return err
	}
	if err := CheckConsoleSite(s.ConsoleSite); err != nil {
		return err
	}
	if err := s.validateRecovery(); err != nil {
		return fmt.Errorf("it holds a recovery record that this Tilism Access does not read: %w", err)
	}
	return s.validateChecklist()
}

func (s State) validateToSave() error {
	if err := s.validate(); err != nil {
		return fmt.Errorf("keys: the state breaks its own rules, so nothing was saved: %w", err)
	}
	return nil
}

// ErrNotSwept is wrapped by the error of a [Save] that committed the state but could not delete every file of the recovery
// record that the state no longer names. The state holds everything saved, so a caller goes on as after a nil and says the
// error after the step's own outcome ([Saved]).
var ErrNotSwept = errors.New("keys: the state was saved, and some files of the recovery record that it no longer names are still on disk")

// Saved is the error of a [Save] for a step that goes on once the state is on disk. An error that wraps [ErrNotSwept] is said on
// w and Saved returns nil; any other error is returned.
func Saved(w io.Writer, err error) error {
	if errors.Is(err, ErrNotSwept) {
		_, _ = fmt.Fprintf(w, "%v\nThe next command that saves the owner state tries to delete them again.\n", err)
		return nil
	}
	return err
}

// Save writes s to the owner state in dir, atomically, and then deletes the files of the recovery record that s does not name.
// The caller holds the owner lock. It refuses an s that [State.validate] refuses before it writes, and a sweep that fails
// leaves the state saved with an error that wraps [ErrNotSwept].
func Save(dir string, s State) error {
	if err := s.validateToSave(); err != nil {
		return err
	}
	s.Version = stateVersion
	if s.Local() {
		s.Version = localStateVersion
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	if err := localstate.WriteFile(filepath.Join(dir, localstate.StateFile), append(raw, '\n')); err != nil {
		return err
	}
	if err := sweepRecovery(dir, s); err != nil {
		return fmt.Errorf("%w: %w", ErrNotSwept, err)
	}
	return nil
}

// Accepted records that the coordination service took doc, whose canonical bytes are raw, as the policy head, and drops each
// admin key of s that doc does not hold unless it is staged. What it clears is decided by doc and not by the state now, so
// that anything staged after doc was signed stays waiting for the publish that holds it.
func (s *State) Accepted(doc policydoc.Doc, raw []byte) {
	recorded := s.Head != nil
	s.Published, s.NewAccount, s.Head = true, false, &Head{Version: doc.Version, Hash: policydoc.Hash(raw), Threshold: doc.AdminThreshold}
	held := adminSecrets(doc)
	s.DroppedAdmins = slices.DeleteFunc(slices.Clone(s.DroppedAdmins), func(line string) bool { return held[secretID(line)] })
	kept := make([]Key, 0, len(s.Keys))
	for _, k := range s.Keys {
		id := secretID(k.Pub)
		if !k.Staged && !held[id] {
			if recorded {
				s.DroppedAdmins = append(s.DroppedAdmins, k.Pub)
			}
			continue
		}
		k.Staged = k.Staged && !held[id]
		kept = append(kept, k)
	}
	s.Keys = kept
	if id := secretID(s.ReadKey); s.ReadKeyStaged && id != "" {
		for _, r := range doc.ReadKeys.All() {
			s.ReadKeyStaged = s.ReadKeyStaged && secretID(r.Key) != id
		}
	}
	if s.Require == doc.AdminThreshold {
		s.Require = 0
	}
}

func adminSecrets(doc policydoc.Doc) map[string]bool {
	held := make(map[string]bool, doc.AdminKeys.Len())
	for _, a := range doc.AdminKeys.All() {
		held[secretID(a.Key)] = true
	}
	return held
}

var errKeyHeld = errors.New("the key is already one of this device's keys")

// add is the 1 place that decides whether the key of k may enter state.json; a key that [State.holds] is refused with
// [errKeyHeld]. The label is the caller's to refuse, and the caller saves.
func (s *State) add(k Key) error {
	if s.holds(k.Pub) {
		return errKeyHeld
	}
	s.Keys = append(s.Keys, k)
	return nil
}

// holds reports whether pub is the secret of an admin key of s or of its read key, by [sshsig.SecretID], so that a key
// and its FIDO twin are 1. The read key counts because it signs without a touch, so it must never become an admin key.
func (s *State) holds(pub string) bool {
	_, ok := s.holder(pub)
	return ok
}

func (s *State) holder(pub string) (name string, ok bool) {
	id := secretID(pub)
	switch {
	case id == "":
		return "", false
	case secretID(s.ReadKey) == id:
		return "this device's read key", true
	}
	if i := slices.IndexFunc(s.Keys, func(k Key) bool { return secretID(k.Pub) == id }); i >= 0 {
		return s.Keys[i].Label, true
	}
	return "", false
}

// ErrRecoveryKeyIsAnother is a state whose recovery key is 1 identity with another of its admin keys or with its read
// key, so that the first document would hold 1 key twice.
var ErrRecoveryKeyIsAnother = errors.New("a policy holds each key once, so nothing was signed. " + machine.SetUpAgain("to set up the account again with tlmaccess init owner"))

// CheckRecoveryKeys refuses s with [ErrRecoveryKeyIsAnother] when a recovery key is a key that the rest of s holds, by the
// rule of [State.holds]. The first publish runs it before it builds the first document, because a state that this device
// did not write has passed no [State.add].
func (s State) CheckRecoveryKeys() error {
	if label, other, clash := s.recoveryClash(); clash {
		return fmt.Errorf("the recovery key %s is the same key as %s, counting a key and its FIDO twin as 1, and %w", label, other, ErrRecoveryKeyIsAnother)
	}
	return nil
}

func (s State) recoveryClash() (label, other string, clash bool) {
	for i, r := range s.Keys {
		if r.Kind != kindRecovery {
			continue
		}
		rest := s
		rest.Keys = slices.Delete(slices.Clone(s.Keys), i, i+1)
		if other, ok := rest.holder(r.Pub); ok {
			return r.Label, other, true
		}
	}
	return "", "", false
}

func secretID(line string) string {
	k, err := names.KeyLine(line)
	if err != nil {
		return ""
	}
	return sshsig.SecretID(k)
}

// DroppedAdminKeys are the keys of [State.DroppedAdmins], parsed. A line that is no key is left out, so that a damaged state
// tells fewer documents apart and refuses more.
func (s State) DroppedAdminKeys() []ssh.PublicKey {
	out := make([]ssh.PublicKey, 0, len(s.DroppedAdmins))
	for _, line := range s.DroppedAdmins {
		if k, err := names.KeyLine(line); err == nil {
			out = append(out, k)
		}
	}
	return out
}

// PublicKeys are the admin keys that s records, staged ones included, parsed.
func (s *State) PublicKeys() ([]ssh.PublicKey, error) {
	out := make([]ssh.PublicKey, len(s.Keys))
	for i, k := range s.Keys {
		pub, err := names.KeyLine(k.Pub)
		if err != nil {
			return nil, fmt.Errorf("the public key recorded for %s: %w", k.Label, err)
		}
		out[i] = pub
	}
	return out, nil
}

// What owner setup can still lack, in the order that [State.SetupWaits] lists it and that `init owner --json` prints it.
// waitBackup is the recovery keys, under the name that version 1 of that document gave the backup key that they replace.
const (
	waitDeviceKey = "device-key"
	waitAccount   = "account-token"
	waitBackup    = "backup-key"
)

// SetupWaits lists what owner setup still lacks, in the order device-key, account-token, backup-key, and is empty (never nil)
// when nothing is. The device key is never a key that another device holds or a recovery key. The recovery keys are waited for
// while fewer keys than [recoveryLabels] are of kind recovery, so no setup reaches its first publish with fewer than 2.
func (s State) SetupWaits() []string {
	waits := make([]string, 0, 3)
	if !slices.ContainsFunc(s.Keys, Key.hasSigner) {
		waits = append(waits, waitDeviceKey)
	}
	if s.Tenant == "" {
		waits = append(waits, waitAccount)
	}
	recovery := 0
	for _, k := range s.Keys {
		if k.Kind == kindRecovery {
			recovery++
		}
	}
	if !s.Published && recovery < s.recoveryKeysNeeded() {
		waits = append(waits, waitBackup)
	}
	return waits
}

// recoveryKeysNeeded is how many recovery keys an owner setup of s makes before its first publish: 1 on a phone whose keys the
// app holds ([appReadKeyStore]), and the 2 of [recoveryLabels] on every other device.
func (s State) recoveryKeysNeeded() int {
	if s.ReadKeyStore == appReadKeyStore {
		return 1
	}
	return len(recoveryLabels)
}

func (s State) waitsFor(what string) bool { return slices.Contains(s.SetupWaits(), what) }

func (s *State) keyOf(label string, pub ssh.PublicKey) (Key, bool) {
	k := s.find(label)
	if k == nil || !sameKey(k.Pub, pub) {
		return Key{}, false
	}
	return *k, true
}

// sameKey is whether line, a key line of state.json, is the key pub, compared by encoding and not by spelling.
func sameKey(line string, pub ssh.PublicKey) bool {
	have, err := names.KeyLine(line)
	if err != nil {
		return false
	}
	return bytes.Equal(have.Marshal(), pub.Marshal())
}

func (s *State) find(label string) *Key {
	for i := range s.Keys {
		if s.Keys[i].Label == label {
			return &s.Keys[i]
		}
	}
	return nil
}
