package keys

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// readState reads the owner state for a command that only looks at it. state.json is replaced as a whole, so such a
// command takes no lock and never waits on a key touch.
func (a Admin) readState() (State, error) {
	_, s, err := a.Owner()
	return s, err
}

// Owner returns the paths of this call and the owner state in them, for a command of another package. A machine with no admin
// key is refused.
func (a Admin) Owner() (p localstate.Paths, s State, err error) {
	p, err = a.paths()
	if err != nil {
		return localstate.Paths{}, State{}, err
	}
	s, err = Load(p.Owner)
	if err == nil && len(s.Keys) == 0 {
		err = errNoKeys
	}
	return p, s, err
}

func fingerprint(what, line string) (string, error) {
	pub, err := names.KeyLine(line)
	if err != nil {
		return "", fmt.Errorf("the public key recorded for %s: %w", what, err)
	}
	return ssh.FingerprintSHA256(pub), nil
}

func lastCheck(k Key) string {
	if k.Checked == 0 {
		return "never"
	}
	return time.Unix(k.Checked, 0).UTC().Format("2006-01-02 15:04 UTC")
}

// listVersion is the `v` of `key list --json`. A change to a key, a type or a meaning of it is the next version.
const listVersion = 1

// keyListing is what `tlmaccess key list` shows, as text and as `key list --json`. It holds public facts only, so no struct
// embeds [State], [Key] or signer.Config, and a key's signer, storage and file paths can't reach either form.
type keyListing struct {
	V         int         `json:"v"`
	SetUp     bool        `json:"set_up"`
	Account   *accountRow `json:"account"`
	ReadKey   *readKeyRow `json:"read_key"`
	AdminKeys []keyRow    `json:"admin_keys"`
}

type accountRow struct {
	Tenant  string `json:"tenant"`
	Service string `json:"service"`
	Pin     string `json:"pin"`
}

type readKeyRow struct {
	Fingerprint string `json:"fingerprint"`
}

type keyRow struct {
	Label       string  `json:"label"`
	Kind        string  `json:"kind"`
	Fingerprint string  `json:"fingerprint"`
	LastCheck   *string `json:"last_check"`
	Published   bool    `json:"published"`
	checked     string
}

func notSetUp() keyListing {
	return keyListing{V: listVersion, AdminKeys: []keyRow{}}
}

func validKind(kind string) bool { return slices.Contains(policydoc.AdminKinds(), kind) }

func (s State) checkedAccount() (accountRow, error) {
	if s.Tenant == "" {
		return accountRow{}, ErrNoAccount
	}
	acct, err := StoredAccount(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
	switch {
	case errors.Is(err, errNotAnAccount):
		return accountRow{}, fmt.Errorf("the tenant %s that this device records is not an account's: %w", canon.Quote([]byte(s.Tenant)), err)
	case err != nil:
		return accountRow{}, fmt.Errorf("the coordination service %s with the pin %s that this device records: %w",
			canon.Quote([]byte(s.CoordinatorURL)), canon.Quote([]byte(s.CoordinatorPin)), err)
	}
	return accountRow{Tenant: acct.Tenant, Service: acct.URL, Pin: acct.Pin}, nil
}

// row is the listing's row for k, and holds the text of an admin key to the grammar of its field. A refusal quotes the value
// clipped, so that no control character of an edited state reaches a terminal or a reader.
func (s State) row(k Key) (keyRow, error) {
	switch {
	case !names.ValidAccount(k.Label):
		return keyRow{}, fmt.Errorf("an admin key's label %s is not an account name", canon.Quote([]byte(k.Label)))
	case !validKind(k.Kind):
		return keyRow{}, fmt.Errorf("the kind %s of the admin key %s is not one of the 5 kinds of an admin key", canon.Quote([]byte(k.Kind)), k.Label)
	}
	fp, err := fingerprint(k.Label, k.Pub)
	if err != nil {
		return keyRow{}, err
	}
	r := keyRow{Label: k.Label, Kind: k.Kind, Fingerprint: fp, Published: s.Published && !k.Staged, checked: lastCheck(k)}
	if k.Checked != 0 {
		at := jsondoc.Time(time.Unix(k.Checked, 0))
		r.LastCheck = &at
	}
	return r, nil
}

// listing reads only the state: it opens no key file, runs no signer and makes no call, which is why it takes no
// [context.Context].
func (s State) listing() (keyListing, error) {
	l := keyListing{V: listVersion, SetUp: true, AdminKeys: make([]keyRow, 0, len(s.Keys))}
	switch acct, err := s.checkedAccount(); {
	case errors.Is(err, ErrNoAccount):
	case err != nil:
		return keyListing{}, err
	default:
		l.Account = &acct
	}
	if s.ReadKey != "" {
		fp, err := fingerprint("the read key", s.ReadKey)
		if err != nil {
			return keyListing{}, err
		}
		l.ReadKey = &readKeyRow{Fingerprint: fp}
	}
	for _, k := range s.Keys {
		r, err := s.row(k)
		if err != nil {
			return keyListing{}, err
		}
		l.AdminKeys = append(l.AdminKeys, r)
	}
	return l, nil
}

// List shows the account, the read key and each admin key: `tlmaccess key list`, or its JSON document with asJSON. With no
// admin key the text form is refused and the JSON form prints the not-set-up document and no error, so a program can
// tell an unset device from one that failed.
func (a Admin) List(asJSON bool) error {
	s, err := a.readState()
	if asJSON && errors.Is(err, errNoKeys) {
		return jsondoc.Write(a.Out, notSetUp())
	}
	if err != nil {
		return err
	}
	l, err := s.listing()
	if err != nil {
		return err
	}
	if asJSON {
		return jsondoc.Write(a.Out, l)
	}
	return a.printListing(l)
}

func (a Admin) printListing(l keyListing) error {
	fact := func(name, text string) { a.say(a.Out, "%-10s%s\n", name, text) }
	// An account with no service records a reserved URL and pin, which name no service, so the text leaves them out; the JSON
	// keeps them, as cmd/tlmaccess/JSON.md has it.
	if acct := l.Account; acct != nil && acct.Service == svc.LocalURL {
		fact("account", acct.Tenant)
		fact("service", "none, as this device runs the account")
	} else if acct != nil {
		fact("account", acct.Tenant)
		fact("service", acct.Service)
		fact("pin", acct.Pin)
	} else {
		fact("account", "none yet, waiting for the account token")
	}
	if l.ReadKey != nil {
		fact("read key", l.ReadKey.Fingerprint)
	} else {
		fact("read key", "none")
	}
	a.say(a.Out, "\n")
	tw := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	a.say(tw, "LABEL\tKIND\tFINGERPRINT\tLAST CHECK\tPOLICY\n")
	for _, r := range l.AdminKeys {
		policy := "unpublished"
		if r.Published {
			policy = "published"
		}
		a.say(tw, "%s\t%s\t%s\t%s\t%s\n", r.Label, r.Kind, r.Fingerprint, r.checked, policy)
	}
	return tw.Flush()
}

func (a Admin) Show(label string) error {
	s, err := a.readState()
	if err != nil {
		return err
	}
	k := s.find(label)
	if k == nil {
		return fmt.Errorf("no admin key is called %q. Run tlmaccess key list to see them", label)
	}
	r, err := s.row(*k)
	if err != nil {
		return err
	}
	a.say(a.Out, "label        %s\nkind         %s\nheld as      %s\nfingerprint  %s\nlast check   %s\npublic key   %s\n",
		r.Label, r.Kind, k.Storage, r.Fingerprint, r.checked, k.Pub)
	return nil
}

// Check runs the key-check challenge for the key called label, or for every key when label is empty, and records when each
// passes; a failure doesn't stop the others. A check of all keys passes by keys with no signer here and the offline recovery
// key, never opening its file, while a check that names one is refused or needs the file.
func (a Admin) Check(ctx context.Context, label string) error {
	return a.LockedState(func(p localstate.Paths, s *State) error {
		if label != "" && s.find(label) == nil {
			return fmt.Errorf("no admin key is called %q. Run tlmaccess key list to see them", label)
		}
		var failed []error
		for i := range s.Keys {
			k := &s.Keys[i]
			if label != "" && k.Label != label {
				continue
			}
			switch {
			case label == "" && !k.hasSigner():
				continue
			case k.otherDevices():
				failed = append(failed, fmt.Errorf("%s is a key whose signer is not on this device, which only its holder can check", k.Label))
				continue
			}
			a.say(a.Err, "Checking %s. Touch the key if it asks.\n", k.Label)
			if err := a.check(ctx, *k); err != nil {
				failed = append(failed, fmt.Errorf("%s did not pass: %w", k.Label, err))
				continue
			}
			k.Checked = a.Now().Unix()
			if err := Saved(a.Err, Save(p.Owner, *s)); err != nil {
				return err
			}
			a.say(a.Out, "%s passed.\n", k.Label)
		}
		return errors.Join(failed...)
	})
}

// LockedState reads the owner state of a machine that has keys and runs fn on it, holding the mode lock and then the
// owner lock while it runs.
func (a Admin) LockedState(fn func(p localstate.Paths, s *State) error) error {
	return a.lockedWith("", func(p localstate.Paths, s *State, _ *localstate.RetiredLock) error { return fn(p, s) })
}

// LockedRetired is [Admin.LockedState] that also holds the locks of the retired state directory dir, taken after the owner lock
// without a wait, so a held one is [localstate.ErrBusy] before anything is read. fn removes dir while they are held.
func (a Admin) LockedRetired(dir string, fn func(p localstate.Paths, s *State, retired *localstate.RetiredLock) error) error {
	return a.lockedWith(dir, fn)
}

// lockedWith is the 1 sequence of the locks and the state read, with the locks of the retired state directory retired last,
// when it is not "".
func (a Admin) lockedWith(retired string, fn func(p localstate.Paths, s *State, retired *localstate.RetiredLock) error) error {
	h, err := a.holdLocks(context.Background(), a.lockWait())
	if err != nil {
		return err
	}
	defer func() { _ = h.Release() }()
	var rl *localstate.RetiredLock
	if retired != "" {
		if rl, err = h.mode.LockRetired(retired); err != nil {
			return err
		}
		defer func() { _ = rl.Release() }()
	}
	s, err := a.readState()
	if err != nil {
		return err
	}
	return fn(h.Paths, &s, rl)
}

// HeldState is the owner state read under the mode lock and the owner lock, which it holds until Release, for a command
// whose steps run 1 by 1 under 1 lock. Each step saves State.
type HeldState struct {
	Paths localstate.Paths
	State *State
	mode  *localstate.ModeLock
	owner *localstate.OwnerLock
}

// HoldState takes the mode lock and then the owner lock and reads the state, holding the locks across calls. Another
// command's lock that outlasts [Admin.LockWait] is [localstate.ErrBusy]. The caller releases the locks with
// [HeldState.Release], and an error releases them here.
func (a Admin) HoldState() (*HeldState, error) {
	return a.HoldStateWithin(context.Background(), a.lockWait())
}

// HoldStateWithin is [Admin.HoldState] that waits for another command's lock for wait, or until ctx ends, in place of
// [Admin.LockWait]. A wait of 0 tries once. A lock that is held for all of the wait is [localstate.ErrBusy], and the end of ctx
// is returned as its cause.
func (a Admin) HoldStateWithin(ctx context.Context, wait time.Duration) (*HeldState, error) {
	h, err := a.holdLocks(ctx, wait)
	if err != nil {
		return nil, err
	}
	s, err := a.readState()
	if err != nil {
		_ = h.Release()
		return nil, err
	}
	h.State = &s
	return h, nil
}

const (
	// DefaultLockWait is how long a command waits for another command's lock before it ends at [localstate.ErrBusy]. It is
	// short so that a command stuck on a service that doesn't answer ends the wait at the busy error that the apps already
	// retry on.
	DefaultLockWait = 5 * time.Second
	lockPoll        = 50 * time.Millisecond
)

func (a Admin) lockWait() time.Duration {
	if a.LockWait == 0 {
		return DefaultLockWait
	}
	return a.LockWait
}

// holdLocks tries both locks together again every [lockPoll] for at most wait, so the mode lock is never held while the owner lock is waited for; a lock held all of the wait is [localstate.ErrBusy]. A
// command that holds the locks must not take them again, or it would wait on itself until the bound ran out.
func (a Admin) holdLocks(ctx context.Context, wait time.Duration) (*HeldState, error) {
	p, err := a.paths()
	if err != nil {
		return nil, err
	}
	if wait <= 0 {
		return takeLocks(p)
	}
	waiting, stop := context.WithTimeoutCause(ctx, wait, localstate.ErrBusy)
	defer stop()
	h, err := localstate.RetryBusy(waiting, lockPoll, "the owner lock", func() (*HeldState, error) { return takeLocks(p) })
	if errors.Is(err, localstate.ErrBusy) {
		return nil, localstate.ErrBusy
	}
	return h, err
}

// takeLocks takes the mode lock and then the owner lock, each without waiting, and releases the first when the second
// fails.
func takeLocks(p localstate.Paths) (*HeldState, error) {
	ml, err := localstate.LockMode(p)
	if err != nil {
		return nil, err
	}
	ol, err := ml.LockOwner(p)
	if err != nil {
		_ = ml.Release()
		return nil, err
	}
	return &HeldState{Paths: p, mode: ml, owner: ol}, nil
}

// Release ends the owner lock and then the mode lock, in the order opposite to their taking.
func (h *HeldState) Release() error { return errors.Join(h.owner.Release(), h.mode.Release()) }

// lockedKeyChange is [Admin.LockedState] that refuses while a signed pair waits for the coordination service or a change
// waits for more of the head's admin keys, or when that can't be told. The pair was signed for the keys as they were, so a
// key change could wedge its recovery or slip in under its approval.
func (a Admin) lockedKeyChange(fn func(p localstate.Paths, s *State) error) error {
	return a.LockedState(func(p localstate.Paths, s *State) error {
		switch waits, err := localstate.PendingPublishExists(p.Owner); {
		case err != nil:
			return err
		case waits:
			return fmt.Errorf("a signed policy waits in %s, for the coordination service or for more of your admin keys, and your keys can't change until it is accepted or cancelled. Run tlmaccess publish to send it, or tlmaccess change cancel to drop it", filepath.Join(p.Owner, localstate.PendingPublishFile))
		}
		return fn(p, s)
	})
}
