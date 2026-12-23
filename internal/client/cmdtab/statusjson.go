package cmdtab

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/changes"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
	"github.com/tilism-labs/tlmaccess/pkg/names"
)

// statusVersion is the `v` of `status --json`. A change to a key, a type or a meaning of it is the next version.
const statusVersion = 2

// stopRemoved is the `stop` of a device that the service refused because the head no longer holds its read key.
const stopRemoved = "removed"

// stopNotKnown is the `stop` of a device whose read the service refused as `unauthenticated` in its own error body, which it
// answers every device of a tenant that it no longer holds.
const stopNotKnown = "not-known"

// statusDoc is the document that `status --json` prints. Its lists are never nil, so that an empty one is `[]`.
type statusDoc struct {
	V          int            `json:"v"`
	SetUp      bool           `json:"set_up"`
	Account    *statusAccount `json:"account"`
	CheckedAt  string         `json:"checked_at"`
	Policy     *statusPolicy  `json:"policy"`
	Devices    []statusDevice `json:"devices"`
	Servers    []statusServer `json:"servers"`
	KeptChange *statusKept    `json:"kept_change"`
	// WaitingFor is what the app must do before the document shows more, and is never nil: "republish" at a lapsed head, "follow"
	// for a device that stored no head and could not learn what the service holds.
	WaitingFor []string `json:"waiting_for"`
	// Retry is why a device that stored no head could not learn it, and nil unless WaitingFor holds "follow".
	Retry *string `json:"retry"`
	// Recovery is that a recovery started this device's owner mode and is not done, and nil otherwise. It is set whether or not
	// SetUp is.
	Recovery *statusRecovery       `json:"recovery"`
	Removing *statusRemoving       `json:"removing"`
	Restore  []publish.RestoreItem `json:"restore"`
	// Retired is the state directories that a recovery with --fresh-state retired on this device, never nil, and empty while
	// Policy is nil.
	Retired []statusRetired `json:"retired"`
	// SignIns are the sign-ins that opened console sessions, newest first, nil while Account is, and not listed while status
	// read no log.
	SignIns *statusSignIns `json:"sign_ins"`
	// SignIn is the account's sign-in methods as this device judged them, nil while Account is, and not listed while status
	// read no list.
	SignIn    *statusSignInList `json:"sign_in"`
	Console   *string           `json:"console"`
	SignOuts  *statusSignOuts   `json:"sign_outs"`
	RoutineCA *statusRoutineCA  `json:"routine_ca"`
	Stop      *string           `json:"stop"`
}

type statusRetired struct {
	Dir       string `json:"dir"`
	Since     string `json:"since"`
	Removable bool   `json:"removable"`
}

// statusSignIns is the `sign_ins` of [statusDoc]: Listed is false when status read no log, and then Entries is empty.
type statusSignIns struct {
	Listed  bool           `json:"listed"`
	Entries []statusSignIn `json:"entries"`
}

// statusSignIn is an entry of `sign_ins`, whose method fields are null when the row can't be read. They take the names
// of owner.proto's SignInMethod, so that it names a method as `sign_in` does.
type statusSignIn struct {
	SignedInAt string  `json:"signed_in_at"`
	SessionID  string  `json:"session_id"`
	Readable   bool    `json:"readable"`
	ID         *string `json:"id"`
	Kind       *string `json:"kind"`
	methodDisplay
}

// methodDisplay puts a method's display in the 1 key of its kind and null in the other 2. They are plain JSON strings
// because each grammar is printable ASCII that a check holds on the wire, and a grammar that ever admits more makes them
// Go-quoted.
type methodDisplay struct {
	Email        *string `json:"email"`
	Login        *string `json:"login"`
	PasskeyLabel *string `json:"passkey_label"`
}

// displayOf puts display in the key that [names.DisplayOf] gives kind. A kind that names.DisplayOf doesn't know shows none
// of the 3, so that its display is never passed off as an email.
func displayOf(kind, display string) methodDisplay {
	switch names.DisplayOf(kind) {
	case names.DisplayEmail:
		return methodDisplay{Email: orNull(display)}
	case names.DisplayLogin:
		return methodDisplay{Login: orNull(strings.TrimPrefix(display, "@"))}
	case names.DisplayLabel:
		return methodDisplay{PasskeyLabel: orNull(display)}
	case names.DisplayNone:
		return methodDisplay{}
	}
	return methodDisplay{}
}

// newStatusSignIns is not listed when the service didn't list them, and otherwise has 1 entry for each of
// [publish.Status.SignIns], in its order.
func newStatusSignIns(s publish.Status) *statusSignIns {
	out := &statusSignIns{Listed: s.SignInsUnlisted == "", Entries: []statusSignIn{}}
	if !out.Listed {
		return out
	}
	for _, in := range s.SignIns {
		item := statusSignIn{SignedInAt: jsondoc.Time(in.At), SessionID: canon.Quote([]byte(in.SessionID)), Readable: in.Readable}
		if in.Readable {
			item.ID, item.Kind, item.methodDisplay = &in.MethodID, &in.Method, displayOf(in.Method, in.Identity)
		}
		out.Entries = append(out.Entries, item)
	}
	return out
}

// statusSignOuts is the `sign_outs` of [statusDoc]: Listed is false when status read no log or the service's page was
// refused, and then Entries is empty and never nil.
type statusSignOuts struct {
	Listed  bool            `json:"listed"`
	Entries []statusSignOut `json:"entries"`
}

// statusSignOut's two IDs are spelt as `sign_ins`' session_id is, so that a reader matches them by equality.
type statusSignOut struct {
	EndedAt          string `json:"ended_at"`
	SessionID        string `json:"session_id"`
	EndedByKey       string `json:"ended_by_key"`
	EndedBySessionID string `json:"ended_by_session_id"`
}

// newStatusSignOuts is not listed when the service didn't list them, and otherwise has 1 entry for each of
// [publish.Status.SignOuts], in its order.
func newStatusSignOuts(s publish.Status) *statusSignOuts {
	out := &statusSignOuts{Listed: s.SignOutsListed, Entries: []statusSignOut{}}
	if !out.Listed {
		return out
	}
	for _, e := range s.SignOuts {
		out.Entries = append(out.Entries, statusSignOut{
			EndedAt: jsondoc.Time(e.At), SessionID: canon.Quote([]byte(e.SessionID)),
			EndedByKey: e.ByKey, EndedBySessionID: canon.Quote([]byte(e.BySession)),
		})
	}
	return out
}

type statusRecovery struct {
	Unfinished bool   `json:"unfinished"`
	Posted     bool   `json:"posted"`
	Form       string `json:"form"`
}

type statusRemoving struct {
	Label string   `json:"label"`
	Keep  []string `json:"keep"`
}

type statusAccount struct {
	Tenant  string `json:"tenant"`
	Service string `json:"service"`
	Pin     string `json:"pin"`
}

// statusKept: ID is what `tlmaccess change cancel` takes. Refused is nil for a pair that no refusal has reached.
type statusKept struct {
	ID      string  `json:"id"`
	Version uint64  `json:"version"`
	Hash    string  `json:"hash"`
	Refused *string `json:"refused"`
}

const waitRepublish = "republish"

const waitFollow = "follow"

// The words of `retry`. A reader treats a word that it doesn't know as [retryService].
const (
	retryService      = "service"
	retryCannotVerify = "cannot-verify"
)

// retryWord is [retryCannotVerify] for a signature that this device could not check to a verdict, and [retryService]
// for every other cause.
func retryWord(u *publish.Unlearned) string {
	if u.CannotVerify {
		return retryCannotVerify
	}
	return retryService
}

type statusPolicy struct {
	Version uint64 `json:"version"`
	Hash    string `json:"hash"`
}

type statusDevice struct {
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
}

type statusServer struct {
	Name            string          `json:"name"`
	Tags            []string        `json:"tags"`
	HostKey         string          `json:"host_key"`
	Pin             string          `json:"pin"`
	State           publish.State   `json:"state"`
	ExpectedVersion *uint64         `json:"expected_version"`
	Report          *statusReport   `json:"report"`
	Looks           []statusFinding `json:"looks"`
	Info            []statusFinding `json:"info"`
	CAReady         bool            `json:"ca_ready"`
}

// statusRoutineCA is the `routine_ca` of [statusDoc]: Operator is a [publish.CAOperator], and Server is the holder's name for
// the operator `server` and null for every other.
type statusRoutineCA struct {
	Operator publish.CAOperator `json:"operator"`
	Server   *string            `json:"server"`
}

type statusReport struct {
	ReportedAt     string  `json:"reported_at"`
	AppliedVersion *uint64 `json:"applied_version"`
}

type statusFinding struct {
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Text    string `json:"text"`
}

// statusJSON prints the document in 1 write after [publish.Publisher.Status] has finished, so that a failure of Status leaves stdout
// empty. A machine that is not set up (setUp false) prints the document of no account and reads nothing. A lapsed head, or a device
// that stored no head and could not learn what the service holds, is [ExitLook] with its reason on stderr.
func (c *Call) statusJSON(ctx context.Context, paths localstate.Paths, setUp bool, recovery *statusRecovery, readOwner func(context.Context, *Call) (publish.Status, error)) error {
	if !setUp {
		doc := emptyStatusDoc(c.adminFor().Now())
		doc.Recovery = recovery
		return jsondoc.Write(c.Stdout, doc)
	}
	status, err := c.readOwner(ctx, paths, readOwner)
	switch {
	case coordinator.Removed(err):
		return c.stoppedStatus(paths, stopRemoved, coordinator.ErrRemoved)
	case coordinator.NotKnown(err):
		return c.stoppedStatus(paths, stopNotKnown, err)
	case err != nil:
		return err
	}
	if err := jsondoc.Write(c.Stdout, newStatusDoc(status)); err != nil {
		return err
	}
	switch {
	case status.Expired != "":
		return &ExitError{ExitLook, errors.New(status.Expired)}
	case status.Unlearned != nil:
		return &ExitError{ExitLook, errors.New(status.Unlearned.Reason)}
	}
	return nil
}

// stoppedStatus ends `status --json` for a device that the service refused as removed or no longer knows: the document of a
// complete setup with nothing judged and that stop, then end, which is exit 1. The device can't check either claim, because it
// can't read the head, so it erases nothing.
func (c *Call) stoppedStatus(paths localstate.Paths, stop string, end error) error {
	s, err := keys.Load(paths.Owner)
	if err != nil {
		return err
	}
	acct, err := keys.StoredAccount(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
	if err != nil {
		return err
	}
	doc := emptyStatusDoc(c.adminFor().Now())
	doc.setAccount(acct)
	doc.Stop = &stop
	if err := jsondoc.Write(c.Stdout, doc); err != nil {
		return err
	}
	return end
}

// emptyStatusDoc is the document of a machine that is not set up, with every list empty and not nil.
func emptyStatusDoc(at time.Time) statusDoc {
	return statusDoc{
		V: statusVersion, CheckedAt: jsondoc.Time(at), Devices: []statusDevice{}, Servers: []statusServer{}, WaitingFor: []string{},
		Restore: []publish.RestoreItem{}, Retired: []statusRetired{},
	}
}

// setAccount is the 1 setter of `account`, so `sign_ins`, `sign_in` and `sign_outs` are null exactly while `account` is.
func (doc *statusDoc) setAccount(acct keys.Account) {
	doc.SetUp = true
	doc.Account = &statusAccount{Tenant: acct.Tenant, Service: acct.URL, Pin: acct.Pin}
	doc.SignIns, doc.SignIn = &statusSignIns{Entries: []statusSignIn{}}, notListedSignIn()
	doc.SignOuts = &statusSignOuts{Entries: []statusSignOut{}}
}

// newStatusDoc is the document of an owner whose setup is complete. When s has no head, a lapsed one
// ([publish.Status.Expired]) or one it could not learn ([publish.Status.Unlearned]), the document has no policy, no device and
// no server.
func newStatusDoc(s publish.Status) statusDoc {
	doc := emptyStatusDoc(s.At)
	doc.setAccount(s.Account)
	doc.Console = orNull(s.Console)
	if s.Kept != nil {
		doc.KeptChange = &statusKept{ID: s.Kept.ID, Version: s.Kept.Version, Hash: s.Kept.Hash}
		if s.Kept.Refused != changes.NotRefused {
			word := string(s.Kept.Refused)
			doc.KeptChange.Refused = &word
		}
	}
	if s.Removing != nil {
		doc.Removing = &statusRemoving{Label: s.Removing.Label, Keep: append([]string{}, s.Removing.Keep...)}
	}
	if s.Expired != "" {
		doc.WaitingFor = []string{waitRepublish}
		return doc
	}
	if s.Unlearned != nil {
		word := retryWord(s.Unlearned)
		doc.WaitingFor, doc.Retry = []string{waitFollow}, &word
		return doc
	}
	if s.Head == nil {
		return doc
	}
	if s.Restore != nil {
		doc.Restore = s.Restore
	}
	for _, r := range s.Retired {
		doc.Retired = append(doc.Retired, statusRetired{Dir: r.Dir, Since: jsondoc.Time(r.Since), Removable: r.Removable})
	}
	doc.Policy = &statusPolicy{Version: s.Head.Version, Hash: s.Head.Hash}
	doc.RoutineCA = newStatusRoutineCA(s.RoutineCA)
	doc.SignIns = newStatusSignIns(s)
	doc.SignIn = newStatusSignInList(s)
	doc.SignOuts = newStatusSignOuts(s)
	for _, a := range s.Head.Admins {
		doc.Devices = append(doc.Devices, statusDevice(a))
	}
	for _, l := range s.Servers {
		if l.Listed {
			doc.Servers = append(doc.Servers, newStatusServer(l))
		}
	}
	return doc
}

// newStatusRoutineCA: a status that judged no holder prints null, which a reader never takes for a signer.
func newStatusRoutineCA(ca *publish.RoutineCA) *statusRoutineCA {
	if ca == nil {
		return nil
	}
	return &statusRoutineCA{Operator: ca.Operator, Server: orNull(ca.Server)}
}

const pinNone = "none"

func pinWord(pin hosts.Pin) string {
	if pin == "" {
		return pinNone
	}
	return string(pin)
}

func newStatusServer(l publish.ServerLine) statusServer {
	s := statusServer{
		Name: l.Name, Tags: l.Tags, HostKey: l.HostKey, Pin: pinWord(l.PinKind), State: l.State, ExpectedVersion: l.ExpectedVersion,
		Looks: findings(l.LookFindings), Info: findings(l.InfoFindings), CAReady: l.CAReady,
	}
	if l.Report != nil {
		s.Report = &statusReport{ReportedAt: jsondoc.Time(l.Report.At), AppliedVersion: l.Report.Applied}
	}
	return s
}

func findings(fs []enrol.Finding) []statusFinding {
	out := make([]statusFinding, 0, len(fs))
	for _, f := range fs {
		out = append(out, statusFinding{Kind: f.Kind, Subject: f.Subject, Text: f.Text})
	}
	return out
}

// statusSignInList is the `sign_in` of [statusDoc]. ProvidersOn is null when the list was not read, so that no reader
// shows a switch for a state that this device didn't read.
type statusSignInList struct {
	Listed      bool                 `json:"listed"`
	ProvidersOn *bool                `json:"providers_on"`
	Methods     []statusSignInMethod `json:"methods"`
	Warning     bool                 `json:"warning"`
}

type statusSignInMethod struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	methodDisplay
	SignedBy    *string `json:"signed_by"`
	SignedByKey *string `json:"signed_by_key"`
	AddedAt     string  `json:"added_at"`
}

func notListedSignIn() *statusSignInList { return &statusSignInList{Methods: []statusSignInMethod{}} }

func newStatusSignInList(s publish.Status) *statusSignInList {
	if s.SignIn == nil || !s.SignIn.Listed {
		return notListedSignIn()
	}
	on := s.SignIn.ProvidersOn
	out := &statusSignInList{Listed: true, ProvidersOn: &on, Warning: s.SignIn.Warning, Methods: []statusSignInMethod{}}
	for _, m := range s.SignIn.Methods {
		item := statusSignInMethod{ID: m.ID, Kind: m.Kind, Status: m.Status, AddedAt: jsondoc.Time(m.AddedAt),
			methodDisplay: methodDisplay{Email: orNull(m.Email), Login: orNull(m.Login), PasskeyLabel: orNull(m.PasskeyLabel)}}
		if m.Status == publish.MethodSigned {
			item.SignedByKey = &m.SignedByKey
			if m.SignedBy != "" {
				item.SignedBy = &m.SignedBy
			}
		}
		out.Methods = append(out.Methods, item)
	}
	return out
}
