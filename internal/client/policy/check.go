// Package policy reads the owner's policy.yaml and compiles it into the policy document and the grants documents. [Check] runs [Decode], [Compile] and [CompileGrants] for `tlmaccess check` and adds warnings
// about sudo commands that can open a shell.
package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/svc/dial"
)

const FileName = "policy.yaml"

// Finding is 1 problem in the file, printed as `policy.yaml:LINE: MESSAGE`, with Line 1-based. A warning never stops
// `publish`, and `check` exits 3 for it unless the owner dismissed it (see [Dismissals]).
type Finding struct {
	Line      int
	Message   string
	Warning   bool
	Dismissed bool
}

func (f Finding) String() string {
	if f.Warning {
		return fmt.Sprintf("%s:%d: warning: %s", FileName, f.Line, f.Message)
	}
	return fmt.Sprintf("%s:%d: %s", FileName, f.Line, f.Message)
}

// Check returns the findings of data, a policy.yaml, in the order of their lines: the decoder's, or when it has none, the
// policy compile's, or when that has none, the grants compile's, with the warnings about sudo commands that can open a
// shell.
func Check(data []byte, s Sources, heads map[string]Head, hidden Dismissals) []Finding {
	return analyse(data, s, heads).findings(hidden)
}

// analysis is what [Check], [CompileData] and [Dismiss] share, so that all 3 name a flagged command and sign a document by the same compile.
// Its documents mean something only when [hasError] is false for the findings.
type analysis struct {
	found   []Finding
	escapes []escapeGroup
	grants  []HostGrants
	doc     policydoc.Doc
	raw     []byte
}

func analyse(data []byte, s Sources, heads map[string]Head) analysis {
	f, found := Decode(data)
	if len(found) > 0 {
		return analysis{found: found}
	}
	doc, raw, err := Compile(f, s)
	if err != nil {
		return analysis{found: []Finding{f.compileFinding(err)}}
	}
	docs, found := CompileGrants(f, doc, heads)
	return analysis{found: found, escapes: f.shellEscapes(docs), grants: docs, doc: doc, raw: raw}
}

func (a analysis) findings(hidden Dismissals) []Finding {
	found := slices.Clone(a.found)
	for _, g := range a.escapes {
		found = append(found, g.finding(hidden))
	}
	slices.SortStableFunc(found, func(x, y Finding) int { return x.Line - y.Line })
	return found
}

func hasError(found []Finding) bool {
	return slices.ContainsFunc(found, func(f Finding) bool { return !f.Warning })
}

// CheckFile reads 1 byte past [MaxFileBytes], so that the decoder sees a file over the cap.
func CheckFile(path string, s Sources, heads map[string]Head, hidden Dismissals) ([]Finding, error) {
	data, err := readCapped(path)
	if err != nil {
		return nil, err
	}
	return Check(data, s, heads, hidden), nil
}

var ErrRefused = errors.New("policy: the file has errors")

// ReadFile reads the policy file at path, up to 1 byte past [MaxFileBytes] so that a file over the cap is refused by the
// decoder. A publish reads the file once with this, so the count of its servers and its compile come from the same bytes.
func ReadFile(path string) ([]byte, error) { return readCapped(path) }

type Compiled struct {
	Doc    policydoc.Doc
	Raw    []byte
	Grants []HostGrants
}

// CompileData is [Check] for a publish: it returns the findings of data and what the owner signs for it. A file with an error finding has nothing to sign,
// and the error is [ErrRefused] with the findings still returned.
func CompileData(data []byte, s Sources, heads map[string]Head, hidden Dismissals) (Compiled, []Finding, error) {
	a := analyse(data, s, heads)
	found := a.findings(hidden)
	if hasError(found) {
		return Compiled{}, found, ErrRefused
	}
	return Compiled{Doc: a.doc, Raw: a.raw, Grants: a.grants}, found, nil
}

// standInTenant is the all-zero tenant ID, which [OwnerSources] gives a policy that no coordinator has a tenant for. No real tenant
// has it.
const standInTenant = "00000000-0000-0000-0000-000000000000"

// OwnerSources are the sources that `tlmaccess check --offline` has: the admin keys at a threshold of 1, this device's read key, and
// new stand-ins for the head's fields, so it can't judge a pair of grants that give the same access ([Sources.HeadUnknown]).
// `publish` checks the file against the real head.
func OwnerSources(s keys.State) (Sources, error) {
	sync, err := newKeyLine()
	if err != nil {
		return Sources{}, err
	}
	ca, err := newKeyLine()
	if err != nil {
		return Sources{}, err
	}
	out := ownedSources(s)
	out.Tenant, out.Expires = standInTenant, 1
	out.RoutineCA, out.RoutineCAOperator = ca, names.OperatorCustomer
	out.SyncKeys = policydoc.NewList(sync)
	out.HeadUnknown = true
	return out, nil
}

// FirstSources are the sources of an account's first policy, taken only from the owner state: the tenant, the
// coordination service the account's token named, the console that it named if it did, the device's keys at a threshold
// of 1, and an expiry of life from now.
//
// root is the root verified on a handshake of this run and comes from nowhere else; it is the zero value for a leaf pin.
func FirstSources(s keys.State, root dial.VerifiedRoot, now time.Time, life time.Duration) Sources {
	out := ownedSources(s)
	out.Tenant, out.Expires = s.Tenant, now.Add(life).Unix()
	// An account on no service names none, so no signed document carries the reserved local name.
	if !s.Local() {
		out.Services = policydoc.Services{CoordinatorURL: s.CoordinatorURL, CoordinatorPin: s.CoordinatorPin, CoordinatorRoot: root.PEM()}
	}
	out.Carried.ConsoleURL = s.ConsoleURL
	return out
}

var ErrNotFirst = errors.New("policy: not the first policy of this owner state")

// CheckFirst holds doc to the first policy that src makes: it names no server, because the first publish has no narrowing
// or sync key for one. The error wraps [ErrNotFirst].
func CheckFirst(doc policydoc.Doc, raw []byte, src Sources) error {
	if n := doc.Hosts.Len(); n > 0 {
		return fmt.Errorf("%w: it names %d servers, and a first policy has none. Publish it with the line hosts: {}, and add each server with tlmaccess host add once the policy is published", ErrNotFirst, n)
	}
	if err := CheckCurrent(doc, raw, src); err != nil {
		return fmt.Errorf("%w: %w", ErrNotFirst, err)
	}
	return nil
}

var ErrNotCurrent = errors.New("its tenant, chain link, service or keys are not the ones that this device holds now")

// CheckCurrent holds doc, whose canonical bytes are raw, to src: apart from its expiry, it must hold exactly the fields
// that src sets, so that a policy made before the owner state or the head changed is not taken for the state's. The
// error is [ErrNotCurrent].
func CheckCurrent(doc policydoc.Doc, raw []byte, src Sources) error {
	want := doc
	src.setOn(&want)
	want.Expires = doc.Expires
	got, err := policydoc.Encode(&want)
	if err != nil || !bytes.Equal(got, raw) {
		return ErrNotCurrent
	}
	return nil
}

func ownedSources(s keys.State) Sources {
	admin := make([]policydoc.AdminKey, len(s.Keys))
	for i, k := range s.Keys {
		admin[i] = policydoc.AdminKey{Key: k.Pub, Label: k.Label, Kind: k.Kind}
	}
	out := Sources{Version: 1, AdminKeys: policydoc.NewList(admin...), AdminThreshold: keys.FirstThreshold, NoService: s.Local()}
	if s.ReadKey != "" && len(s.Keys) > 0 {
		out.ReadKeys = policydoc.NewList(policydoc.ReadKey{Key: s.ReadKey, Device: s.FirstPolicyDevice(), SealKey: s.SealKey})
	}
	return out
}

func newKeyLine() (string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", fmt.Errorf("policy: %w", err)
	}
	k, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		return "", fmt.Errorf("policy: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), nil
}
