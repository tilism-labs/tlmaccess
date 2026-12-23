// Package hostanchor is the enrolment anchor that `tlmaccess host add` writes to the standard input of `sudo -n tlmaccess-apply enroll`:
// who signs the server's first grants document, and where its sync process finds the coordinator. Its 1 rule of its own is that a
// key line has no comment.
package hostanchor

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const FormatVersion = 1

// MaxSize is the most bytes an anchor may have: 36 bare key lines of at most [names.MaxKeyLine] bytes, which have no comment
// and so nothing that JSON escapes, and a root certificate in PEM, with room to spare.
const MaxSize = 64 << 10

// MaxCA is the most bytes of coordinator_ca as written, which is tighter than the 16 KiB of the anchor's other strings,
// so that sync.json carries it whole.
const MaxCA = 8 << 10

var limits = canon.Limits{MaxBytes: MaxSize, MaxDepth: 2, MaxKey: 16, MaxString: 16 << 10, MaxEntries: bundle.MaxAdminKeys,
	MaxValues: 48, MaxHeld: 256 << 10}

// ErrAnchor is an anchor that cannot enrol a host. Its text names the field and never quotes a key.
var ErrAnchor = errors.New("hostanchor: not an enrolment anchor")

// Anchor is a decoded enrolment anchor. Every field has passed the check of the package that owns its rule.
type Anchor struct {
	Tenant, Server           string
	AdminKeys                []ssh.PublicKey
	Threshold                int
	BreakGlass, RecoveryKeys []ssh.PublicKey
	// Version is the lowest version that the first grants document may have, 0 for none.
	Version uint64
	// NoCoordinator is an account on no service: the owner pushes every document over ssh, and the host syncs with nothing.
	// It is said by its own field and never by a missing coordinator, so an anchor that lost its coordinator is refused. Coordinator
	// is then nil.
	NoCoordinator bool
	Coordinator   *svc.Service
	// CoordinatorCA is the root certificate in PEM that a ca-sha256 pin names, "" for a leaf pin. sync.json carries it as
	// given, since svc keeps only the parsed certificate.
	CoordinatorCA string
}

type file struct {
	AdminKeys      []string `bundle:"admin_keys"`
	BreakGlass     []string `bundle:"break_glass,omitempty"`
	CoordinatorCA  string   `bundle:"coordinator_ca,omitempty"`
	CoordinatorPin string   `bundle:"coordinator_pin,omitempty"`
	CoordinatorURL string   `bundle:"coordinator_url,omitempty"`
	NoCoordinator  bool     `bundle:"no_coordinator,omitempty"`
	RecoveryKeys   []string `bundle:"recovery_keys,omitempty"`
	Server         string   `bundle:"server"`
	Tenant         string   `bundle:"tenant"`
	Threshold      uint64   `bundle:"threshold"`
	V              uint64   `bundle:"v"`
	Version        uint64   `bundle:"version"`
}

// Decode reads an anchor and refuses, with [ErrAnchor], one that is not canonical, is of another format version, names a
// tenant that is not a lower-case UUID, holds a key line that does not parse or has a comment, has keys and a threshold that
// [bundle.NewAnchor] refuses, or describes a coordinator that [svc.New] refuses.
func Decode(b []byte) (Anchor, error) {
	var f file
	if _, err := canon.Decode(b, limits, &f); err != nil {
		return Anchor{}, fmt.Errorf("%w: %w", ErrAnchor, err)
	}
	a, err := f.anchor()
	if err != nil {
		return Anchor{}, fmt.Errorf("%w: %w", ErrAnchor, err)
	}
	return a, nil
}

func (f file) anchor() (Anchor, error) {
	caSize, err := canon.WrittenLen(f.CoordinatorCA)
	if err != nil {
		return Anchor{}, fmt.Errorf("coordinator_ca: %w", err)
	}
	switch {
	case f.V != FormatVersion:
		return Anchor{}, fmt.Errorf("format version %d, and this host reads %d", f.V, FormatVersion)
	case !readauth.ValidTenant(f.Tenant):
		return Anchor{}, fmt.Errorf("tenant %s is not a lower-case UUID", canon.Quote([]byte(f.Tenant)))
	case f.Threshold > bundle.MaxAdminKeys: // backs up NewAnchor's own check, which the int conversion below must not wrap past
		return Anchor{}, fmt.Errorf("threshold %d is above the %d keys that an anchor may hold", f.Threshold, bundle.MaxAdminKeys)
	case caSize > MaxCA:
		return Anchor{}, fmt.Errorf("coordinator_ca is %d bytes as written, over the %d that an anchor may carry", caSize, MaxCA)
	}
	a := Anchor{Tenant: f.Tenant, Server: f.Server, Threshold: int(f.Threshold), Version: f.Version, CoordinatorCA: f.CoordinatorCA}
	for _, l := range []struct {
		name  string
		lines []string
		keys  *[]ssh.PublicKey
	}{{"admin key", f.AdminKeys, &a.AdminKeys}, {"break-glass key", f.BreakGlass, &a.BreakGlass}, {"recovery key", f.RecoveryKeys, &a.RecoveryKeys}} {
		for i, line := range l.lines {
			k, err := names.KeyLine(line)
			if err != nil {
				return Anchor{}, fmt.Errorf("%s %d: %w", l.name, i, err)
			}
			// A bare line keeps the largest anchor inside MaxSize and inside the answer of a join, where a comment that
			// JSON escapes could double each of the 36 lines. KeyLine allows 1 spelling, so only a comment can differ.
			if line != keyLine(k) {
				return Anchor{}, fmt.Errorf("%s %d: %w", l.name, i, canon.Refuse(names.ErrKey, "the key line has a comment, and a key line of an anchor has none"))
			}
			*l.keys = append(*l.keys, k)
		}
	}
	if _, err := bundle.NewAnchor(a.Tenant, a.Server, a.AdminKeys, a.Threshold, a.BreakGlass, a.RecoveryKeys, a.Version); err != nil {
		return Anchor{}, err
	}
	if f.NoCoordinator {
		if f.CoordinatorURL != "" || f.CoordinatorPin != "" || f.CoordinatorCA != "" {
			return Anchor{}, errors.New("an anchor with no_coordinator names no coordinator")
		}
		a.NoCoordinator = true
		return a, nil
	}
	coord, err := svc.New(f.CoordinatorURL, f.CoordinatorPin, f.CoordinatorCA, "")
	if err != nil {
		return Anchor{}, fmt.Errorf("coordinator: %w", err)
	}
	a.Coordinator = coord
	return a, nil
}

func fileOf(a Anchor) (file, error) {
	if (a.Coordinator == nil) != a.NoCoordinator {
		return file{}, fmt.Errorf("%w: an anchor names a coordinator or says it has none, and not both", ErrAnchor)
	}
	if a.Threshold < 0 {
		return file{}, fmt.Errorf("%w: a threshold of %d is not a threshold", ErrAnchor, a.Threshold)
	}
	f := file{CoordinatorCA: a.CoordinatorCA, NoCoordinator: a.NoCoordinator, Server: a.Server, Tenant: a.Tenant,
		Threshold: uint64(a.Threshold), V: FormatVersion, Version: a.Version}
	if a.Coordinator != nil {
		f.CoordinatorPin, f.CoordinatorURL = a.Coordinator.Pin().String(), a.Coordinator.URL()
	}
	f.AdminKeys, f.BreakGlass, f.RecoveryKeys = keyLines(a.AdminKeys), keyLines(a.BreakGlass), keyLines(a.RecoveryKeys)
	return f, nil
}

// Encode is the bytes of a, which [Decode] reads back as a. It refuses what Decode would refuse, so that the client
// never sends an anchor that the host must turn away.
func Encode(a Anchor) ([]byte, error) {
	f, err := fileOf(a)
	if err != nil {
		return nil, err
	}
	b, err := canon.Encode(&f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAnchor, err)
	}
	if _, err := Decode(b); err != nil {
		return nil, err
	}
	return b, nil
}
