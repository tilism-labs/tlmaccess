// Package hosts is the owner's record, hosts.json, of the servers it has enrolled and the host keys it pinned. The store
// does not verify key_doc or host_cert and only checks delegate_key's shape, so a caller must not treat a value read here
// as checked.
package hosts

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/pkg/names"
)

const File = "hosts.json"

const version = 1

// maxFile bounds the read of the file, so that a file that something else has filled can't cost the read.
const maxFile = 16 << 20

// ErrInvalid is a file that this tlmaccess does not read, or a store that it would not write. Its text says which host and
// which rule.
var ErrInvalid = errors.New("hosts: the host store is not valid")

// Pin is how the owner came to trust a host's key.
type Pin string

const (
	// PinKnownHosts is a key that the owner's own known_hosts authenticated the first session with.
	PinKnownHosts Pin = "known-hosts"
	// PinFingerprint is a key that matched the fingerprint the owner gave.
	PinFingerprint Pin = "fingerprint"
	// PinFirstUse is a key that the owner accepted at a y/N prompt with nothing to check it against.
	PinFirstUse Pin = "first-use"
	// PinHostCert is a key taken from the host certificate in the head's grants document, after the document's chain was
	// verified under the head's admin keys and the certificate passed hostcert.CheckHostCert, on a device with no pin, and
	// once the host's fresh report showed that it runs that document.
	PinHostCert Pin = "host-cert"
	// PinCode is a key taken from the offer of a host join, whose PAKE under the code that the owner typed binds the offer's
	// host_pub once Ta verifies.
	PinCode Pin = "code"
)

func (p Pin) known() bool {
	switch p {
	case PinKnownHosts, PinFingerprint, PinFirstUse, PinHostCert, PinCode:
		return true
	}
	return false
}

// Vouches reports whether a key pinned this way may be certified. A host certificate is trusted by every agent, so only a
// pin that the owner's known_hosts, a given fingerprint, a verified host certificate or a host join's code authenticated
// gets one.
func (p Pin) Vouches() bool {
	return p == PinKnownHosts || p == PinFingerprint || p == PinHostCert || p == PinCode
}

// VouchesAlone reports whether a key pinned this way is vouched for by the owner's own check, the owner's known_hosts or a
// given fingerprint, with nothing of the head or of the host. Only such pins may lack a report key ([Host.ReportKey]).
func (p Pin) VouchesAlone() bool { return p == PinKnownHosts || p == PinFingerprint }

// Host is the record of 1 enrolled server. The json tags are how [Load] reads it and the bundle tags are how [Save] writes
// it, in canonical JSON.
type Host struct {
	// Key is the pinned key line of sshd's host key, an ssh-ed25519 key, which the pin and the host certificate are about.
	Key string `json:"key" bundle:"key"`
	// ReportKey is the host's report key, an ecdsa-sha2-nistp384 key line, tlmaccess's own and not sshd's. Only a pin that
	// [Pin.VouchesAlone] may lack it, and the host then stays unreported until a document that counts and is newer than the floor
	// names its key.
	ReportKey string `json:"report_key,omitempty" bundle:"report_key,omitempty"`
	Pin       Pin    `json:"pin" bundle:"pin"`
	// KeyDoc is the kept host key document and its signature, nil for a host that has none. A record with no ReportKey always
	// has one, which holds only the floor.
	KeyDoc *KeptKeyDoc `json:"key_doc,omitempty" bundle:"key_doc,omitempty"`
	// HostCert is the certificate line that every grants document of the host carries. It is empty for a pin that does not
	// vouch for the key.
	HostCert string `json:"host_cert,omitempty" bundle:"host_cert,omitempty"`
	// DelegateKey is the host's delegate public key, an ecdsa-sha2-nistp256 key line, which only that host's delegation names.
	// A record with none is no record of the host's delegate key ([Hosts.DelegateKeys]).
	DelegateKey string `json:"delegate_key,omitempty" bundle:"delegate_key,omitempty"`
	EnrolledAt  int64  `json:"enrolled_at" bundle:"enrolled_at"`
	// RolledBack is that the host confirmed its rollback to a `host remove` of this device, so it no longer takes the owner
	// certificate. A `host remove` that finds it set skips the rollback and every ssh, and publishes the removal.
	RolledBack bool `json:"rolled_back,omitempty" bundle:"rolled_back,omitempty"`
}

// KeptKeyDoc is a host key document as the owner's device keeps it, the `key_doc` object of hosts.json. Doc and Sig are
// the bytes that were uploaded, so a reader verifies Sig over Doc as they stand.
type KeptKeyDoc struct {
	Doc string `json:"doc" bundle:"doc"`
	// Sig is the armored SSHSIG over Doc, in the namespace tlmaccess-host-key.
	Sig string `json:"sig" bundle:"sig"`
	// Floor is the ts of the document that the coordinator took. It is kept apart from Doc because a floor outlives its
	// document: a Doc that no longer reads or verifies is trusted for nothing, but only a document with a ts above Floor
	// replaces it.
	Floor uint64 `json:"floor" bundle:"floor"`
	// HeadVersion is the version of the verified head that the document was kept under: when this device kept it, not which
	// install it belongs to, so a re-vouch also needs the document's ts to be after the version that dropped the host. 0 is
	// a record written before the field, which counts as unproven.
	HeadVersion uint64 `json:"head_version,omitempty" bundle:"head_version,omitempty"`
	// Uploaded is that this device uploaded Doc itself and the coordinator took it, rather than kept a document that
	// `GetHostKey` returned. A read that replaces Doc drops it, so it never outlives its document, and a re-vouch reads it to
	// tell this device's own enrolment from what the coordinator chose to serve.
	Uploaded bool `json:"uploaded,omitempty" bundle:"uploaded,omitempty"`
	// RekeyedAfter is the version after which a read last saw the host's key change, 0 for none, and it never falls. A
	// re-vouch copies the document only when the chain shows a drop after this version, because only the coordinator
	// enforces that a key changes only after a drop.
	RekeyedAfter uint64 `json:"rekeyed_after,omitempty" bundle:"rekeyed_after,omitempty"`
}

// Hosts is the store, by host name. The name is a policy host name, which is lower case.
type Hosts map[string]Host

type file struct {
	Hosts   Hosts `json:"hosts"`
	Version int   `json:"version"`
}

// document is the store as [Save] writes it. canon has no maps, so the hosts are its Entries.
type document struct {
	Hosts   canon.Entries[Host] `bundle:"hosts"`
	Version int64               `bundle:"version"`
}

type Entry struct {
	Name string
	Host
}

// Enrolled returns every host in the store by name. Each record holds a pin, since [Load] and [Save] refuse one that does
// not, so a host in the store has been pinned.
func (h Hosts) Enrolled() []Entry {
	out := make([]Entry, 0, len(h))
	for _, name := range slices.Sorted(maps.Keys(h)) {
		out = append(out, Entry{Name: name, Host: h[name]})
	}
	return out
}

// HostCert returns the certificate line for name's grants document, or "" when the host has none or is not in the store.
func (h Hosts) HostCert(name string) string { return h[name].HostCert }

// Load reads the store in dir, and a store that is not there holds no hosts. A file with an unknown field, a version other
// than 1 or a broken rule of [Hosts.validate] is [ErrInvalid], and one over the cap is [localstate.ErrTooLarge]. A caller
// that means to write after the read holds the owner lock before it reads.
func Load(dir string) (Hosts, error) {
	raw, err := localstate.ReadFile(filepath.Join(dir, File), maxFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Hosts{}, nil
	case err != nil:
		return nil, fmt.Errorf("hosts: %w", err)
	}
	var f file
	if err := localstate.DecodeJSON(raw, &f); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, File, err)
	}
	if f.Version != version {
		return nil, fmt.Errorf("%w: %s is version %d, and this Tilism Access reads version %d", ErrInvalid, File, f.Version, version)
	}
	if err := f.Hosts.validate(); err != nil {
		return nil, err
	}
	if f.Hosts == nil {
		f.Hosts = Hosts{}
	}
	return f.Hosts, nil
}

// Save replaces the store in dir with h, as canonical JSON and atomically, and refuses with [ErrInvalid] a store that
// [Load] would refuse, so that the file on disk is always one that can be read back. The caller holds the owner lock.
func Save(dir string, h Hosts) error {
	if err := h.validate(); err != nil {
		return err
	}
	pairs := make([]canon.Entry[Host], 0, len(h))
	for name, host := range h {
		pairs = append(pairs, canon.Entry[Host]{Name: name, Value: host})
	}
	entries, err := canon.NewEntries(pairs...)
	if err != nil {
		return fmt.Errorf("hosts: %w", err)
	}
	raw, err := canon.Encode(document{Hosts: entries, Version: version})
	if err != nil {
		return fmt.Errorf("hosts: %w", err)
	}
	return localstate.WriteFile(filepath.Join(dir, File), raw)
}

// validate decides whether a store is one the owner's tools may hold, for both [Load] and [Save], checking hosts in name
// order so a refusal names the same host every run. Because cloned images share their keys, no host holds a key or
// delegate key that another host holds.
func (h Hosts) validate() error {
	for _, name := range slices.Sorted(maps.Keys(h)) {
		if err := h[name].validate(name); err != nil {
			return err
		}
	}
	if _, err := h.holders(); err != nil {
		return err
	}
	return h.holdersOfDelegateKeys()
}

// Validate refuses, as an [ErrInvalid], a store that [Load] and [Save] would refuse, for a store read from elsewhere, such as
// a backup, before any of it is shown.
func (h Hosts) Validate() error { return h.validate() }

// DelegateKeys returns the parsed delegate key of each host whose record has one, by host name. A line that does not parse is
// an [ErrInvalid], for a store built in memory that [Load] and [Save] never saw.
func (h Hosts) DelegateKeys() (map[string]ssh.PublicKey, error) {
	out := make(map[string]ssh.PublicKey)
	for _, name := range slices.Sorted(maps.Keys(h)) {
		if h[name].DelegateKey == "" {
			continue
		}
		key, err := names.KeyLine(h[name].DelegateKey)
		if err != nil {
			return nil, fmt.Errorf("%w: host %s, delegate_key: %w", ErrInvalid, quote(name), err)
		}
		out[name] = key
	}
	return out, nil
}

// holdersOfDelegateKeys refuses a delegate key that 2 hosts hold, naming the first 2 in name order. It stays apart from
// [Hosts.holders] because [Hosts.Holder] is asked about the keys of sshd and of the report only.
func (h Hosts) holdersOfDelegateKeys() error {
	held := make(map[string]string, len(h))
	for _, name := range slices.Sorted(maps.Keys(h)) {
		identity, err := identityOf(h[name].DelegateKey, names.DelegateKey)
		if err != nil {
			continue
		}
		if other, ok := held[identity]; ok {
			return fmt.Errorf("%w: hosts %s and %s hold the same delegate_key", ErrInvalid, quote(other), quote(name))
		}
		held[identity] = name
	}
	return nil
}

// Holder returns the host that holds key as its key or its report key, and false when none does, comparing keys by wire
// form. A store in which 2 hosts hold the same key answers nothing and returns its [ErrInvalid].
func (h Hosts) Holder(key ssh.PublicKey) (string, bool, error) {
	held, err := h.holders()
	if err != nil {
		return "", false, err
	}
	name, ok := held[string(key.Marshal())]
	return name, ok, nil
}

// holders maps the wire form of every key that the hosts hold, of either field, to its host. A key that 2 hosts hold is
// [ErrInvalid], and the map is then incomplete, so a caller must not use it.
func (h Hosts) holders() (map[string]string, error) {
	held := make(map[string]string, 2*len(h))
	for _, name := range slices.Sorted(maps.Keys(h)) {
		for _, field := range []struct {
			line string
			role names.KeyRole
		}{{h[name].Key, names.HostKey}, {h[name].ReportKey, names.ReportKey}} {
			identity, err := identityOf(field.line, field.role)
			if err != nil {
				continue
			}
			if other, ok := held[identity]; ok && other != name {
				return nil, fmt.Errorf("%w: hosts %s and %s hold the same key", ErrInvalid, quote(other), quote(name))
			}
			held[identity] = name
		}
	}
	return held, nil
}

func (h Host) validate(name string) error {
	at := quote(name)
	switch {
	case !names.ValidLowerHost(name):
		return fmt.Errorf("%w: %s is not a host name in lower case", ErrInvalid, at)
	case !h.Pin.known():
		return fmt.Errorf("%w: host %s has the pin %s, which is not known-hosts, fingerprint, first-use, host-cert or code", ErrInvalid, at, quote(string(h.Pin)))
	case h.HostCert != "" && !h.Pin.Vouches():
		return fmt.Errorf("%w: host %s has a host_cert, and a %s pin does not vouch for its key", ErrInvalid, at, h.Pin)
	case h.ReportKey == "" && !h.Pin.VouchesAlone():
		return fmt.Errorf("%w: host %s has no report_key, which only a known-hosts or fingerprint pin may lack", ErrInvalid, at)
	case h.ReportKey == "" && h.KeyDoc == nil:
		return fmt.Errorf("%w: host %s has no report_key and no key_doc, whose floor a record with no report_key keeps", ErrInvalid, at)
	}
	key, err := identityOf(h.Key, names.HostKey)
	if err != nil {
		return fmt.Errorf("%w: host %s, key: %w", ErrInvalid, at, err)
	}
	if h.ReportKey != "" {
		report, err := identityOf(h.ReportKey, names.ReportKey)
		if err != nil {
			return fmt.Errorf("%w: host %s, report_key: %w", ErrInvalid, at, err)
		}
		// The report key is tlmaccess's own key, made at enrolment, so a report key equal to sshd's host key is a record that
		// confused the 2.
		if report == key {
			return fmt.Errorf("%w: host %s has the same key as its key and its report_key", ErrInvalid, at)
		}
	}
	// The delegate key is the TPM's, of a type that neither role above holds, so no pair can be equal.
	if h.DelegateKey != "" {
		if _, err := identityOf(h.DelegateKey, names.DelegateKey); err != nil {
			return fmt.Errorf("%w: host %s, delegate_key: %w", ErrInvalid, at, err)
		}
	}
	return nil
}

func identityOf(line string, role names.KeyRole) (string, error) {
	k, err := names.KeyLine(line)
	if err != nil {
		return "", err
	}
	if !role.Allows(k) {
		return "", fmt.Errorf("it is a %s key, and it must be an %s key", quote(k.Type()), role.Wanted())
	}
	return string(k.Marshal()), nil
}

// quote clips text that came from a file, so that a refusal never grows with it.
func quote(s string) string { return canon.Quote([]byte(s)) }
