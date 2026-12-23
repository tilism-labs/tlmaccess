package localstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
)

// backup is what a new device needs besides a recovery key: the account's tenant, the store, which holds every signed
// document and record, and the device's pins of its servers' host keys. It holds no private key. The recovery reads the
// store as it reads a service's answers, held to what the recovery key signed. It can't hold the pins to that, because
// it distrusts every host certificate that the lost device signed, so the pins are trusted as the owner's own record from
// when the backup was made, as known_hosts is, and the recovery shows them and the backup's age before it goes on. A server
// added after it is pinned again by hand, as in a managed recovery.
type backup struct {
	V        int             `json:"v"`
	Tenant   string          `json:"tenant"`
	Exported int64           `json:"exported"`
	Store    json.RawMessage `json:"store"`
	Hosts    hosts.Hosts     `json:"hosts"`
}

// Backup is what a recovery shows of a backup before the owner confirms the account.
type Backup struct {
	Tenant   string
	Exported time.Time
	// Version is the newest policy version that the backup holds, 0 for none.
	Version uint64
	// Pins are the servers that it pins, each as its name and the fingerprint of its host key, in name order.
	Pins []string
}

var ErrBackup = errors.New("localstore: not a backup of an account with no service")

const (
	exportedFile = "exported"
	importedFile = "imported"
)

// Export is the backup of the store under owner, read under the store's lock, for the account tenant, made at now, and the
// newest policy version that it holds.
func Export(ctx context.Context, owner, tenant string, now time.Time) ([]byte, uint64, error) {
	pins, err := hosts.Load(owner)
	if err != nil {
		return nil, 0, err
	}
	var out []byte
	var version uint64
	s := &Store{dir: filepath.Join(owner, Dir)}
	err = s.with(ctx, func(d *data) (bool, error) {
		version = newest(*d)
		raw, err := json.Marshal(d)
		if err == nil {
			out, err = json.Marshal(backup{V: 1, Tenant: tenant, Exported: now.Unix(), Store: raw, Hosts: pins})
		}
		if err == nil && len(out) > maxBytes {
			err = fmt.Errorf("localstore: the backup would be %d bytes, over the %d that a recovery reads", len(out), maxBytes)
		}
		return false, err
	})
	return out, version, err
}

func newest(d data) uint64 {
	if len(d.Policies) == 0 {
		return 0
	}
	return slices.Max(slices.Collect(maps.Keys(d.Policies)))
}

// MarkExported records that a backup of version was written, which [ExportedVersion] reads.
func MarkExported(owner string, version uint64) error {
	return localstate.WriteFile(filepath.Join(owner, Dir, exportedFile), []byte(strconv.FormatUint(version, 10)))
}

// ExportedVersion is the newest policy version of the last backup written on this device, 0 when none was.
func ExportedVersion(owner string) (uint64, error) {
	raw, err := localstate.ReadFile(filepath.Join(owner, Dir, exportedFile), 32)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
}

// OpenBackup reads the backup at path, at most [maxBytes] of it, and returns it with what a recovery shows of it. A backup
// that does not read whole is [ErrBackup].
func OpenBackup(path string) ([]byte, Backup, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the owner's own --from
	if err != nil {
		return nil, Backup{}, fmt.Errorf("the backup: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, Backup{}, fmt.Errorf("the backup: %w", err)
	}
	b, d, err := decodeBackup(raw)
	if err != nil {
		return nil, Backup{}, err
	}
	if err := b.Hosts.Validate(); err != nil {
		return nil, Backup{}, fmt.Errorf("%w: its pins: %w", ErrBackup, err)
	}
	shown := Backup{Tenant: b.Tenant, Exported: time.Unix(b.Exported, 0).UTC(), Version: newest(d)}
	for _, name := range slices.Sorted(maps.Keys(b.Hosts)) {
		k, err := names.KeyLine(b.Hosts[name].Key)
		if err != nil || k == nil {
			return nil, Backup{}, fmt.Errorf("%w: the pin of %s is no key", ErrBackup, name)
		}
		shown.Pins = append(shown.Pins, name+" "+ssh.FingerprintSHA256(k))
	}
	return raw, shown, nil
}

func decodeBackup(raw []byte) (backup, data, error) {
	var b backup
	if len(raw) > maxBytes {
		return backup{}, data{}, fmt.Errorf("%w: it is over %d bytes", ErrBackup, maxBytes)
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return backup{}, data{}, fmt.Errorf("%w: %w", ErrBackup, err)
	}
	if b.V != 1 || !names.ValidTenant(b.Tenant) {
		return backup{}, data{}, fmt.Errorf("%w: it is of another version or names no tenant", ErrBackup)
	}
	d, err := decodeData(b.Store)
	if err != nil {
		return backup{}, data{}, fmt.Errorf("%w: its store does not read: %w", ErrBackup, err)
	}
	return b, d, nil
}

// CheckBackup refuses a backup that holds no key list of its own tenant that recovery signed, before anything of it is
// written, so a backup that this recovery key can't carry leaves nothing behind to block the right one.
func CheckBackup(ctx context.Context, raw []byte, v sigdoc.Verifier, recovery ssh.PublicKey) error {
	b, d, err := decodeBackup(raw)
	if err != nil {
		return err
	}
	var e commonv1.Entry
	entry, ok := d.KeyLists[keyListID(recovery)]
	if !ok || proto.Unmarshal(entry, &e) != nil || len(e.GetSigs()) != 1 {
		return fmt.Errorf("%w: it holds no list of your keys that this recovery key signed", ErrBackup)
	}
	list, _, err := policydoc.VerifyKeyList(ctx, v, []ssh.PublicKey{recovery}, e.GetObject(), e.GetSigs()[0])
	if err != nil || list.Tenant != b.Tenant {
		return fmt.Errorf("%w: its list of your keys is not this recovery key's for the account %s: %w", ErrBackup, b.Tenant, err)
	}
	return nil
}

// Import writes the store and the pins of the backup raw under owner, under the store's lock, and records the backup's hash.
// A store that is there already is kept when this backup put it there, so that a recovery that stopped part way, after its
// store moved on, runs again, and is refused otherwise, because a backup never replaces one. Pins are written only to a
// device that pins no server.
func Import(ctx context.Context, owner string, raw []byte) error {
	b, _, err := decodeBackup(raw)
	if err != nil {
		return err
	}
	dir := filepath.Join(owner, Dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("localstore: %w", err)
	}
	lock, err := localstate.WaitLock(ctx, filepath.Join(dir, lockFile), 50*time.Millisecond)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	sum := sha256.Sum256(raw)
	hash := []byte(hex.EncodeToString(sum[:]))
	if had, err := localstate.ReadFile(filepath.Join(dir, importedFile), 64); err == nil && bytes.Equal(had, hash) {
		return nil
	}
	path := filepath.Join(dir, File)
	switch _, err := os.Lstat(path); {
	case err == nil:
		return fmt.Errorf("localstore: this device has a store at %s already, from no backup or another, and a backup never replaces one", path)
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("localstore: %w", err)
	}
	pinned, err := hosts.Load(owner)
	if err != nil {
		return err
	}
	if len(pinned) == 0 && len(b.Hosts) > 0 {
		if err := hosts.Save(owner, b.Hosts); err != nil {
			return fmt.Errorf("%w: its pins: %w", ErrBackup, err)
		}
	}
	if err := localstate.WriteFile(path, b.Store); err != nil {
		return err
	}
	return localstate.WriteFile(filepath.Join(dir, importedFile), hash)
}
