//go:build unix

package spool

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tlmaccess/internal/flock"
	"github.com/tilism-labs/tlmaccess/internal/host/rootowned"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/wire"
)

const inboxNameLen = 16

// ErrOwnName means that a name given for a file in sync/ is not a plain file name of sync's own: it is empty, holds a
// slash, or starts with a dot, which only the spool's temporary files do.
var ErrOwnName = errors.New("spool: not a name for a file of sync's own")

// ErrSyncRunning means that another process holds sync's side of the spool. Its staged files are its own, so a second
// sync that swept them, or that fetched beside it, would break the first.
var ErrSyncRunning = errors.New("spool: another tlmaccess-syncd holds the spool")

// SyncSide is tlmaccess-syncd's handle on the spool, apart from [Spool] because sync can reach neither state/ nor a
// listing of the inbox. Sync reads apply's sealed reports, keeps its own files in sync/, and hands envelopes to apply by
// staging them in sync/ and renaming them into the inbox.
//
// Its methods are for the round's goroutine only, except a join's and ReadOwn and WriteOwn. The join's take outboxMu to
// read, and Refresh takes it to swap the outbox, so that no join read meets a descriptor that Refresh has closed.
type SyncSide struct {
	l                  Layout
	root, outbox, sync int
	outboxMu           sync.RWMutex
}

// Staged is an envelope written whole to a temporary file in sync/, waiting for [SyncSide.Deliver]. Size is the file's
// length, which counts toward the first pass's run limits unless the file is a policy file, a marker or a request.
type Staged struct {
	tmp    string
	Size   int
	prefix string
}

// OpenSync opens base as sync sees it, checking it as [Open] does, with sync/ owned by l.SyncUID at mode 0700 on the
// inbox's filesystem, since every rename into the inbox would otherwise fail with EXDEV. The handle holds an exclusive
// lock on sync/ until [SyncSide.Close], and a second OpenSync fails with [ErrSyncRunning] meanwhile.
func OpenSync(base string, l Layout) (*SyncSide, error) {
	if why := rootowned.Problem(base); why != "" {
		return nil, fmt.Errorf("%w: %s", ErrLayout, why)
	}
	s := &SyncSide{l: l, root: -1, outbox: -1, sync: -1}
	var err error
	var inbox, own unix.Stat_t
	if s.root, _, err = openOwned(unix.AT_FDCWD, base, l.RootUID, -1, BaseMode); err == nil {
		inbox, err = s.checkInbox()
	}
	if err == nil {
		s.outbox, _, err = openOwned(s.root, "outbox", l.RootUID, l.SyncGID, OutboxMode)
	}
	if err == nil {
		s.sync, own, err = openOwned(s.root, syncDir, l.SyncUID, -1, syncDirMode)
	}
	if err == nil && own.Dev != inbox.Dev {
		err = fmt.Errorf("%w: %s and inbox are on 2 filesystems, so no rename can deliver a file", ErrLayout, syncDir)
	}
	if err == nil {
		err = s.lock()
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *SyncSide) checkInbox() (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstatat(s.root, "inbox", &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil && st.Mode&unix.S_IFMT != unix.S_IFDIR {
		err = errors.New("not a directory")
	}
	if err == nil {
		err = checkDir(st, s.l.RootUID, s.l.SyncGID, InboxMode)
	}
	if err != nil {
		return st, fmt.Errorf("%w: inbox: %w", ErrLayout, err)
	}
	return st, nil
}

// lock takes the exclusive lock on sync/ without waiting. The lock goes with the descriptor, so a crashed sync never
// leaves it held.
func (s *SyncSide) lock() error {
	err := unix.Flock(s.sync, unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return ErrSyncRunning
	}
	if err != nil {
		return fmt.Errorf("spool: lock %s: %w", syncDir, err)
	}
	return nil
}

// Refresh reopens outbox/ when the directory at that path is no longer the one the handle holds; a resident sync calls
// it before each round, because the old descriptor would read as an empty outbox. A refusal keeps the old descriptor.
func (s *SyncSide) Refresh() error {
	var held, now unix.Stat_t
	if err := unix.Fstat(s.outbox, &held); err != nil {
		return fmt.Errorf("spool: outbox: %w", err)
	}
	if err := unix.Fstatat(s.root, "outbox", &now, unix.AT_SYMLINK_NOFOLLOW); err == nil && held.Dev == now.Dev && held.Ino == now.Ino {
		return nil
	}
	fd, _, err := openOwned(s.root, "outbox", s.l.RootUID, s.l.SyncGID, OutboxMode)
	if err != nil {
		return err
	}
	s.outboxMu.Lock()
	defer s.outboxMu.Unlock()
	_ = unix.Close(s.outbox)
	s.outbox = fd
	return nil
}

// Close releases the sync lock and the directory descriptors. It unlocks first because a close alone leaves the lock held
// while a forked child still has the descriptor ([flock.Unlock]).
func (s *SyncSide) Close() {
	if s.sync >= 0 {
		_ = flock.Unlock(s.sync)
	}
	for _, fd := range []*int{&s.root, &s.outbox, &s.sync} {
		if *fd >= 0 {
			_ = unix.Close(*fd)
			*fd = -1
		}
	}
}

// SyncConfig reads etc/sync.json strictly, under the outbox's open rules: etc/ root's at its mode, no link followed,
// and a regular file of root with 1 link. A missing file is an error that Is os.ErrNotExist.
func (s *SyncSide) SyncConfig() (SyncConfig, error) {
	fd, _, err := openOwned(s.root, etcDir, s.l.RootUID, -1, etcMode)
	if err != nil {
		return SyncConfig{}, err
	}
	defer func() { _ = unix.Close(fd) }()
	b, err := readRegular(fd, path.Base(SyncConfigName), s.l.RootUID, int64(syncConfigLimits.MaxBytes))
	if err == nil {
		var c SyncConfig
		if c, err = decodeSyncConfig(b); err == nil {
			return c, nil
		}
	}
	return SyncConfig{}, fmt.Errorf("spool: %s: %w", SyncConfigName, err)
}

// NoCoordinator is whether enrol put etc/no-coordinator, root's, in place of sync.json, which says that this host has no
// coordinator to fetch from.
func (s *SyncSide) NoCoordinator() (bool, error) {
	fd, err := openOwnedOptional(s.root, etcDir, s.l.RootUID, -1, etcMode)
	if fd < 0 || err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	switch _, err := readRegular(fd, path.Base(NoCoordinatorName), s.l.RootUID, 0); {
	case errors.Is(err, unix.ENOENT):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("spool: %s: %w", NoCoordinatorName, err)
	}
	return true, nil
}

// Applied reads outbox/applied.json, which apply replaces by rename, so it is always 1 whole report. A missing report
// is an error that Is os.ErrNotExist.
func (s *SyncSide) Applied() (wire.Sealed, error) {
	return readSealed(s.outbox, AppliedName, s.l.RootUID)
}

// Reports lists in ascending order the numbers of the files in dir, one of [LoginsDir], [ClaimsDir] or [RecordsDir],
// and none while apply has not made the directory. Names that seqName would not write are skipped, and at most
// maxListing names are listed.
func (s *SyncSide) Reports(dir string) ([]uint64, error) {
	fd, err := s.openReports(dir)
	if fd < 0 || err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	names, _, err := listNames(fd, maxListing)
	if err != nil {
		return nil, err
	}
	var seqs []uint64
	for _, n := range names {
		if seq, ok := seqOf(n); ok {
			seqs = append(seqs, seq)
		}
	}
	slices.Sort(seqs)
	return seqs, nil
}

// Report reads the report numbered seq in dir, under the outbox's open rules. A report that apply has pruned is an
// error that Is os.ErrNotExist.
func (s *SyncSide) Report(dir string, seq uint64) (wire.Sealed, error) {
	fd, err := s.openReports(dir)
	if err == nil && fd < 0 {
		err = fmt.Errorf("spool: outbox/%s: %w", dir, unix.ENOENT)
	}
	if err != nil {
		return wire.Sealed{}, err
	}
	defer func() { _ = unix.Close(fd) }()
	return readSealed(fd, seqName(seq), s.l.RootUID)
}

// Record reads the record copy numbered seq in outbox/records under the outbox's open rules, as a strict revocation envelope of
// at most [wire.RecordCap] bytes. A pruned copy is an error that Is os.ErrNotExist, and one that is no such envelope an error
// that Is [wire.ErrEnvelope].
func (s *SyncSide) Record(seq uint64) (wire.Envelope, error) {
	fd, err := s.openReports(RecordsDir)
	if err == nil && fd < 0 {
		err = fmt.Errorf("spool: outbox/%s: %w", RecordsDir, unix.ENOENT)
	}
	if err != nil {
		return wire.Envelope{}, err
	}
	defer func() { _ = unix.Close(fd) }()
	b, err := readRegular(fd, seqName(seq), s.l.RootUID, int64(wire.RecordCap))
	if err != nil {
		return wire.Envelope{}, fmt.Errorf("spool: outbox/%s/%s: %w", RecordsDir, seqName(seq), err)
	}
	e, err := wire.Parse(b)
	if err == nil && e.Kind != wire.KindRevocation {
		err = fmt.Errorf("%w: a %s envelope is no record", wire.ErrEnvelope, e.Kind)
	}
	if err != nil {
		return wire.Envelope{}, fmt.Errorf("spool: outbox/%s/%s: %w", RecordsDir, seqName(seq), err)
	}
	return e, nil
}

func (s *SyncSide) openReports(dir string) (int, error) {
	if dir != LoginsDir && dir != ClaimsDir && dir != RecordsDir {
		return -1, fmt.Errorf("spool: %q is not a report directory", dir)
	}
	return openOwnedOptional(s.outbox, dir, s.l.RootUID, s.l.SyncGID, OutboxMode)
}

// readSealed reads name in dir as an outbox report: a regular file of owner with 1 link, at most [wire.SealedCap] bytes, and
// a strict sealed report.
func readSealed(dir int, name string, owner int) (wire.Sealed, error) {
	b, err := readRegular(dir, name, owner, int64(wire.SealedCap))
	if err != nil {
		return wire.Sealed{}, fmt.Errorf("spool: outbox %s: %w", name, err)
	}
	r, err := wire.ParseSealed(b)
	if err != nil {
		return wire.Sealed{}, fmt.Errorf("spool: outbox %s: %w", name, err)
	}
	return r, nil
}

// ReadOwn reads sync/name, a regular file that sync owns with 1 link, of at most max bytes. A missing file is an
// error that Is os.ErrNotExist.
func (s *SyncSide) ReadOwn(name string, max int) ([]byte, error) {
	if err := ownName(name); err != nil {
		return nil, err
	}
	b, err := readRegular(s.sync, name, s.l.SyncUID, int64(max))
	if err != nil {
		return nil, fmt.Errorf("spool: %s/%s: %w", syncDir, name, err)
	}
	return b, nil
}

func (s *SyncSide) WriteOwn(name string, data []byte, mode uint32) error {
	if err := ownName(name); err != nil {
		return err
	}
	return writeAtomic(s.sync, name, data, mode, s.l.SyncUID, -1)
}

func ownName(name string) error {
	if name == "" || strings.ContainsRune(name, '/') || name[0] == '.' {
		return fmt.Errorf("%w: %q", ErrOwnName, name)
	}
	return nil
}

// Stage encodes e and writes it whole, synced, to a temporary file in sync/, so that nothing of it reaches the inbox
// until [SyncSide.Deliver] renames it there. A file that a crash leaves staged is removed by [SyncSide.SweepOwn].
func (s *SyncSide) Stage(e wire.Envelope) (Staged, error) {
	raw, err := wire.Encode(e)
	if err != nil {
		return Staged{}, err
	}
	tmp, err := writeTemp(s.sync, "inbox", raw, 0o600, s.l.SyncUID, -1)
	if err != nil {
		return Staged{}, err
	}
	return Staged{tmp: tmp, Size: len(raw), prefix: prefixOf(e.Kind)}, nil
}

// Deliver renames each staged file into the inbox under a fresh random name, in order, a policy file or a marker with [PolicyPrefix] and a request with
// [RequestPrefix] before it, and returns how many it delivered. Before the first rename it records the batch's names in sync/ for
// [SyncSide.InboxDrained], and on a failure it removes the files not yet delivered from sync/. A crash may lose a delivered file, which the next round
// fetches again.
func (s *SyncSide) Deliver(staged []Staged) (int, error) {
	names := make([]string, 0, len(staged))
	var err error
	for _, st := range staged {
		var name string
		if name, err = inboxName(st.prefix); err != nil {
			break
		}
		names = append(names, name)
	}
	if err == nil {
		err = s.WriteOwn(deliveredName, []byte(strings.Join(names, "\n")), 0o600)
	}
	if err != nil {
		s.Discard(staged)
		return 0, fmt.Errorf("spool: deliver into the inbox: %w", err)
	}
	for i, st := range staged {
		err := moveInto(s.sync, st.tmp, s.root, "inbox/"+names[i])
		if err != nil {
			s.Discard(staged[i:])
			return i, fmt.Errorf("spool: deliver into the inbox: %w", err)
		}
	}
	return len(staged), nil
}

func (s *SyncSide) Discard(staged []Staged) {
	for _, st := range staged {
		_ = unlinkFile(s.sync, st.tmp)
	}
}

// deliveredName is sync/delivered, the inbox names of the last batch that Deliver renamed in, 1 per line: at most
// [wire.MaxFiles] first-pass names, 2 policy files and a marker longer by [PolicyPrefix], and [wire.RequestFiles]
// requests longer by [RequestPrefix].
const (
	deliveredName  = "delivered"
	deliveredLimit = wire.MaxFiles*(2*inboxNameLen+1) + (wire.PolicyFiles+wire.MaxMarkers)*(len(PolicyPrefix)+2*inboxNameLen+1) +
		wire.RequestFiles*(len(RequestPrefix)+2*inboxNameLen+1)
)

// InboxDrained reports whether apply has removed every file of the last batch that Deliver renamed into the inbox, which
// sync asks before it fetches another batch so that the inbox never holds more than 1. A record that does not read, or a
// name in it that Deliver would not write, is taken as gone, because a refusal could withhold a revocation for good.
func (s *SyncSide) InboxDrained() (bool, error) {
	b, err := s.ReadOwn(deliveredName, deliveredLimit)
	if err != nil {
		b = nil
	}
	for name := range strings.SplitSeq(string(b), "\n") {
		random := strings.TrimPrefix(name, namePrefix(name))
		if _, herr := hex.DecodeString(random); herr != nil || len(random) != 2*inboxNameLen {
			continue
		}
		var st unix.Stat_t
		err := unix.Fstatat(s.root, "inbox/"+name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			return false, nil
		}
		if !errors.Is(err, unix.ENOENT) {
			return false, fmt.Errorf("spool: inbox: %w", err)
		}
	}
	return true, nil
}

func inboxName(prefix string) (string, error) {
	var r [inboxNameLen]byte
	if _, err := rand.Read(r[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(r[:]), nil
}

// SweepOwn removes the temporary files that a crash of sync left in sync/. Call it at start, before anything is staged,
// because it removes every file named as a temporary file.
func (s *SyncSide) SweepOwn() error {
	names, _, err := listNames(s.sync, maxListing)
	if err != nil {
		return err
	}
	var errs []error
	for _, n := range names {
		if isTemp(n) {
			if err := unlinkFile(s.sync, n); err != nil {
				errs = append(errs, fmt.Errorf("spool: sweep %s/%s: %w", syncDir, n, err))
			}
		}
	}
	return errors.Join(errs...)
}
