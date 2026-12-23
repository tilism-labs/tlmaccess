//go:build unix

package spool

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tlmaccess/internal/canon"
)

func TestFetcherKeyIsReadOnlyFromSyncsOwnDirectoryUnderTheOpenRules(t *testing.T) {
	const key = "ssh-ed25519 AAAA test\n"
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, f *fixture)
		is    error
	}{
		{"sync's key", func(t *testing.T, f *fixture) { syncDirWith(t, f, key) }, nil},
		{"no sync directory yet", func(t *testing.T, f *fixture) {}, ErrNoFetcherKey},
		{"no key yet", func(t *testing.T, f *fixture) {
			syncDirWith(t, f, key)
			if err := os.Remove(f.path("sync", FetcherKeyName)); err != nil {
				t.Fatal(err)
			}
		}, ErrNoFetcherKey},
		{"a sync directory that others may read", func(t *testing.T, f *fixture) { syncDirWith(t, f, key); chmod(t, f.path("sync"), 0o755) }, ErrLayout},
		{"a sync directory that is a link", func(t *testing.T, f *fixture) {
			syncDirWith(t, f, key)
			if err := os.Rename(f.path("sync"), f.path("real")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(f.path("real"), f.path("sync")); err != nil {
				t.Fatal(err)
			}
		}, ErrLayout},
		{"a key over 512 bytes", func(t *testing.T, f *fixture) { syncDirWith(t, f, strings.Repeat("k", 513)) }, RefusedSize},
		{"a key that is a link to a good one", func(t *testing.T, f *fixture) {
			syncDirWith(t, f, key)
			write(t, f.path("outside", "key"), []byte(key))
			if err := os.Remove(f.path("sync", FetcherKeyName)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(f.path("outside", "key"), f.path("sync", FetcherKeyName)); err != nil {
				t.Fatal(err)
			}
		}, RefusedSymlink},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			c.setup(t, f)
			got, err := f.open(t).FetcherKey()
			if c.is == nil && (err != nil || string(got) != key) || c.is != nil && !errors.Is(err, c.is) {
				t.Errorf("FetcherKey gave %q, %v; want the key or %v", got, err, c.is)
			}
		})
	}
}

func syncDirWith(t *testing.T, f *fixture, key string) {
	t.Helper()
	if err := os.Mkdir(f.path("sync"), 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, f.path("sync"), syncDirMode)
	write(t, f.path("sync", FetcherKeyName), []byte(key))
}

func TestWriteSyncConfigWritesOnlyWhatDiffersAndSyncReadsItBack(t *testing.T) {
	umask077(t)
	f := newFixture(t).withSyncDir(t)
	s := f.open(t)
	c := goodSyncConfig
	if err := s.WriteSyncConfig(c); err != nil {
		t.Fatal(err)
	}
	ss := f.openSync(t)
	if got, err := ss.SyncConfig(); err != nil || got != c {
		t.Fatalf("read back %+v, %v", got, err)
	}
	if err := checkDirMode(f.path(etcDir), etcMode); err != nil {
		t.Errorf("etc: %v", err)
	}
	inode := func() uint64 {
		var st unix.Stat_t
		if err := unix.Stat(f.path(SyncConfigName), &st); err != nil {
			t.Fatal(err)
		}
		if int(st.Mode&0o7777) != configMode {
			t.Errorf("sync.json is mode %#o", st.Mode&0o7777)
		}
		return st.Ino
	}
	first := inode()
	if err := s.WriteSyncConfig(c); err != nil || inode() != first {
		t.Errorf("an unchanged config was written again: %v", err)
	}
	c.CoordinatorCA = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	if err := s.WriteSyncConfig(c); err != nil || inode() == first {
		t.Errorf("a changed config was not written: %v", err)
	}
	if got, err := ss.SyncConfig(); err != nil || got != c {
		t.Errorf("read back %+v, %v", got, err)
	}
}

var goodSyncConfig = SyncConfig{CoordinatorPin: "sha256:abc", CoordinatorURL: "https://coordinator.example.test",
	Server: "web1.example.test", Tenant: "00000000-0000-4000-8000-000000000001"}

func checkDirMode(p string, want uint32) error {
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		return err
	}
	if got := int(st.Mode & 0o7777); got != int(want) {
		return fmt.Errorf("mode %#o, want %#o", got, want)
	}
	return nil
}

func status(t *testing.T, s Status) []byte {
	t.Helper()
	b, err := canon.Encode(&s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestApplyRunningIsTrueOnlyForAFreshRunningMark(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) int64 { return now.Add(-d).Unix() }
	for _, c := range []struct {
		name   string
		status []byte
		want   bool
	}{
		{"a fresh mark", status(t, Status{Running: true, Started: at(time.Minute)}), true},
		{"a mark older than a unit may run", status(t, Status{Running: true, Started: at(RunStale + time.Second)}), false},
		{"a mark that starts in the future", status(t, Status{Running: true, Started: at(-time.Minute)}), false},
		{"a finished run", status(t, Status{Started: at(time.Second)}), false},
		{"a status with a field that Status lacks", []byte(`{"running":true,"started":` + strconv.FormatInt(at(time.Second), 10) + `,"version":"x"}`), false},
		{"damage", []byte(`{"running":tr`), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			write(t, f.path(StatusName), c.status)
			if got := ApplyRunning(f.base, now); got != c.want {
				t.Errorf("ApplyRunning is %v, want %v", got, c.want)
			}
		})
	}
	if ApplyRunning(newFixture(t).base, now) {
		t.Error("a missing status counts as running")
	}
}

func TestSyncConfigRefusesWhatSyncCannotUse(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(c *SyncConfig)
	}{
		{"no pin", func(c *SyncConfig) { c.CoordinatorPin = "" }},
		{"no URL", func(c *SyncConfig) { c.CoordinatorURL = "" }},
		{"no server", func(c *SyncConfig) { c.Server = "" }},
		{"no tenant", func(c *SyncConfig) { c.Tenant = "" }},
		{"a CA over 8 KiB", func(c *SyncConfig) { c.CoordinatorCA = strings.Repeat("A", syncConfigLimits.MaxString+1) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			cfg := goodSyncConfig
			c.mutate(&cfg)
			if err := f.open(t).WriteSyncConfig(cfg); !errors.Is(err, ErrSyncConfig) {
				t.Errorf("WriteSyncConfig gave %v, want ErrSyncConfig", err)
			}
			if _, err := os.Stat(f.path(etcDir)); err == nil {
				t.Error("a refused config made etc/")
			}
		})
	}
	f := newFixture(t).withSyncDir(t)
	if err := os.Mkdir(f.path(etcDir), 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, f.path(etcDir), etcMode)
	write(t, f.path(SyncConfigName), []byte(`{"coordinator_pin":"p","coordinator_url":"","server":"s","tenant":"t"}`))
	if _, err := f.openSync(t).SyncConfig(); !errors.Is(err, ErrSyncConfig) {
		t.Errorf("SyncConfig gave %v for a file with no URL, want ErrSyncConfig", err)
	}
}

func TestWriteNoCoordinatorReplacesSyncConfigAndSyncReadsIt(t *testing.T) {
	umask077(t)
	f := newFixture(t).withSyncDir(t)
	s := f.open(t)
	ss := f.openSync(t)
	if off, err := ss.NoCoordinator(); off || err != nil {
		t.Fatalf("a spool with no etc directory reads as no coordinator: %v, %v", off, err)
	}
	if err := s.WriteSyncConfig(goodSyncConfig); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteNoCoordinator(); err != nil {
		t.Fatal(err)
	}
	if off, err := ss.NoCoordinator(); !off || err != nil {
		t.Errorf("NoCoordinator = %v, %v after WriteNoCoordinator", off, err)
	}
	if _, err := ss.SyncConfig(); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("sync.json is still there beside etc/no-coordinator: %v", err)
	}
	// A later enrolment under a coordinator writes sync.json first and clears the marker after its commit point.
	if err := errors.Join(s.WriteSyncConfig(goodSyncConfig), s.ClearNoCoordinator()); err != nil {
		t.Fatal(err)
	}
	if off, err := ss.NoCoordinator(); off || err != nil {
		t.Errorf("NoCoordinator = %v, %v after the marker was cleared", off, err)
	}
}
