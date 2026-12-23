package spool

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tlmaccess/internal/canon"
)

// SyncConfigName is etc/sync.json under the spool base. Apply writes it from host.json each run when it differs, and
// sync reads it every round.
const SyncConfigName = "etc/sync.json"

// NoCoordinatorName is the file that stands in for [SyncConfigName] on a host whose anchor names no coordinator.
const NoCoordinatorName = "etc/no-coordinator"

// SyncConfig is the part of the host's configuration that sync needs to reach the coordinator; only the CA is optional.
// Tenant is the tenant's UUID, which sync sends on every call so that the coordinator finds the host by its tenant and
// client key.
type SyncConfig struct {
	CoordinatorCA  string `bundle:"coordinator_ca,omitempty"`
	CoordinatorPin string `bundle:"coordinator_pin"`
	CoordinatorURL string `bundle:"coordinator_url"`
	Server         string `bundle:"server"`
	Tenant         string `bundle:"tenant"`
}

// ErrSyncConfig means that a sync config cannot be used: it does not decode, or a field that sync needs is empty.
var ErrSyncConfig = errors.New("sync config is not usable")

var syncConfigLimits = canon.Limits{MaxBytes: 16 << 10, MaxDepth: 1, MaxKey: 16, MaxString: 8 << 10, MaxEntries: 5, MaxValues: 8, MaxHeld: 64 << 10}

// Encode is the bytes of etc/sync.json for c, and an error that Is [ErrSyncConfig] for a config that
// [SyncSide.SyncConfig] would refuse. A caller that must refuse before it writes anything else checks c with it first.
func (c SyncConfig) Encode() ([]byte, error) {
	b, err := canon.Encode(&c)
	if err == nil {
		_, err = decodeSyncConfig(b)
	}
	if err != nil {
		return nil, fmt.Errorf("spool: %s: %w", SyncConfigName, err)
	}
	return b, nil
}

// decodeSyncConfig is the 1 reader of a sync config, run on the file by [SyncSide.SyncConfig] and on the bytes it makes
// by [SyncConfig.Encode], so that the writer cannot make a file the reader refuses.
func decodeSyncConfig(b []byte) (SyncConfig, error) {
	c, err := canon.DecodeChecked(b, syncConfigLimits, SyncConfig.validate)
	if err != nil {
		return SyncConfig{}, fmt.Errorf("%w: %w", ErrSyncConfig, err)
	}
	return c, nil
}

func (c SyncConfig) validate() error {
	for _, f := range []struct{ name, value string }{{"coordinator_pin", c.CoordinatorPin}, {"coordinator_url", c.CoordinatorURL}, {"server", c.Server}, {"tenant", c.Tenant}} {
		if f.value == "" {
			return fmt.Errorf("%s is empty", f.name)
		}
	}
	return nil
}
