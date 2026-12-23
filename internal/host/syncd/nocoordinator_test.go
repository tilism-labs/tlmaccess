//go:build unix

package syncd

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/host/spool"
)

func TestSyncStopsWithItsKeyMadeOnceEnrolSaysThereIsNoCoordinator(t *testing.T) {
	for _, tc := range []struct {
		name        string
		beforeStart bool
	}{
		{"marked before sync starts", true},
		{"marked while sync runs with no sync.json", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			if tc.beforeStart {
				if err := f.apply.WriteNoCoordinator(); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() { done <- run(t.Context(), f.config(), f.timing) }()
			if !tc.beforeStart {
				time.Sleep(3 * f.timing.gap)
				if err := f.apply.WriteNoCoordinator(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-done:
				if !errors.Is(err, ErrNoCoordinator) {
					t.Fatalf("run returned %v, want ErrNoCoordinator", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("sync still runs on a host with no coordinator")
			}
			if _, err := os.Stat(f.path("sync", spool.FetcherKeyName)); err != nil {
				t.Errorf("sync stopped without the key that the host's reports carry: %v", err)
			}
		})
	}
}
