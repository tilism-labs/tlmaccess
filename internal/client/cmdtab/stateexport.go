package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstore"
)

var errExportService = errors.New("state export writes the backup of an account with no service, and this device's account keeps all of it at its service")

// stateExportHandler writes the backup of an account with no service to FILE, which it never writes over, with mode 0600.
// The backup holds no private key: a new device takes over the servers with it and 1 of the recovery keys.
func stateExportHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("state export takes 1 FILE, which it writes. Run tlmaccess help state export for its form")}
	}
	owner, local := c.localOwner()
	if !local {
		return &ExitError{ExitUsage, errExportService}
	}
	s, err := keys.Load(owner)
	if err != nil {
		return err
	}
	raw, version, err := localstore.Export(ctx, owner, s.Tenant, time.Now())
	if err != nil {
		return err
	}
	f, err := os.OpenFile(c.Args[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := errors.Join(f.Sync(), f.Close(), localstore.MarkExported(owner, version)); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(c.Stdout, "Wrote your backup to %s. Keep it off this device with 1 of your recovery keys and its passphrase. If this device is lost, tlmaccess init --recover --key RECOVERY-KEY --from %s on a new one takes over your servers.\n", c.Args[0], c.Args[0])
	return nil
}
