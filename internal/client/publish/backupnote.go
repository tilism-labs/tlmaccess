package publish

import (
	"fmt"

	"github.com/tilism-labs/tlmaccess/internal/client/localstore"
)

// BackupAdvice is how the owner of an account with no service writes the file that a new device needs besides a recovery key.
const BackupAdvice = "Run tlmaccess state export FILE and keep the file off this device, beside your recovery key."

// backupNote is what status says of the last backup written on this device of an account at policy version head: nothing when it
// holds head, and otherwise that the account can't be recovered from it as it stands.
func backupNote(owner string, head uint64) (string, error) {
	exported, err := localstore.ExportedVersion(owner)
	switch {
	case err != nil:
		return "", fmt.Errorf("the record of your last backup: %w", err)
	case exported == 0:
		return "No backup of this account was written, so losing this device loses the account. " + BackupAdvice, nil
	case exported < head:
		return fmt.Sprintf("Your last backup holds policy version %d and the policy is at version %d, so a recovery from it lacks the versions after it, which your servers hold. %s", exported, head, BackupAdvice), nil
	}
	return "", nil
}
