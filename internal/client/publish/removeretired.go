package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
)

// RemoveRetired is `tlmaccess state remove-retired DIR` for a directory that a --fresh-state recovery retired. A bad path is a
// [UsageError] before anything is read and a held lock is [localstate.ErrBusy], and under the locks dir is touched only through
// 1 opened root, so a link put at its path is never deleted. Its keys outside dir are ended first, and a failure there deletes
// nothing.
func (p Publisher) RemoveRetired(ctx context.Context, dir string) error {
	resolved, err := localstate.Resolve(p.Admin.Getenv, p.Admin.State, "")
	if err != nil {
		return err
	}
	if dir, err = checkRetiredPath(resolved.Owner, dir); err != nil {
		return err
	}
	switch _, err := os.Lstat(dir); {
	case errors.Is(err, fs.ErrNotExist):
		say(p.Admin.Out, "%s is removed already.\n", dir)
		return nil
	case err != nil:
		return err
	}
	if err := localstate.CheckPrivateDir(dir); err != nil {
		return fmt.Errorf("only a directory of yours that no one else can reach is removed by Tilism Access, and %w, so nothing was removed", err)
	}
	if p.afterRetiredCheckOverride != nil {
		p.afterRetiredCheckOverride(dir)
	}
	return p.Admin.LockedRetired(dir, func(paths localstate.Paths, s *keys.State, held *localstate.RetiredLock) error {
		acct, err := keys.StoredAccount(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
		if err != nil {
			return err
		}
		head, err := p.StoredHead(ctx, paths)
		if err != nil {
			return err
		}
		old, err := keys.CheckRetiredRemovable(held.Root(), dir, acct, head.Doc())
		if err != nil {
			return fmt.Errorf("%w, so nothing was removed", err)
		}
		if err := p.Admin.RetireKeeping(ctx, held.Root(), dir, old, paths.Owner, *s); err != nil {
			return fmt.Errorf("not all that %s kept of its device's keys outside it could be removed, so nothing was removed. Run this again: %w", dir, err)
		}
		if err := held.Remove(); err != nil {
			return err
		}
		say(p.Admin.Out, "Removed %s.\n", dir)
		return nil
	})
}

// checkRetiredPath holds dir to the path rule of `tlmaccess state remove-retired` and returns it cleaned: an absolute path that
// names a directory that status lists beside owner. It judges the paths' text alone, so it follows no link.
func checkRetiredPath(owner, dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		return "", &UsageError{fmt.Errorf("state remove-retired takes the absolute path of a retired state directory, as status --json prints it, and %q is not absolute", dir)}
	}
	dir = filepath.Clean(dir)
	if _, retired := localstate.RetiredSince(owner, dir); !retired {
		return "", &UsageError{fmt.Errorf("%q is not a directory that a recovery with --fresh-state retired beside the state directory %s", dir, owner)}
	}
	return dir, nil
}
