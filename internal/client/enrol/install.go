package enrol

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/ownerssh"
	"github.com/tilism-labs/tlmaccess/internal/release"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
)

// The remote scripts of [Install] are constants with no text of the host's or the owner's in them. Each runs as 1 word of
// `sh -c '...'` under the host's login shell, so none holds a single quote, a newline or a `!`.
const (
	// probeScript prints `uname -s`, `uname -m`, and "installed" or "absent" for the host's tlmaccess-apply. It needs no
	// privilege, so it runs with the owner's PATH.
	probeScript = `s=$(uname -s) || exit 4; m=$(uname -m) || exit 4; ` + sbinSelect + `; ` +
		`if [ -x "$b/tlmaccess-apply" ]; then a=installed; else a=absent; fi; printf "%s\n%s\n%s\n" "$s" "$m" "$a"`
	probeCommand = "sh -c '" + probeScript + "'"

	// unpackScript unpacks the archive on its standard input into a root-owned 0700 directory from mktemp -d, removed when
	// the script ends. The archive carries uid 0 and gid 0, so the files are root's.
	unpackScript = `set -eu; umask 077; d=$(mktemp -d); trap "rm -rf \"\$d\"" EXIT; trap "exit 1" HUP INT TERM; tar -xf - -C "$d"; `
	// installScript runs the release's install.sh, for a host that has no tlmaccess-apply, which has no key that could judge the
	// release. The owner's device verified it. sh reads install.sh here and in upgradeScript, because a host may mount /tmp
	// noexec, where the kernel starts no file.
	installScript = unpackScript + `/bin/sh "$d"/install.sh`
	// upgradeScript runs the installed `tlmaccess-apply verify-release` on the unpacked directory before anything of it runs,
	// and stops when it refuses. The check is not a step of install.sh, because a tampered release ships an install.sh that
	// skips it.
	upgradeScript  = unpackScript + sbinSelect + `; "$b"/tlmaccess-apply verify-release "$d"; /bin/sh "$d"/install.sh`
	installCommand = rootShell + installScript + rootEnd
	upgradeCommand = rootShell + upgradeScript + rootEnd

	probeDeadline    = 30 * time.Second
	maxProbeOutput   = 256
	installDeadline  = 10 * time.Minute
	maxInstallOutput = 64 << 10

	// maxReleaseEntries and maxReleaseBytes bound a release directory before any byte of it is copied.
	maxReleaseEntries = 32
	maxReleaseBytes   = 512 << 20
)

// Refusals of [Install]. A refusal of the release wraps [release.ErrRelease], [canon.ErrLimit], [release.ErrNoReleaseKey],
// [ErrNoVerifier] or the signature verifier's own error.
var (
	ErrPlatform = errors.New("enrol: the host is not on a platform that Tilism Access installs on")
	// ErrProbe is an answer to the probe that is not the 3 lines that it prints, and is never read as a host with or
	// without tlmaccess-apply.
	ErrProbe       = errors.New("enrol: the host's answer to the install probe is not what the probe prints")
	ErrNeedRelease = errors.New("enrol: the host has no tlmaccess-apply, so installing it needs a release directory (--release DIR)")
	ErrInstall     = errors.New("enrol: the install did not leave tlmaccess-apply on the host")
	// ErrNoVerifier is a release directory with nothing to check its signature, which is never read as a release that needs no
	// check.
	ErrNoVerifier = errors.New("enrol: a release is verified by a signature verifier, and Install was given none")
	// ErrScratchShared is a scratch directory that another user could swap for a directory of their own, because they own or
	// can write it or a directory above it.
	ErrScratchShared = errors.New("enrol: the scratch directory, or a directory above it, can be replaced by another user")
)

type Release struct {
	Dir string
	// Keys are the release keys, which the caller takes from the key pinned in the tlmaccess binary. They are never read from the
	// release, which would let it vouch for itself.
	Keys []ssh.PublicKey
	// Verifier checks the signature of the release's SHA256SUMS, and is required when Dir is set ([ErrNoVerifier]).
	Verifier sigdoc.Verifier
	// Scratch is the directory in which [Install] makes the private copy that it verifies and sends, or "" for os.TempDir. It and each
	// directory above it must be owned by root or this user and, unless sticky, writable by no one else, because the copy is reopened by
	// path after it is verified ([ErrScratchShared]).
	Scratch string

	// afterCopy is called once the copy is made and before it is verified, and afterVerify once it is verified and before it
	// is sent. Only a test sets them.
	afterCopy   func()
	afterVerify func(dir string)
}

type Installed struct {
	Target release.Target
	// Fresh is a host that had no tlmaccess-apply before this run. An upgrade of an installed host is not.
	Fresh bool
}

// Install makes sure that s's host has tlmaccess-apply, from a release that this device verified, and returns what it found.
// With no release, a host with none is [ErrNeedRelease]. Otherwise r.Dir is copied privately, the copy is checked with
// [release.Verify] against r.Keys and only the copy is sent, each step only after the one before succeeded.
func Install(ctx context.Context, s *Session, r Release) (Installed, error) {
	switch {
	case r.Dir != "" && len(r.Keys) == 0:
		return Installed{}, release.ErrNoReleaseKey
	case r.Dir != "" && r.Verifier == nil:
		return Installed{}, ErrNoVerifier
	}
	before, err := probeHost(ctx, s)
	if err != nil {
		return Installed{}, err
	}
	switch {
	case r.Dir == "" && before.installed:
		return Installed{Target: before.target}, nil
	case r.Dir == "":
		return Installed{}, ErrNeedRelease
	}
	if err := upload(ctx, s, r, before); err != nil {
		return Installed{}, err
	}
	after, err := probeHost(ctx, s)
	if err != nil {
		return Installed{}, err
	}
	if !after.installed {
		return Installed{}, ErrInstall
	}
	return Installed{Target: before.target, Fresh: !before.installed}, nil
}

type hostFacts struct {
	target    release.Target
	installed bool
}

// probeHost runs [probeCommand] over s. A probe that did not run, or whose answer is not exactly its 3 lines, is an error
// and never a host without tlmaccess-apply.
func probeHost(ctx context.Context, s *Session) (hostFacts, error) {
	out, err := s.Run(ctx, probeCommand, nil, ownerssh.Limits{Deadline: probeDeadline, MaxStdout: maxProbeOutput, MaxStderr: maxStderr})
	if err != nil {
		return hostFacts{}, fmt.Errorf("enrol: the install probe did not run: %w", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != 3 {
		return hostFacts{}, fmt.Errorf("%w: %s", ErrProbe, canon.Quote(out))
	}
	target, ok := platformOf(lines[0], lines[1])
	if !ok {
		return hostFacts{}, fmt.Errorf("%w: %s", ErrPlatform, canon.Quote([]byte(lines[0]+" "+lines[1])))
	}
	switch lines[2] {
	case "installed":
		return hostFacts{target: target, installed: true}, nil
	case "absent":
		return hostFacts{target: target}, nil
	}
	return hostFacts{}, fmt.Errorf("%w: %s", ErrProbe, canon.Quote([]byte(lines[2])))
}

// platformOf maps `uname -s` and `uname -m` onto a platform of [release.Targets], and names none that [release.Targets] does
// not.
func platformOf(sysname, machine string) (release.Target, bool) {
	switch sysname + " " + machine {
	case "Linux x86_64":
		return release.Target{GOOS: "linux", GOARCH: "amd64"}, true
	case "Linux aarch64":
		return release.Target{GOOS: "linux", GOARCH: "arm64"}, true
	case "FreeBSD amd64":
		return release.Target{GOOS: "freebsd", GOARCH: "amd64"}, true
	}
	return release.Target{}, false
}

func upload(ctx context.Context, s *Session, r Release, h hostFacts) (err error) {
	dir, err := copyRelease(r.Dir, r.Scratch)
	if err != nil {
		return err
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			err = errors.Join(err, fmt.Errorf("enrol: %w", rmErr))
		}
	}()
	if r.afterCopy != nil {
		r.afterCopy()
	}
	// The entry hook is nil because the copy is a 0700 directory of files that this process wrote, which no one else owns.
	verified, err := release.Verify(ctx, r.Verifier, r.Keys, dir, h.target, nil)
	if err != nil {
		return err
	}
	if r.afterVerify != nil {
		r.afterVerify(dir)
	}
	names, err := archiveNames(dir, verified)
	if err != nil {
		return err
	}
	command := installCommand
	if h.installed {
		command = upgradeCommand
	}
	return send(ctx, s, command, dir, names, h.target)
}

// archiveNames are the files of dir that go to the host: those that [release.Verify] returned, then the list, its signature
// and the release.pub that Verify checked. Nothing that Verify did not cover is named.
func archiveNames(dir string, verified release.Release) ([]string, error) {
	names := make([]string, 0, len(verified.Files)+3)
	for _, f := range verified.Files {
		names = append(names, f.Name)
	}
	names = append(names, release.SumsName, release.SigName)
	if _, err := os.Lstat(filepath.Join(dir, release.PubName)); err == nil {
		names = append(names, release.PubName)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("enrol: %w", err)
	}
	return names, nil
}

// send streams the files names of dir, which [release.Verify] accepted, as an archive on the standard input of command.
func send(ctx context.Context, s *Session, command, dir string, names []string, target release.Target) error {
	pr, pw := io.Pipe()
	written := make(chan error, 1)
	go func() {
		err := writeArchive(pw, dir, names, target)
		_ = pw.CloseWithError(err)
		written <- err
	}()
	// The tail of standard error is kept, because install.sh's `die` prints its reason last, after whatever the steps before
	// it printed.
	res, runErr := s.RunExit(ctx, command, pr, ownerssh.Limits{Deadline: installDeadline, MaxStdout: maxInstallOutput, MaxStderr: maxInstallOutput, StderrTail: true})
	_ = pr.Close()
	writeErr := <-written
	switch {
	case runErr != nil:
		return fmt.Errorf("%w: %w", ErrInstall, runErr)
	case res.Status != 0:
		// Before the archive's error, which a script that stopped early causes by closing its input.
		return fmt.Errorf("%w: %w", ErrInstall, scriptFailure(res))
	case writeErr != nil:
		return fmt.Errorf("%w: the archive: %w", ErrInstall, writeErr)
	}
	return nil
}

// scriptFailure is the error of an install script that ended with a status other than 0: the status and the last line of
// its standard error, which is the reason that install.sh's `die` gives. The text is the host's, so it is quoted and
// clipped at [hostreport.MaxRefusedText].
func scriptFailure(res ownerssh.Result) error {
	text := bytes.TrimSpace(res.Stderr)
	last := text[bytes.LastIndexByte(text, '\n')+1:]
	if len(last) == 0 {
		return fmt.Errorf("the install script ended with exit status %d", res.Status)
	}
	return fmt.Errorf("the install script ended with exit status %d and said %s", res.Status, canon.QuoteUpTo(bytes.TrimSpace(last), hostreport.MaxRefusedText))
}

// writeArchive writes the regular files names of dir to w as a tar archive of root-owned files, in the order given. It
// reads dir and nothing else, so what it sends is what the caller verified there.
func writeArchive(w io.Writer, dir string, names []string, target release.Target) error {
	tw := tar.NewWriter(w)
	for _, name := range names {
		if err := addFile(tw, filepath.Join(dir, name), name, archiveMode(name, target)); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("enrol: %w", err)
	}
	return nil
}

// addFile writes the file at path to tw under name. The header names uid 0 and gid 0 and no account, so that tar on the host
// makes root the owner on any system, and a fixed time, so that the archive holds nothing of the owner's disk.
func addFile(tw *tar.Writer, path, name string, mode int64) error {
	f, err := os.Open(path) //nolint:gosec // G304: a file of the private copy, named by its own directory listing
	if err != nil {
		return fmt.Errorf("enrol: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("enrol: %s is not a regular file of the copy", canon.Quote([]byte(name)))
	}
	hdr := &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: fi.Size(), ModTime: time.Unix(0, 0)}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("enrol: %w", err)
	}
	if _, err := io.Copy(tw, f); err != nil {
		return fmt.Errorf("enrol: %w", err)
	}
	return nil
}

// archiveMode is 0755 for what a host runs: the binaries of the target and the 2 scripts, and 0644 for the rest.
func archiveMode(name string, target release.Target) int64 {
	if name == "install.sh" || name == "uninstall.sh" || slices.Contains(release.Binaries(target), name) {
		return 0o755
	}
	return 0o644
}

// copyRelease copies the regular files of src into a new private directory under scratch and returns it, which the caller
// removes. Every limit is checked on open files before the first byte is copied, so the bytes judged are the bytes read.
func copyRelease(src, scratch string) (string, error) {
	files, err := openRelease(src)
	if err != nil {
		return "", err
	}
	defer func() {
		for _, f := range files {
			_ = f.file.Close()
		}
	}()
	base, err := checkScratch(scratch, os.Geteuid())
	if err != nil {
		return "", err
	}
	// Verify wants the directory in clean form, which base is, and MkdirTemp only appends to it.
	dir, err := os.MkdirTemp(base, "tilism-release-")
	if err != nil {
		return "", fmt.Errorf("enrol: %w", err)
	}
	for _, f := range files {
		if err := copyFile(f, dir); err != nil {
			return "", errors.Join(err, os.RemoveAll(dir))
		}
	}
	return dir, nil
}

// checkScratch returns the real path of scratch (os.TempDir for ""), unless [ancestorFault] finds a fault in it or a
// directory above it, which is [ErrScratchShared]. It walks the real path, so a link such as macOS's /var is judged by
// what it leads to.
func checkScratch(scratch string, uid int) (string, error) {
	if scratch == "" {
		scratch = os.TempDir()
	}
	abs, err := filepath.Abs(scratch)
	if err != nil {
		return "", fmt.Errorf("enrol: %w", err)
	}
	base, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("enrol: %w", err)
	}
	for dir := base; ; {
		fi, err := os.Lstat(dir)
		if err != nil {
			return "", fmt.Errorf("enrol: %w", err)
		}
		if why := ancestorFault(fi, uid); why != "" {
			return "", fmt.Errorf("%w: %s %s", ErrScratchShared, canon.Quote([]byte(dir)), why)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return base, nil
		}
		dir = parent
	}
}

// ancestorFault says why fi, the Lstat of the scratch directory or one above it, lets someone other than root and uid
// replace what is below it ("" if nothing): another user owns it, or its group or others can write it and it is not sticky.
// A sticky one is accepted, unlike in pkg/sshsig, because the copy sits under the shared os.TempDir by default.
func ancestorFault(fi fs.FileInfo, uid int) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		return "has no owner information"
	case !fi.IsDir():
		return "is not a directory"
	case st.Uid != 0 && int(st.Uid) != uid:
		return fmt.Sprintf("is owned by uid %d, who is neither root nor the user this runs as (%d)", st.Uid, uid)
	case fi.Mode().Perm()&0o022 != 0 && fi.Mode()&fs.ModeSticky == 0:
		return fmt.Sprintf("has mode %04o, which lets its group or others rename what is in it", fi.Mode().Perm())
	}
	return ""
}

type entry struct {
	name string
	file *os.File
	size int64
}

// openRelease opens src and each file in it, and refuses the release unless all of it is acceptable: no more than
// [maxReleaseEntries] entries, each a regular file that [entryFault] accepts, none over [release.MaxFile], and not
// [maxReleaseBytes] in all. The caller closes the files that come back, which are none when err is not nil.
func openRelease(src string) (files []entry, err error) {
	dir, err := os.OpenFile(src, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0) //nolint:gosec // G304: the owner's own --release DIR, which is judged by what the descriptor says
	if err != nil {
		return nil, canon.Refuse(release.ErrRelease, "the release directory %s: %s", canon.Quote([]byte(src)), cause(err))
	}
	defer func() { _ = dir.Close() }()
	uid := os.Geteuid()
	if info, statErr := dir.Stat(); statErr != nil {
		return nil, canon.Refuse(release.ErrRelease, "the release directory %s: %s", canon.Quote([]byte(src)), cause(statErr))
	} else if why := entryFault(info, uid); why != "" {
		return nil, canon.Refuse(release.ErrRelease, "the release directory %s %s", canon.Quote([]byte(src)), why)
	}
	names, err := dir.Readdirnames(maxReleaseEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, canon.Refuse(release.ErrRelease, "the release directory cannot be listed: %s", cause(err))
	}
	if len(names) > maxReleaseEntries {
		return nil, canon.Refuse(canon.ErrLimit, "the release directory has more than %d entries", maxReleaseEntries)
	}
	defer func() {
		if err != nil {
			for _, f := range files {
				_ = f.file.Close()
			}
			files = nil
		}
	}()
	slices.Sort(names)
	var total int64
	for _, name := range names {
		e, err := openEntry(src, name, uid)
		if err != nil {
			return files, err
		}
		files = append(files, e)
		if total += e.size; total > maxReleaseBytes {
			return files, canon.Refuse(canon.ErrLimit, "the release directory is over %d bytes", int64(maxReleaseBytes))
		}
	}
	return files, nil
}

// openEntry opens name in src and judges it by its descriptor: a link or a file that is not regular is refused by name
// first, and the open refuses a link again (O_NOFOLLOW) and must open the file that the name showed.
func openEntry(src, name string, uid int) (entry, error) {
	path := filepath.Join(src, name)
	label := canon.Quote([]byte(name))
	named, err := os.Lstat(path)
	if err != nil {
		return entry{}, canon.Refuse(release.ErrRelease, "%s: %s", label, cause(err))
	}
	if !named.Mode().IsRegular() {
		return entry{}, canon.Refuse(release.ErrRelease, "%s is not a regular file, and a link to one is refused", label)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: a name that Lstat judged, in the owner's own directory
	if err != nil {
		return entry{}, canon.Refuse(release.ErrRelease, "%s: %s", label, cause(err))
	}
	opened, err := f.Stat()
	switch {
	case err != nil:
		_ = f.Close()
		return entry{}, canon.Refuse(release.ErrRelease, "%s: %s", label, cause(err))
	case !os.SameFile(named, opened) || !opened.Mode().IsRegular():
		_ = f.Close()
		return entry{}, canon.Refuse(release.ErrRelease, "%s changed while it was opened", label)
	}
	if why := entryFault(opened, uid); why != "" {
		_ = f.Close()
		return entry{}, canon.Refuse(release.ErrRelease, "%s %s", label, why)
	}
	if opened.Size() > release.MaxFile {
		_ = f.Close()
		return entry{}, canon.Refuse(canon.ErrLimit, "%s is over the %d bytes a file of a release may have", label, int64(release.MaxFile))
	}
	return entry{name: name, file: f, size: opened.Size()}, nil
}

// entryFault says why fi, the Fstat of an entry of the release directory, cannot be trusted by the user uid ("" if it can):
// someone else owns it, or its group or others can write it. Read bits are not judged, because a release is read by every
// account.
func entryFault(fi fs.FileInfo, uid int) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		return "has no owner information" // what cannot be seen is not known safe
	case int(st.Uid) != uid:
		return fmt.Sprintf("is owned by uid %d, not by the user this runs as (%d)", st.Uid, uid)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Sprintf("has mode %04o, which lets its group or others write it", fi.Mode().Perm())
	}
	return ""
}

// copyFile writes e's file into dir under its name, for the size that was judged, and closes nothing: the caller owns e.
func copyFile(e entry, dir string) error {
	out, err := os.OpenFile(filepath.Join(dir, e.name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // G304: a name from the directory's own listing, in a directory that this run made
	if err != nil {
		return fmt.Errorf("enrol: %s: %s", canon.Quote([]byte(e.name)), cause(err))
	}
	_, copyErr := io.Copy(out, io.LimitReader(e.file, e.size))
	if closeErr := out.Close(); copyErr != nil || closeErr != nil {
		return fmt.Errorf("enrol: copying %s: %w", canon.Quote([]byte(e.name)), errors.Join(copyErr, closeErr))
	}
	return nil
}

// cause is the operating system's own words for err, with no path in them: a name from a release directory is attacker text.
func cause(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}
