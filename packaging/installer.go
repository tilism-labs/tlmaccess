package packaging

import (
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/release"
)

// installerTemplate is the installer before release prep renders its version, base URL and release keys into it.
//
//go:embed installer.sh
var installerTemplate string

// installerSum is the line of a release's signed SHA256SUMS that names the installer, so that the tlmaccess binary pins the
// installer that its own release signed. ci/release.sh refuses a build whose installer is not the one named here.
//
//go:embed installer.sum
var installerSum string

// InstallerBase is the URL that the installers and the releases are served under: an installer at InstallerBase/NAME, and
// the newest release of a platform at InstallerBase/TARGET/.
const InstallerBase = "https://access.tilism.dev/download/server"

// ErrNoInstaller is a build that pins no installer, which prints no install command.
var ErrNoInstaller = errors.New("this Tilism Access is a development build, which pins no installer, so it has no install command to print")

// installerVersion is a version that the installer's own check (version_key in installer.sh) reads: vMAJOR.MINOR.PATCH, with
// no leading zero and at most 9 digits each.
var installerVersion = regexp.MustCompile(`^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

const (
	installerPrefix = "install-"
	installerSuffix = ".sh"
)

func InstallerName(version string) (string, error) {
	if !installerVersion.MatchString(version) {
		return "", fmt.Errorf("packaging: %s is not a version vMAJOR.MINOR.PATCH", canon.Quote([]byte(version)))
	}
	return installerPrefix + version + installerSuffix, nil
}

// Installer renders the installer of version, which serves releases from base and checks them under the keys of pub, the
// key text of release.pub. Every value goes into the script single-quoted, so none of it is read as shell syntax.
func Installer(pub, version, base string) ([]byte, error) {
	if _, err := InstallerName(version); err != nil {
		return nil, err
	}
	if base == "" || strings.HasSuffix(base, "/") {
		return nil, errors.New("packaging: the installer's base URL is empty or ends in a slash")
	}
	keys, err := release.Keys(pub)
	if err != nil {
		return nil, err
	}
	var signers, lines []string
	for _, k := range keys {
		line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
		lines = append(lines, line)
		signers = append(signers, release.Namespace+` namespaces="`+release.Namespace+`" `+line)
	}
	out := installerTemplate
	for _, r := range []struct{ marker, value string }{
		{"@VERSION@", version},
		{"@BASE@", base},
		{"@SIGNERS@", strings.Join(signers, "\n")},
		{"@RELEASE_PUB@", strings.Join(lines, "\n")},
	} {
		if strings.Count(out, r.marker) != 1 {
			return nil, fmt.Errorf("packaging: the installer template holds %s %d times, want 1", r.marker, strings.Count(out, r.marker))
		}
		out = strings.Replace(out, r.marker, canon.ShellQuoted(r.value), 1)
	}
	return []byte(out), nil
}

// PinnedInstaller is the installer that this build pins: its file name and SHA-256, from the 1 line of installer.sum. A
// build whose file holds no line is [ErrNoInstaller].
func PinnedInstaller() (release.File, error) { return parseInstallerSum(installerSum) }

func parseInstallerSum(text string) (release.File, error) {
	var lines []string
	for line := range strings.SplitSeq(text, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	switch len(lines) {
	case 0:
		return release.File{}, ErrNoInstaller
	case 1:
	default:
		return release.File{}, fmt.Errorf("packaging: installer.sum holds %d lines, want 1", len(lines))
	}
	f, err := release.ParseLine(lines[0])
	if err != nil {
		return release.File{}, fmt.Errorf("packaging: installer.sum: %w", err)
	}
	version := strings.TrimSuffix(strings.TrimPrefix(f.Name, installerPrefix), installerSuffix)
	if name, err := InstallerName(version); err != nil || name != f.Name {
		return release.File{}, fmt.Errorf("packaging: installer.sum names %s, which is not install-VERSION.sh", canon.Quote([]byte(f.Name)))
	}
	return f, nil
}

type HashCheck func(sha256 string) string

// HashCheckFor is the hash check of goos, linux or freebsd (OPNsense included): sha256sum on Linux, and sha256 -c on
// FreeBSD, which has no sha256sum before 14.0. Any other OS is an error.
func HashCheckFor(goos string) (HashCheck, error) {
	switch goos {
	case "linux":
		return func(sum string) string { return `echo "` + sum + `  $d/install" | sha256sum -c -` }, nil
	case "freebsd":
		return func(sum string) string { return "sha256 -c " + sum + ` "$d/install"` }, nil
	}
	return nil, fmt.Errorf("the install command is for --os linux or --os freebsd, for FreeBSD and OPNsense, and %s is neither", canon.Quote([]byte(goos)))
}

// InstallCommand is the command that the owner pastes on a server to install f and join the account on the coordinator at
// url with pin, taking an answer only from the account whose check is account. It downloads f into a directory of mktemp
// -d, which only the installing user can write, and runs it under sudo only once check has found f's SHA-256.
func InstallCommand(f release.File, check HashCheck, url, pin, account string) string {
	return `d=$(mktemp -d) && curl -fsSLo "$d/install" ` + InstallerBase + "/" + f.Name + " && " + check(f.SHA256) +
		` && sudo sh "$d/install" --coordinator ` + canon.ShellQuoted(url) + " --pin " + canon.ShellQuoted(pin) +
		" --expect-account " + canon.ShellQuoted(account)
}
