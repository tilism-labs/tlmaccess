package packaging_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/enroltest"
	"github.com/tilism-labs/tlmaccess/internal/release"
	"github.com/tilism-labs/tlmaccess/packaging"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

const installerVersion = "v0.2.0"

func newInstallerSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sumOf(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

type served struct {
	files, listed map[string]string
	signer        ssh.Signer
	editSums      func(sums string) string
}

func (s served) write(t *testing.T, dir string, target release.Target) {
	t.Helper()
	at := filepath.Join(dir, target.String())
	if err := os.MkdirAll(at, 0o700); err != nil {
		t.Fatal(err)
	}
	var sums strings.Builder
	for _, name := range slices.Sorted(maps.Keys(s.listed)) {
		sums.WriteString(sumOf(s.listed[name]) + "  " + name + "\n")
	}
	text := sums.String()
	if s.editSums != nil {
		text = s.editSums(text)
	}
	sig, err := sshsig.Sign(s.signer, release.Namespace, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range s.files {
		enroltest.Write(t, filepath.Join(at, name), body)
	}
	enroltest.Write(t, filepath.Join(at, release.SumsName), text)
	enroltest.Write(t, filepath.Join(at, release.SigName), string(sig))
}

func TestInstallerRefusesAReleaseThatIsNotACurrentSignedOne(t *testing.T) {
	target := release.Target{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}
	key := newInstallerSigner(t)
	good := enroltest.ReleaseFiles(target)
	good["install.sh"] = "#!/bin/sh\nexit 1\n"
	good["VERSION"] = installerVersion + "\n"
	const accepted = "verified the release " + installerVersion
	otherTarget := "linux-arm64"
	if target.String() == otherTarget {
		otherTarget = "linux-amd64"
	}
	for _, tt := range []struct {
		name string
		edit func(s *served)
		want string
	}{
		{"a release at the installer's version", func(*served) {}, accepted},
		{"a release below the installer's version", func(s *served) {
			s.files["VERSION"], s.listed["VERSION"] = "v0.1.9\n", "v0.1.9\n"
		}, "is v0.1.9, which is below this installer's v0.2.0"},
		{"a VERSION with 2 numbers, which a lax split reads as 0.3.3", func(s *served) {
			s.files["VERSION"], s.listed["VERSION"] = "v0.3\n", "v0.3\n"
		}, "VERSION holds v0.3, which is not a version vMAJOR.MINOR.PATCH"},
		{"a list with no final newline", func(s *served) { s.editSums = func(sums string) string { return strings.TrimSuffix(sums, "\n") } },
			"SHA256SUMS is empty or does not end in a newline"},
		{"a name that starts with a dot", func(s *served) { s.listed["..x"] = "x" },
			"SHA256SUMS has a line that is not 64 lowercase hex digits, 2 spaces and a name"},
		{"the release's own file", func(s *served) { s.listed[release.PubName] = "x" },
			"SHA256SUMS lists release.pub, which is the release's own file"},
		{"a binary of another platform", func(s *served) { s.listed["tlmaccess-apply-"+otherTarget] = "x" },
			"SHA256SUMS lists tlmaccess-apply-" + otherTarget + ", which is for a platform other than " + target.String()},
		{"a name that the list holds twice", func(s *served) {
			s.editSums = func(sums string) string { first, _, _ := strings.Cut(sums, "\n"); return sums + first + "\n" }
		}, "SHA256SUMS lists VERSION twice"},
		{"an install.sh that the list does not name", func(s *served) { delete(s.listed, "install.sh") },
			"SHA256SUMS does not list install.sh"},
		{"a file whose bytes are not the listed ones", func(s *served) { s.files["install.sh"] = "#!/bin/sh\necho swapped\nexit 1\n" },
			"install.sh has SHA-256 " + sumOf("#!/bin/sh\necho swapped\nexit 1\n")},
		{"a list that another key signed", func(s *served) { s.signer = newInstallerSigner(t) },
			"is not a signature of SHA256SUMS in the namespace tlmaccess-release"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := served{files: maps.Clone(good), listed: maps.Clone(good), signer: key}
			tt.edit(&s)
			stdout, stderr := runInstaller(t, s, target, key)
			verified := strings.Contains(stdout, accepted)
			if tt.want == accepted {
				if !verified {
					t.Errorf("the installer refused a current signed release\nstdout: %s\nstderr: %s", stdout, stderr)
				}
				return
			}
			if verified || !strings.Contains(stderr, tt.want) {
				t.Errorf("the installer said\nstdout: %s\nstderr: %s\nwant a refusal holding %q and no verified release", stdout, stderr, tt.want)
			}
		})
	}
}

// The installer takes the arguments that the install command gives it and refuses any other shape before it fetches
// anything.
func TestInstallerTakesTheInstallCommandsArgumentsAndNoOthers(t *testing.T) {
	target := release.Target{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}
	key := newInstallerSigner(t)
	good := enroltest.ReleaseFiles(target)
	good["install.sh"] = "#!/bin/sh\nexit 1\n"
	good["VERSION"] = installerVersion + "\n"
	const usage = "it takes no arguments, or --coordinator URL --pin PIN [--expect-account CHECK]"
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"the install command's", []string{"--coordinator", "https://coord.example", "--pin", "p", "--expect-account", "9K3K-9CYS-05KH-GE7Z"}, ""},
		{"an account check without its flag", []string{"--coordinator", "https://coord.example", "--pin", "p", "9K3K-9CYS-05KH-GE7Z"}, usage},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr := runInstaller(t, served{files: good, listed: good, signer: key}, target, key, tt.args...)
			verified := strings.Contains(stdout, "verified the release "+installerVersion)
			if tt.want == "" && !verified || tt.want != "" && (verified || !strings.Contains(stderr, tt.want)) {
				t.Errorf("the installer said\nstdout: %s\nstderr: %s\nwant %q, or a verified release for none", stdout, stderr, tt.want)
			}
		})
	}
}

func runInstaller(t *testing.T, s served, target release.Target, key ssh.Signer, args ...string) (stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	s.write(t, filepath.Join(dir, "server"), target)
	script, err := packaging.Installer(string(ssh.MarshalAuthorizedKey(key.PublicKey())), installerVersion, "file://"+filepath.Join(dir, "server"))
	if err != nil {
		t.Fatal(err)
	}
	installPath := filepath.Join(dir, "install")
	enroltest.Write(t, installPath, string(script))
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(t.Context(), "/bin/sh", append([]string{installPath}, args...)...) //nolint:gosec // G204: installPath is the installer that this test rendered in its temp tree
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = &out, &errOut, 10*time.Second
	if err := cmd.Run(); err == nil {
		t.Fatalf("the installer exited 0, and it stops at its root check or the fixture's install.sh\nstdout: %s\nstderr: %s", &out, &errOut)
	}
	return out.String(), errOut.String()
}

//go:embed installer.sh
var installerScript string

var (
	installerMaxFile = regexp.MustCompile(`(?m)^MAX_FILE=(\d+)$`)
	installerTargets = regexp.MustCompile(`(?m)^\s*for _t in ([a-z0-9 -]+); do$`)
	installerNeeds   = regexp.MustCompile(`(?m)^\s*_needs="([^"]*)"$`)
	installerCA      = regexp.MustCompile(`(?m)^\s*case \$TARGET in (\S+)\) _needs="\$_needs (\S+)" ;; esac$`)
)

// The installer is shell, so it holds its own copies of the release's file cap, its targets and the files that a target
// needs. A copy that drifted from internal/release would refuse a good release or accept a file that Verify refuses.
func TestInstallerCopiesTheReleasesCapTargetsAndRequiredFiles(t *testing.T) {
	one := func(re *regexp.Regexp) []string {
		t.Helper()
		m := re.FindAllStringSubmatch(installerScript, -1)
		if len(m) != 1 {
			t.Fatalf("installer.sh matches %v %d times, want exactly 1", re, len(m))
		}
		return m[0][1:]
	}
	if got, err := strconv.Atoi(one(installerMaxFile)[0]); err != nil || got != release.MaxFile {
		t.Errorf("installer.sh caps a file at %v (%v), and release.MaxFile is %d", got, err, release.MaxFile)
	}
	var targets []string
	for _, target := range release.Targets() {
		targets = append(targets, target.String())
	}
	if got := strings.Fields(one(installerTargets)[0]); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(targets))) {
		t.Errorf("installer.sh names the targets %q, and release.Targets are %q", got, targets)
	}
	needs, ca := strings.Fields(one(installerNeeds)[0]), one(installerCA)
	for _, target := range release.Targets() {
		got := slices.Clone(needs)
		if ok, _ := path.Match(ca[0], target.String()); ok {
			got = append(got, ca[1])
		}
		for i, name := range got {
			got[i] = strings.ReplaceAll(name, "$TARGET", target.String())
		}
		want := append(release.Binaries(target), "install.sh", "uninstall.sh", "VERSION")
		if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
			t.Errorf("installer.sh needs %q for %s, and release holds %q plus VERSION", got, target, want)
		}
	}
}

func TestInstallCommandIsTheContractsCommandForEachOS(t *testing.T) {
	f := release.File{Name: "install-v0.2.0.sh", SHA256: strings.Repeat("9c41", 15) + "e07a"}
	const (
		fetch = `d=$(mktemp -d) && curl -fsSLo "$d/install" https://access.tilism.dev/download/server/install-v0.2.0.sh && `
		run   = `sudo sh "$d/install" --coordinator 'https://coord.example:8443' --pin 'it'\''s' --expect-account '9K3K-9CYS-05KH-GE7Z'`
	)
	for _, tt := range []struct{ goos, want string }{
		{"linux", fetch + `echo "` + f.SHA256 + `  $d/install" | sha256sum -c - && ` + run},
		{"freebsd", fetch + "sha256 -c " + f.SHA256 + ` "$d/install" && ` + run},
	} {
		check, err := packaging.HashCheckFor(tt.goos)
		if err != nil {
			t.Fatal(err)
		}
		if got := packaging.InstallCommand(f, check, "https://coord.example:8443", "it's", "9K3K-9CYS-05KH-GE7Z"); got != tt.want {
			t.Errorf("the %s command is %q, want %q", tt.goos, got, tt.want)
		}
	}
}

func TestInstallerSumPinsExactlyOneInstaller(t *testing.T) {
	line := strings.Repeat("ab", 32) + "  install-v0.2.0.sh"
	for _, tt := range []struct {
		name, text string
		want       string
	}{
		{"a line of the signed list", "# a comment\n" + line + "\n", ""},
		{"comments only, as in a dev build", "# a comment\n", packaging.ErrNoInstaller.Error()},
		{"2 lines", line + "\n" + line + "\n", "holds 2 lines"},
		{"a line that names another file", strings.Repeat("ab", 32) + "  install.sh\n", "is not install-VERSION.sh"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := packaging.ParseInstallerSum(tt.text)
			switch {
			case tt.want == "" && (err != nil || got.Name != "install-v0.2.0.sh"):
				t.Errorf("got %+v and %v, want install-v0.2.0.sh", got, err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Errorf("got %+v and %v, want an error holding %q", got, err, tt.want)
			}
		})
	}
}

func TestInstallerRefusesAVersionItsFloorCannotRead(t *testing.T) {
	pub := string(ssh.MarshalAuthorizedKey(newInstallerSigner(t).PublicKey()))
	if _, err := packaging.Installer(pub, "v0.02.0", packaging.InstallerBase); err == nil {
		t.Error("the installer rendered v0.02.0, which its floor check refuses")
	}
}
