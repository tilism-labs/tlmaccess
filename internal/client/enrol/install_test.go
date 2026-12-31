package enrol

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/ownerssh"
	"github.com/tilism-labs/tlmaccess/internal/enroltest"
	"github.com/tilism-labs/tlmaccess/internal/release"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
	"github.com/tilism-labs/tlmaccess/packaging"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

var (
	linuxAMD64   = release.Target{GOOS: "linux", GOARCH: "amd64"}
	linuxARM64   = release.Target{GOOS: "linux", GOARCH: "arm64"}
	freeBSDAMD64 = release.Target{GOOS: "freebsd", GOARCH: "amd64"}
)

func probeAnswer(sys, machine, state string) enroltest.Reply {
	return enroltest.Reply{Text: sys + "\n" + machine + "\n" + state + "\n"}
}

var (
	noApply  = probeAnswer("Linux", "x86_64", "absent")
	hasApply = probeAnswer("Linux", "x86_64", "installed")
)

type installRig struct {
	rig
	rel        Release
	relScratch string
}

func newInstallRig(t *testing.T) installRig {
	t.Helper()
	signer := enroltest.NewSigner(t)
	scratch := t.TempDir()
	return installRig{
		rig:        newRig(t, false),
		relScratch: scratch,
		rel: Release{Dir: enroltest.WriteRelease(t, linuxAMD64, signer), Keys: []ssh.PublicKey{signer.PublicKey()},
			Verifier: realVerifier(t), Scratch: scratch},
	}
}

func (ir installRig) install(t *testing.T) (Installed, error) {
	t.Helper()
	s, err := OpenSession(ir.probeConfig(), testTarget, ir.host.HostKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	got, installErr := Install(t.Context(), s, ir.rel)
	if err := s.Close(); err != nil {
		t.Error(err)
	}
	if left, err := os.ReadDir(ir.relScratch); err != nil || len(left) != 0 {
		t.Errorf("the install left %d entries in its scratch directory, read with %v", len(left), err)
	}
	return got, installErr
}

func commandsOf(h *enroltest.Server) []string {
	var out []string
	for _, c := range h.Seen() {
		out = append(out, c.Command)
	}
	return out
}

func named(commands []string) []string {
	out := make([]string, len(commands))
	for i, c := range commands {
		switch c {
		case probeCommand:
			out[i] = "probe"
		case installCommand:
			out[i] = "install"
		case upgradeCommand:
			out[i] = "upgrade"
		default:
			out[i] = c
		}
	}
	return out
}

func receivedBy(t *testing.T, h *enroltest.Server, command string) []byte {
	t.Helper()
	var got [][]byte
	for _, c := range h.Seen() {
		if c.Command == command {
			got = append(got, c.Stdin)
		}
	}
	if len(got) != 1 {
		t.Fatalf("the host ran %q %d times, want once", command, len(got))
	}
	return got[0]
}

func TestInstallTargetsFromUname(t *testing.T) {
	tests := []struct {
		name         string
		sys, machine string
		want         release.Target
		wantErr      error
	}{
		{name: "linux-amd64", sys: "Linux", machine: "x86_64", want: linuxAMD64},
		{name: "linux-arm64", sys: "Linux", machine: "aarch64", want: linuxARM64},
		{name: "freebsd-amd64, which is also what OPNsense prints", sys: "FreeBSD", machine: "amd64", want: freeBSDAMD64},
		{name: "a Mac", sys: "Darwin", machine: "arm64", wantErr: ErrPlatform},
		{name: "Linux on another processor", sys: "Linux", machine: "riscv64", wantErr: ErrPlatform},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ir := newInstallRig(t)
			if tt.wantErr == nil {
				ir.rel.Dir = ""
			}
			ir.host.Script(probeCommand, probeAnswer(tt.sys, tt.machine, "installed"))
			ir.rel.afterCopy = func() { t.Error("a release was copied for a host that is not on a platform of a release") }
			got, err := ir.install(t)
			if !errors.Is(err, tt.wantErr) || got.Target != tt.want {
				t.Errorf("Install = %+v, %v, want the target %v and %v", got, err, tt.want, tt.wantErr)
			}
			if cmds := commandsOf(ir.host); !slices.Equal(cmds, []string{probeCommand}) {
				t.Errorf("the host ran %q, want the probe alone", named(cmds))
			}
		})
	}
}

func TestInstallRefusesWhatItDidNotVerify(t *testing.T) {
	big := func(t *testing.T, ir *installRig, size int64, names ...string) {
		t.Helper()
		for _, name := range names {
			if err := os.Truncate(filepath.Join(ir.rel.Dir, name), size); err != nil {
				t.Fatal(err)
			}
		}
	}
	tests := []struct {
		name       string
		probes     []enroltest.Reply
		install    enroltest.Reply
		setup      func(t *testing.T, ir *installRig)
		beforeCopy bool
		wantErr    error
		wantExit   int
		wantText   string
		runs       []string
	}{
		{
			name: "a release that another key signed, and that holds that key as its release.pub",
			setup: func(t *testing.T, ir *installRig) {
				ir.rel.Dir = enroltest.WriteRelease(t, linuxAMD64, enroltest.NewSigner(t))
			},
			wantErr: sshsig.ErrUntrustedKey, runs: []string{probeCommand},
		},
		{
			name: "a file that is a link to a file with the signed bytes",
			setup: func(t *testing.T, ir *installRig) {
				elsewhere := filepath.Join(t.TempDir(), "uninstall.sh")
				enroltest.Write(t, elsewhere, enroltest.ReleaseFiles(linuxAMD64)["uninstall.sh"])
				link := filepath.Join(ir.rel.Dir, "uninstall.sh")
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(elsewhere, link); err != nil {
					t.Fatal(err)
				}
			},
			beforeCopy: true, wantErr: release.ErrRelease, runs: []string{probeCommand},
		},
		{
			name: "33 entries",
			setup: func(t *testing.T, ir *installRig) {
				for i := range 25 {
					enroltest.Write(t, filepath.Join(ir.rel.Dir, "extra-"+string(rune('a'+i))), "x")
				}
			},
			beforeCopy: true, wantErr: canon.ErrLimit, runs: []string{probeCommand},
		},
		{
			name:       "a file over the most that a release's file may have",
			setup:      func(t *testing.T, ir *installRig) { big(t, ir, release.MaxFile+1, "tlmaccess-apply-linux-amd64") },
			beforeCopy: true, wantErr: canon.ErrLimit, runs: []string{probeCommand},
		},
		{
			name: "files that are each under the cap and over it together",
			setup: func(t *testing.T, ir *installRig) {
				big(t, ir, 200<<20, "tlmaccess-apply-linux-amd64", "tlmaccess-syncd-linux-amd64", "tlmaccess-apply.service")
			},
			beforeCopy: true, wantErr: canon.ErrLimit, runs: []string{probeCommand},
		},
		{
			name: "a file that its group can write",
			setup: func(t *testing.T, ir *installRig) {
				if err := os.Chmod(filepath.Join(ir.rel.Dir, "tlmaccess-syncd-linux-amd64"), 0o664); err != nil { //nolint:gosec // G302: the file that the row needs is 1 that its group can write
					t.Fatal(err)
				}
			},
			beforeCopy: true, wantErr: release.ErrRelease, runs: []string{probeCommand},
		},
		{
			name:    "a release for another platform than the host's",
			probes:  []enroltest.Reply{probeAnswer("Linux", "aarch64", "absent")},
			wantErr: release.ErrRelease, runs: []string{probeCommand},
		},
		{
			name:       "no release keys",
			setup:      func(_ *testing.T, ir *installRig) { ir.rel.Keys = nil },
			beforeCopy: true, wantErr: release.ErrNoReleaseKey,
		},
		{
			name:       "no verifier of the signature",
			setup:      func(_ *testing.T, ir *installRig) { ir.rel.Verifier = nil },
			beforeCopy: true, wantErr: ErrNoVerifier,
		},
		{
			name: "a scratch directory that its group can write, in which another user could swap the copy",
			setup: func(t *testing.T, ir *installRig) {
				if err := os.Chmod(ir.rel.Scratch, 0o775); err != nil { //nolint:gosec // G302: the directory that the row needs is 1 that its group can write
					t.Fatal(err)
				}
			},
			beforeCopy: true, wantErr: ErrScratchShared, runs: []string{probeCommand},
		},
		{
			name: "a scratch directory of the user's own, in a directory that its group can write",
			setup: func(t *testing.T, ir *installRig) {
				parent := t.TempDir()
				if err := os.Chmod(parent, 0o775); err != nil { //nolint:gosec // G302: the directory that the row needs is 1 that its group can write
					t.Fatal(err)
				}
				ir.rel.Scratch = filepath.Join(parent, "scratch")
				if err := os.Mkdir(ir.rel.Scratch, 0o700); err != nil {
					t.Fatal(err)
				}
			},
			beforeCopy: true, wantErr: ErrScratchShared, runs: []string{probeCommand},
		},
		{
			name:    "no release for a host that has no tlmaccess-apply",
			setup:   func(_ *testing.T, ir *installRig) { ir.rel.Dir = "" },
			wantErr: ErrNeedRelease, runs: []string{probeCommand},
		},
		{
			name:    "a host that has no tlmaccess-apply after the install",
			probes:  []enroltest.Reply{noApply},
			wantErr: ErrInstall, runs: []string{probeCommand, installCommand, probeCommand},
		},
		{
			name:    "an install script that fails",
			install: enroltest.Reply{Status: 1},
			wantErr: ErrInstall, runs: []string{probeCommand, installCommand},
		},
		{
			name:    "an install that prints more than the cap",
			install: enroltest.Reply{Text: strings.Repeat("x", 64<<10+1)},
			wantErr: ownerssh.ErrTooLong, runs: []string{probeCommand, installCommand},
		},
		{
			name:    "an install that fails after printing more than the cap on its standard error",
			install: enroltest.Reply{Stderr: strings.Repeat("x", 64<<10+1), Status: 1},
			wantErr: ErrInstall, wantText: "(65536 bytes)", runs: []string{probeCommand, installCommand},
		},
		{
			name:    "a probe that is not 3 lines",
			probes:  []enroltest.Reply{{Text: "Linux\nx86_64\n"}},
			wantErr: ErrProbe, runs: []string{probeCommand},
		},
		{
			name:    "a probe whose third line is neither of its words",
			probes:  []enroltest.Reply{probeAnswer("Linux", "x86_64", "maybe")},
			wantErr: ErrProbe, runs: []string{probeCommand},
		},
		{
			name:     "a probe that did not run",
			probes:   []enroltest.Reply{{Status: 4}},
			wantExit: 4, runs: []string{probeCommand},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ir := newInstallRig(t)
			probes := tt.probes
			if probes == nil {
				probes = []enroltest.Reply{noApply, hasApply}
			}
			ir.host.Script(probeCommand, probes...)
			ir.host.Script(installCommand, tt.install)
			if tt.setup != nil {
				tt.setup(t, &ir)
			}
			if tt.beforeCopy {
				ir.rel.afterCopy = func() { t.Error("the release was copied, which a refusal that costs nothing comes before") }
			}
			got, err := ir.install(t)
			var exit *exec.ExitError
			switch {
			case err == nil:
				t.Errorf("Install = %+v, nil, want a refusal", got)
			case tt.wantExit != 0 && (!errors.As(err, &exit) || exit.ExitCode() != tt.wantExit):
				t.Errorf("Install = %v, want a failed ssh that ended with %d", err, tt.wantExit)
			case tt.wantExit == 0 && !errors.Is(err, tt.wantErr):
				t.Errorf("Install = %v, want %v", err, tt.wantErr)
			case !strings.Contains(err.Error(), tt.wantText):
				t.Errorf("Install = %v, want text %q", err, tt.wantText)
			}
			if cmds := commandsOf(ir.host); !slices.Equal(cmds, tt.runs) {
				t.Errorf("the host ran %q, want %q", named(cmds), named(tt.runs))
			}
		})
	}
}

func TestInstallSaysWhyTheScriptFailed(t *testing.T) {
	long := "install.sh: " + strings.Repeat("x", 400)
	tests := []struct {
		name    string
		stderr  string
		wantEnd string
	}{
		{
			name:    "many lines that end with the reason",
			stderr:  "Created symlink '/etc/systemd/system/a.service' -> '/lib/systemd/system/a.service'.\n\ninstall.sh: /usr/local/sbin is not owned by root\n",
			wantEnd: `exit status 1 and said "install.sh: /usr/local/sbin is not owned by root"`,
		},
		{
			name:    "a reason over the cap",
			stderr:  "a step\n" + long + "\n",
			wantEnd: "exit status 1 and said " + strconv.Quote(long[:hostreport.MaxRefusedText]) + "... (412 bytes)",
		},
		{
			name:    "a reason that comes after more than the cap of output",
			stderr:  strings.Repeat("y", maxInstallOutput+1) + "\ninstall.sh: boom\n",
			wantEnd: `exit status 1 and said "install.sh: boom"`,
		},
		{
			name:    "nothing on standard error",
			wantEnd: "the install script ended with exit status 1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ir := newInstallRig(t)
			ir.host.Script(probeCommand, noApply, hasApply)
			ir.host.Script(installCommand, enroltest.Reply{Stderr: tt.stderr, Status: 1})
			_, err := ir.install(t)
			if !errors.Is(err, ErrInstall) || !strings.HasSuffix(err.Error(), tt.wantEnd) {
				t.Errorf("Install = %v, want %v and an error that ends with %q", err, ErrInstall, tt.wantEnd)
			}
		})
	}
}

func TestEntryFaultJudgesTheOwnerAndWhoCanWrite(t *testing.T) {
	tests := []struct {
		name     string
		mode     os.FileMode
		uidShift int
		want     bool
	}{
		{name: "the user's own file that others can read", mode: 0o644},
		{name: "a file that another user owns", mode: 0o644, uidShift: 1, want: true},
		{name: "a file that others can write", mode: 0o646, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "file")
			enroltest.Write(t, path, "x")
			if err := os.Chmod(path, tt.mode); err != nil {
				t.Fatal(err)
			}
			fi, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if why := entryFault(fi, os.Geteuid()+tt.uidShift); (why != "") != tt.want {
				t.Errorf("entryFault = %q, want a fault: %v", why, tt.want)
			}
		})
	}
}

func TestAncestorFaultJudgesWhoCanReplaceTheCopy(t *testing.T) {
	tests := []struct {
		name     string
		mode     os.FileMode
		uidShift int
		want     bool
	}{
		{name: "the user's own directory that others can read", mode: 0o755},
		{name: "a directory that its group can write", mode: 0o775, want: true},
		{name: "a directory that others can write", mode: 0o757, want: true},
		{name: "a sticky directory that others can write", mode: 0o777 | os.ModeSticky},
		{name: "a directory that another user owns", mode: 0o755, uidShift: 1, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.uidShift != 0 && os.Geteuid() == 0 {
				t.Skip("root owns the directory, and root's directories pass")
			}
			path := filepath.Join(t.TempDir(), "dir")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tt.mode); err != nil {
				t.Fatal(err)
			}
			fi, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if why := ancestorFault(fi, os.Geteuid()+tt.uidShift); (why != "") != tt.want {
				t.Errorf("ancestorFault = %q, want a fault: %v", why, tt.want)
			}
		})
	}
}

func archived(t *testing.T, raw []byte) (map[string]string, map[string]*tar.Header) {
	t.Helper()
	bodies, headers := map[string]string{}, map[string]*tar.Header{}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return bodies, headers
		}
		if err != nil {
			t.Fatalf("the archive is not a tar archive: %v", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		bodies[h.Name], headers[h.Name] = string(body), h
	}
}

func TestInstallSendsOnlyTheVerifiedCopy(t *testing.T) {
	tests := []struct {
		name    string
		probes  []enroltest.Reply
		noDir   bool
		want    Installed
		wantRun []string
	}{
		{
			name: "a host with no tlmaccess-apply", probes: []enroltest.Reply{noApply, hasApply}, want: Installed{Target: linuxAMD64, Fresh: true},
			wantRun: []string{probeCommand, installCommand, probeCommand},
		},
		{
			name: "an installed host and a release, which is checked by the host first", probes: []enroltest.Reply{hasApply, hasApply},
			want: Installed{Target: linuxAMD64}, wantRun: []string{probeCommand, upgradeCommand, probeCommand},
		},
		{name: "an installed host and no release", probes: []enroltest.Reply{hasApply}, noDir: true, want: Installed{Target: linuxAMD64}, wantRun: []string{probeCommand}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ir := newInstallRig(t)
			signed := map[string]string{}
			for _, name := range []string{release.SumsName, release.SigName, "release.pub"} {
				signed[name] = enroltest.Snapshot(filepath.Join(ir.rel.Dir, name))
			}
			maps.Copy(signed, enroltest.ReleaseFiles(linuxAMD64))
			ir.host.Script(probeCommand, tt.probes...)
			ir.host.Script(installCommand, enroltest.Reply{})
			ir.host.Script(upgradeCommand, enroltest.Reply{})
			if tt.noDir {
				ir.rel.Dir = ""
			}
			dir := ir.rel.Dir
			ir.rel.afterCopy = func() {
				enroltest.Write(t, filepath.Join(dir, "install.sh"), "an install script that was never signed")
			}
			ir.rel.afterVerify = func(copyDir string) {
				enroltest.Write(t, filepath.Join(copyDir, "stray.sh"), "a script that Verify never covered")
			}
			got, err := ir.install(t)
			if err != nil || got != tt.want {
				t.Fatalf("Install = %+v, %v, want %+v", got, err, tt.want)
			}
			if cmds := commandsOf(ir.host); !slices.Equal(cmds, tt.wantRun) {
				t.Fatalf("the host ran %q, want %q", named(cmds), named(tt.wantRun))
			}
			if tt.noDir {
				return
			}
			bodies, headers := archived(t, receivedBy(t, ir.host, tt.wantRun[1]))
			if !maps.Equal(bodies, signed) {
				t.Errorf("the archive holds %d files with bytes that are not the verified copy's: %v", len(bodies), slices.Sorted(maps.Keys(bodies)))
			}
			for name, h := range headers {
				wantMode := int64(0o644)
				if slices.Contains([]string{"install.sh", "uninstall.sh", "tlmaccess-apply-linux-amd64", "tlmaccess-syncd-linux-amd64", "tlmaccess-ca-linux-amd64"}, name) {
					wantMode = 0o755
				}
				if h.Typeflag != tar.TypeReg || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || h.Mode != wantMode {
					t.Errorf("%s has type %c, owner %d:%d (%q:%q) and mode %o, want a regular file of root's with mode %o", name, h.Typeflag, h.Uid, h.Gid, h.Uname, h.Gname, h.Mode, wantMode)
				}
			}
		})
	}
}

func TestInstallScriptsSurviveTheLoginShell(t *testing.T) {
	for name, command := range map[string]string{"probe": probeCommand, "install": installCommand, "upgrade": upgradeCommand, "enroll": enrollCommand, "pull": pullCommand, "rollback": rollbackCommand,
		"ca uninstall": caUninstallCommand, "ca installed": caInstalledCommand, "receive": ReceiveCommand, "status": StatusCommand} {
		first, last := strings.Index(command, "'"), strings.LastIndex(command, "'")
		if strings.Count(command, "'") != 2 || last != len(command)-1 || strings.ContainsAny(command[first+1:last], "\n!") {
			t.Errorf("the %s command holds a single quote, a newline or a ! inside its 1 word, or does not end with it: %s", name, command)
		}
	}
	verify, run := strings.Index(upgradeScript, "verify-release"), strings.Index(upgradeScript, `; /bin/sh "$d"/install.sh`)
	if verify < 0 || run < verify {
		t.Errorf("the upgrade script has sh read install.sh at %d and runs verify-release at %d, want both, with verify-release first", run, verify)
	}
	if strings.Contains(installScript, "verify-release") {
		t.Error("the install script runs verify-release, which a host with no tlmaccess-apply does not have")
	}
	out, err := exec.CommandContext(t.Context(), "sh", "-c", probeCommand).Output()
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if err != nil || len(lines) != 3 || (lines[2] != "installed" && lines[2] != "absent") {
		t.Errorf("the probe printed %q, %v, want 3 lines that end in installed or absent", out, err)
	}
}

func TestInstallScriptUnpacksAndRunsTheReleasesInstallerAndLeavesNothing(t *testing.T) {
	tests := []struct {
		name     string
		install  string
		wantExit int
		wantOut  string
	}{
		{name: "an installer that succeeds", install: "#!/bin/sh\ncat \"$(dirname \"$0\")/payload\"\n", wantOut: "the payload\n"},
		{name: "an installer that fails ends the script with its status", install: "#!/bin/sh\ncat \"$(dirname \"$0\")/payload\"; exit 3\n", wantExit: 3, wantOut: "the payload\n"},
		// An interpreter that does not exist stands in for a noexec /tmp: the kernel can't start the file, and sh can read it.
		{name: "an installer that the kernel can't start", install: "#!/nonexistent/sh\ncat \"$(dirname \"$0\")/payload\"\n", wantOut: "the payload\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src, tmp := t.TempDir(), t.TempDir()
			enroltest.Write(t, filepath.Join(src, "install.sh"), tt.install)
			enroltest.Write(t, filepath.Join(src, "payload"), "the payload\n")
			var archive bytes.Buffer
			if err := writeArchive(&archive, src, []string{"install.sh", "payload"}, linuxAMD64); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "sh", "-c", strings.TrimPrefix(installCommand, "sudo -n ")) //nolint:gosec // G204: the package's own constant script
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + tmp}
			cmd.Stdin = &archive
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			status := 0
			if err := cmd.Run(); err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
				status = exit.ExitCode()
			}
			if status != tt.wantExit || stdout.String() != tt.wantOut {
				t.Errorf("the script ended with status %d and printed %q, want %d and %q\nstderr: %s", status, stdout.String(), tt.wantExit, tt.wantOut, stderr.String())
			}
			if left, err := os.ReadDir(tmp); err != nil || len(left) != 0 {
				t.Errorf("the script left %d entries in the directory that mktemp -d made them in, read with %v", len(left), err)
			}
		})
	}
}

func TestSudoCommandsFindNoProgramThroughPATH(t *testing.T) {
	// Each command runs here as the test's user, root in a CI container, and names its program by directory, so it would run
	// the machine's real tlmaccess-apply or tlmaccess-ca, whose --uninstall would remove this machine's CA.
	for _, program := range []string{"tlmaccess-apply", "tlmaccess-ca"} {
		if _, err := os.Stat(filepath.Join(packaging.LinuxSbin, program)); err == nil {
			t.Skipf("this machine has a %s, which these commands would run", program)
		}
	}
	for name, command := range map[string]string{"install": installCommand, "upgrade": upgradeCommand, "enroll": enrollCommand, "pull": pullCommand, "rollback": rollbackCommand,
		"ca uninstall": caUninstallCommand, "ca installed": caInstalledCommand, "receive": ReceiveCommand, "status": StatusCommand} {
		t.Run(name, func(t *testing.T) {
			// Under root's PATH a tlmaccess-apply named by its program name is found on Linux (/usr/sbin) but not on FreeBSD
			// (/usr/local/sbin), so only a name that holds its directory is right on both.
			if all, byDirectory := strings.Count(command, "tlmaccess-apply"), strings.Count(command, `"$b"/tlmaccess-apply`); all != byDirectory {
				t.Errorf("the %s command runs tlmaccess-apply %d times and names it by its directory %d times", name, all, byDirectory)
			}
			planted, marks, tmp := t.TempDir(), t.TempDir(), t.TempDir()
			for _, program := range []string{"sh", "uname", "mktemp", "tar", "rm", "tlmaccess-apply"} {
				stub := "#!/bin/sh\n: > '" + filepath.Join(marks, program) + "'\n"
				testexe.Write(t, filepath.Join(planted, program), stub)
			}
			cmd := exec.CommandContext(t.Context(), "sh", "-c", strings.TrimPrefix(command, "sudo -n ")) //nolint:gosec // G204: the package's own constant command
			cmd.Env = []string{"PATH=" + planted + ":" + os.Getenv("PATH"), "TMPDIR=" + tmp}
			if err := cmd.Run(); err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
			}
			found, err := os.ReadDir(marks)
			if err != nil {
				t.Fatal(err)
			}
			if len(found) != 0 {
				names := make([]string, len(found))
				for i, f := range found {
					names[i] = f.Name()
				}
				t.Errorf("the %s command ran %q from the PATH that it was started with, as root, which is what a planted /usr/local/sbin would give it", name, names)
			}
		})
	}
}
