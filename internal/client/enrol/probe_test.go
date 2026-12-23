package enrol

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/ownerssh"
	"github.com/tilism-labs/tlmaccess/internal/enroltest"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
)

const (
	testHost   = "probe-target"
	testTarget = "owner@" + testHost
)

type rig struct {
	host    *enroltest.Server
	owner   enroltest.Owner
	scratch string
	port    int
}

func newRig(t *testing.T, withOther bool, config ...string) rig {
	t.Helper()
	h := enroltest.NewServer(t, withOther)
	return rig{host: h, owner: enroltest.NewOwner(t, h, testHost, config...), scratch: t.TempDir()}
}

func (r rig) addr() string { return fmt.Sprintf("[127.0.0.1]:%d", r.host.Port) }

func (r rig) entry(host string, key ssh.PublicKey) string { return host + " " + enroltest.KeyLine(key) }

func (r rig) probeConfig() ProbeConfig {
	return ProbeConfig{Environ: os.Environ(), Config: r.owner.Config, Scratch: r.scratch, Port: r.port}
}

func (r rig) probe(t *testing.T, target, fingerprint string) (hosts.Seen, error) {
	t.Helper()
	return r.owed(t, Probe, target, fingerprint)
}

func (r rig) owed(t *testing.T, read func(context.Context, ProbeConfig, string, string) (hosts.Seen, error), target, fingerprint string) (hosts.Seen, error) {
	t.Helper()
	before := enroltest.Snapshot(r.owner.KnownHosts)
	seen, err := read(t.Context(), r.probeConfig(), target, fingerprint)
	if after := enroltest.Snapshot(r.owner.KnownHosts); after != before {
		t.Errorf("the owner's known_hosts was written: it was %q and is %q", before, after)
	}
	left, readErr := os.ReadDir(r.scratch)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(left) != 0 {
		t.Errorf("the probe left %d entries in its scratch directory", len(left))
	}
	return seen, err
}

func TestProbeRefusesWhatTheOwnerSshDidNotAuthenticate(t *testing.T) {
	tests := []struct {
		name                       string
		config                     []string
		otherKey                   bool
		setup                      func(t *testing.T, r *rig)
		target                     string
		withFingerprint            bool
		wantErr                    error
		wantKnown                  hosts.KnownHosts
		wantDecide                 error
		wantText                   string
		noConnection, noCredential bool
	}{
		{
			name:     "an entry of another key type that disagrees is a disagreement",
			otherKey: true,
			setup: func(t *testing.T, r *rig) {
				enroltest.Write(t, r.owner.KnownHosts, r.entry(r.addr(), enroltest.NewECDSASigner(t).PublicKey()))
			},
			wantKnown: hosts.KnownHostsDisagrees, wantDecide: hosts.ErrKnownHostsDisagree,
		},
		{
			name:     "an entry under the host key alias, on a port other than 22, that disagrees is a disagreement",
			config:   []string{"HostKeyAlias probe-alias"},
			otherKey: true,
			setup: func(t *testing.T, r *rig) {
				enroltest.Write(t, r.owner.KnownHosts, r.entry("probe-alias", enroltest.NewECDSASigner(t).PublicKey()))
			},
			wantKnown: hosts.KnownHostsDisagrees, wantDecide: hosts.ErrKnownHostsDisagree,
		},
		{
			name:    "a host that prints another key than it presented",
			setup:   func(t *testing.T, r *rig) { r.host.Print(enroltest.KeyLine(enroltest.NewSigner(t).PublicKey())) },
			wantErr: ErrKeyMismatch,
		},
		{
			name:         "a host that is offered no credential before its key is checked",
			noCredential: true,
			wantKnown:    hosts.KnownHostsAbsent, wantDecide: hosts.ErrNoTerminal,
		},
		{
			name:    "a target that ssh would read as an option",
			target:  "-oProxyCommand=x",
			wantErr: ErrBadTarget, noConnection: true,
		},
		{
			name:    "a host that prints more than the cap",
			setup:   func(_ *testing.T, r *rig) { r.host.Print(strings.Repeat("a", 8<<10)) },
			wantErr: ownerssh.ErrTooLong,
		},
		{
			name: "a key that authenticated the session and is not the key that the host presented, with a fingerprint",
			setup: func(t *testing.T, r *rig) {
				enroltest.Write(t, r.owner.KnownHosts, r.entry(r.addr(), r.host.HostKey.PublicKey()))
				r.host.Print(enroltest.KeyLine(enroltest.NewSigner(t).PublicKey()), enroltest.KeyLine(r.host.HostKey.PublicKey()))
			},
			withFingerprint: true,
			wantErr:         ErrKeyMismatch,
		},
		{
			name: "a known_hosts file that ssh-keygen cannot search",
			setup: func(t *testing.T, r *rig) {
				enroltest.Write(t, r.owner.KnownHosts, r.entry(r.addr(), enroltest.NewSigner(t).PublicKey()))
				if err := os.Chmod(r.owner.KnownHosts, 0); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrSearch,
		},
		{
			name:     "a host whose OpenSSH cannot list a key revocation list",
			setup:    func(_ *testing.T, r *rig) { r.host.ListKRLWith(krlRefusedStatus) },
			wantErr:  ErrNoKRLListing,
			wantText: "this host's OpenSSH can't list a key revocation list; Tilism Access needs OpenSSH 8.4 or later",
		},
		{
			name:    "a host where the check of the key revocation list could not run",
			setup:   func(_ *testing.T, r *rig) { r.host.ListKRLWith(4) },
			wantErr: ErrKRLCheck,
		},
		{
			name: "a scratch directory that ssh would split into 2 files",
			setup: func(t *testing.T, r *rig) {
				r.scratch = filepath.Join(r.scratch, "a b")
				if err := os.Mkdir(r.scratch, 0o700); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrScratch, noConnection: true,
		},
		{
			name:    "a port that no ssh connects to",
			setup:   func(_ *testing.T, r *rig) { r.port = 70000 },
			wantErr: ErrPort, noConnection: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, tt.otherKey, tt.config...)
			if tt.setup != nil {
				tt.setup(t, &r)
			}
			var fingerprint string
			if tt.withFingerprint {
				fingerprint = ssh.FingerprintSHA256(r.host.HostKey.PublicKey())
			}
			seen, err := r.probe(t, cmp.Or(tt.target, testTarget), fingerprint)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Probe = %v, want %v", err, tt.wantErr)
			}
			if tt.wantText != "" && err.Error() != tt.wantText {
				t.Errorf("the refusal reads %q, want %q", err.Error(), tt.wantText)
			}
			if tt.wantErr == nil {
				if seen.KnownHosts != tt.wantKnown {
					t.Errorf("Probe says known_hosts is %d, want %d", seen.KnownHosts, tt.wantKnown)
				}
				if _, err := (hosts.Hosts{}).Decide("web1", seen, nil); !errors.Is(err, tt.wantDecide) {
					t.Errorf("Decide = %v, want %v", err, tt.wantDecide)
				}
			}
			for i, c := range r.host.Seen() {
				if tt.noConnection {
					t.Fatalf("the host was connected to, and ran %q", c.Command)
				}
				if tt.noCredential && c.Offered != 0 && c.Command == "" {
					t.Errorf("connection %d was offered %d keys and ran nothing, so they went before the host key was checked", i, c.Offered)
				}
			}
		})
	}
}

func TestProbeSeesWhatVouchedForTheKey(t *testing.T) {
	tests := []struct {
		name        string
		config      []string
		known       func(r rig) string
		fingerprint func(host ssh.PublicKey) string
		wantKnown   hosts.KnownHosts
		wantConns   int
		wantPin     hosts.Pin
	}{
		{
			name:      "an entry that authenticated the session gives its key",
			known:     func(r rig) string { return r.entry(r.addr(), r.host.HostKey.PublicKey()) },
			wantKnown: hosts.KnownHostsAuthenticated, wantConns: 2, wantPin: hosts.PinKnownHosts,
		},
		{
			name:      "an entry under the host key alias authenticates the session, whatever the port",
			config:    []string{"HostKeyAlias probe-alias"},
			known:     func(r rig) string { return r.entry("probe-alias", r.host.HostKey.PublicKey()) },
			wantKnown: hosts.KnownHostsAuthenticated, wantConns: 2, wantPin: hosts.PinKnownHosts,
		},
		{
			name:      "no entry gives the key that the host presented",
			known:     func(rig) string { return "" },
			wantKnown: hosts.KnownHostsAbsent, wantConns: 4, wantPin: hosts.PinFirstUse,
		},
		{
			name:        "an authenticated entry and a fingerprint give the presented key and the fingerprint",
			known:       func(r rig) string { return r.entry(r.addr(), r.host.HostKey.PublicKey()) },
			fingerprint: ssh.FingerprintSHA256,
			wantKnown:   hosts.KnownHostsAuthenticated, wantConns: 4, wantPin: hosts.PinFingerprint,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, false, tt.config...)
			enroltest.Write(t, r.owner.KnownHosts, tt.known(r))
			var fingerprint string
			if tt.fingerprint != nil {
				fingerprint = tt.fingerprint(r.host.HostKey.PublicKey())
			}
			seen, err := r.probe(t, testTarget, fingerprint)
			if err != nil {
				t.Fatalf("Probe = %v", err)
			}
			if seen.KnownHosts != tt.wantKnown || seen.Fingerprint != fingerprint || !bytes.Equal(seen.Key.Marshal(), r.host.HostKey.PublicKey().Marshal()) {
				t.Errorf("Probe = %+v, want the host's key, %d and fingerprint %q", seen, tt.wantKnown, fingerprint)
			}
			if got := len(r.host.Seen()); got != tt.wantConns {
				t.Errorf("the host saw %d connections, want %d", got, tt.wantConns)
			}
			pin, err := (hosts.Hosts{}).Decide("web1", seen, func() (string, error) { return "", nil })
			if err != nil || pin != tt.wantPin {
				t.Errorf("Decide = %q, %v, want %q", pin, err, tt.wantPin)
			}
		})
	}
}

func TestProbePresentedReadsOnlyThePresentedKey(t *testing.T) {
	r := newRig(t, false)
	r.host.Print(enroltest.KeyLine(enroltest.NewSigner(t).PublicKey()))
	fingerprint := ssh.FingerprintSHA256(r.host.HostKey.PublicKey())
	seen, err := r.owed(t, ProbePresented, testTarget, fingerprint)
	if err != nil {
		t.Fatalf("ProbePresented = %v, want the host's key", err)
	}
	if seen.Fingerprint != fingerprint || !bytes.Equal(seen.Key.Marshal(), r.host.HostKey.PublicKey().Marshal()) {
		t.Errorf("ProbePresented = %+v, want the host's key and fingerprint %q", seen, fingerprint)
	}
	for i, c := range r.host.Seen() {
		if c.Offered != 0 || c.Command != "" {
			t.Errorf("connection %d was offered %d keys and ran %q, and a host that took no login must be offered none", i, c.Offered, c.Command)
		}
	}
}

func TestProbeDoesNotShareAConnection(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "mux")
	r := newRig(t, false, "ControlMaster auto", "ControlPath "+sock)
	master := exec.CommandContext(t.Context(), "ssh", "-F", r.owner.Config, "-o", "StrictHostKeyChecking=no", //nolint:gosec // G204: the test's own ssh line
		"-o", "UserKnownHostsFile="+filepath.Join(t.TempDir(), "known_hosts"), "-o", "ControlMaster=yes", "-f", "-N", testTarget)
	if err := master.Run(); err != nil {
		t.Fatalf("ssh could not open the shared connection: %v", err)
	}
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "ssh", "-F", r.owner.Config, "-O", "exit", testTarget).Run() //nolint:gosec // G204: the test's own ssh line
	})
	seen, err := r.probe(t, testTarget, "")
	if err != nil || seen.KnownHosts != hosts.KnownHostsAbsent {
		t.Errorf("Probe = %+v, %v, want a host that known_hosts has no entry for", seen, err)
	}
}

func TestKRLListingCommandEndsWithTheStatusOfWhatItSaw(t *testing.T) {
	own, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		keygen string
		want   int
	}{
		{name: "an ssh-keygen that lists the empty list", want: 0},
		{name: "an ssh-keygen that ends with 0 and lists nothing", keygen: `[ "$1" = -Q ] && exit 0; exec ` + own + ` "$@"`, want: krlRefusedStatus},
		{name: "an ssh-keygen that prints the header and fails", keygen: `[ "$1" = -Q ] && { echo "# KRL version 1"; exit 1; }; exec ` + own + ` "$@"`, want: krlRefusedStatus},
		{name: "an ssh-keygen that cannot make the empty list", keygen: `exit 1`, want: 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubs, scratch := t.TempDir(), t.TempDir()
			if tt.keygen != "" {
				testexe.Write(t, filepath.Join(stubs, "ssh-keygen"), "#!/bin/sh\n"+tt.keygen+"\n")
			}
			cmd := exec.CommandContext(t.Context(), "sh", "-c", krlListingCommand)
			cmd.Env = append(os.Environ(), "PATH="+stubs+":"+os.Getenv("PATH"), "TMPDIR="+scratch)
			got := 0
			if err := cmd.Run(); err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
				got = exit.ExitCode()
			}
			if got != tt.want {
				t.Errorf("the command ended with %d, want %d", got, tt.want)
			}
			if left, err := os.ReadDir(scratch); err != nil || len(left) != 0 {
				t.Errorf("the command left %d entries in its scratch directory, read with %v", len(left), err)
			}
		})
	}
}
