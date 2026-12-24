package publish

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/enroltest"
	"github.com/tilism-labs/tlmaccess/internal/hostanchor"
	"github.com/tilism-labs/tlmaccess/internal/release"
	"github.com/tilism-labs/tlmaccess/internal/signer/signertest"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
)

const (
	addPolicy   = "hosts: {}\nroutine_sync_hours: 24\n"
	addHost     = "127.0.0.1"
	addTarget   = "deploy@" + addHost
	namedPolicy = "hosts:\n  web1: {target: " + addTarget + "}\nroutine_sync_hours: 24\n"
	probeMarker = "a=absent"
)

type addWorld struct {
	*world
	host    *enroltest.Server
	owner   enroltest.Owner
	report  ssh.Signer
	scratch string
	ca      ssh.PublicKey
}

func newAddWorld(t *testing.T, opts ...worldOption) *addWorld {
	t.Helper()
	w := enrolWorld(t, opts...)
	w.writePolicy(t, addPolicy)
	host := enroltest.NewServer(t, false)
	report, _ := p384Signer(t)
	w.co.mu.Lock()
	w.co.reportKeys = map[string]ssh.Signer{"web1": report}
	w.co.mu.Unlock()
	a := &addWorld{world: w, host: host, owner: enroltest.NewOwner(t, host, addHost), report: report, scratch: t.TempDir()}
	a.ca = enroltest.NewOwnerLogin(t, w.paths.Owner, "deploy")
	host.AcceptCertificatesFrom(a.ca)
	a.answerWith(host.HostKey.PublicKey())
	host.ScriptContaining(probeMarker, enroltest.Reply{Text: "Linux\nx86_64\ninstalled\n"})
	host.ScriptContaining("tlmaccess-apply pull", enroltest.Reply{})
	w.admin.In = strings.NewReader("y\n")
	return a
}

func (a *addWorld) answerWith(hostPub ssh.PublicKey) {
	a.answerEnrolled(hostanchor.Enrolled{HostPub: hostPub, RootLogin: hostanchor.RootDirect, KRLListing: true})
}

func (a *addWorld) answerEnrolled(e hostanchor.Enrolled) {
	e.ReportPub = a.report.PublicKey()
	raw, err := hostanchor.EncodeEnrolled(e)
	if err != nil {
		panic(err)
	}
	a.host.AnswerEnroll(string(raw)+"\n", 0)
}

func (a *addWorld) answerWithDelegateKey(t *testing.T, issuer string) ssh.PublicKey {
	t.Helper()
	delegate := p256Signer(t).PublicKey()
	a.answerEnrolled(hostanchor.Enrolled{HostPub: a.host.HostKey.PublicKey(), DelegatePub: delegate, EKIssuer: issuer, RootLogin: hostanchor.RootDirect, KRLListing: true})
	return delegate
}

func (a *addWorld) vouch(t *testing.T) {
	t.Helper()
	enroltest.Write(t, a.owner.KnownHosts, fmt.Sprintf("[127.0.0.1]:%d %s", a.host.Port, enroltest.KeyLine(a.host.HostKey.PublicKey())))
}

func (a *addWorld) hostKeyLine() string { return lineOf(a.host.HostKey.PublicKey()) }
func (a *addWorld) fingerprint() string { return ssh.FingerprintSHA256(a.host.HostKey.PublicKey()) }

func (a *addWorld) args(t *testing.T) HostAdd {
	t.Helper()
	return HostAdd{Name: "web1", Target: addTarget, ProbeConfig: enrol.ProbeConfig{Environ: os.Environ(), Config: a.owner.Config, Scratch: a.scratch}}
}

func (a *addWorld) addNamed(t *testing.T) error {
	t.Helper()
	a.writePolicy(t, fmt.Sprintf("hosts:\n  web1: {target: %s, port: %d}\nroutine_sync_hours: 24\n", addTarget, a.host.Port))
	h := a.args(t)
	h.Target = ""
	return a.add(t, h)
}

func (a *addWorld) add(t *testing.T, h HostAdd) error {
	t.Helper()
	p := a.publisher()
	p.reportWaitOverride = 90 * time.Millisecond
	return p.AddHost(t.Context(), h)
}

func (a *addWorld) policyBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(a.paths.Owner, policyFile))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (a *addWorld) ranOnHost() []string {
	var out []string
	for _, c := range a.host.Seen() {
		if strings.Contains(c.Command, "tlmaccess-apply") || strings.Contains(c.Command, "uname -s") || strings.Contains(c.Command, "tar -xf") {
			out = append(out, c.Command)
		}
	}
	return out
}

func (a *addWorld) anchorSent(t *testing.T) hostanchor.Anchor {
	t.Helper()
	for _, c := range a.host.Seen() {
		if strings.Contains(c.Command, "tlmaccess-apply enroll") {
			sent, err := hostanchor.Decode(c.Stdin)
			if err != nil {
				t.Fatalf("the host was sent an anchor that it refuses: %v", err)
			}
			return sent
		}
	}
	t.Fatal("the host was never asked to enroll")
	return hostanchor.Anchor{}
}

// askedToListKRL is whether the host was asked to list a key revocation list, which [enrol.Probe] asks of every host it returns
// a key for and [enrol.ProbePresented] never asks.
func (a *addWorld) askedToListKRL() bool {
	for _, c := range a.host.Seen() {
		if strings.Contains(c.Command, "ssh-keygen -Q -l") {
			return true
		}
	}
	return false
}

func TestHostAddCases(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		prepare     func(t *testing.T, a *addWorld, h *HostAdd)
		pin         hosts.Pin
		wantLook    string
		wantErr     error
		wantUsage   string
		untouched   bool
		want        string
		noTarget    bool
		wantService string
		rootAccount string
	}{
		{name: "a server that policy.yaml lacks, with --target, which known_hosts vouches for", pin: hosts.PinKnownHosts, want: "web1: {target: " + addTarget + "}",
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) { a.vouch(t) }},
		{name: "a server whose sshd lets only Tilism Access's root account in, which its entry names beside the target, under no break-glass keys",
			pin: hosts.PinKnownHosts, want: "web1: {target: " + addTarget + ", root_account: tlmaccess-root}", rootAccount: "tlmaccess-root",
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.answerEnrolled(hostanchor.Enrolled{HostPub: a.host.HostKey.PublicKey(), RootLogin: hostanchor.RootAccount, KRLListing: true})
			}},
		{name: "a server whose sshd lets only Tilism Access's root account in, under break-glass keys, enrolled by the user of its target",
			pin: hosts.PinKnownHosts, want: "web1: {target: " + addTarget + ", root_account: tlmaccess-root}", rootAccount: "tlmaccess-root",
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				// The head holds the break-glass key before the add, because an add that adds one is ErrAdminChange.
				breakGlass := "break_glass: [" + emergencyKey(t) + "]\n"
				if _, err := a.publishFile(t, "hosts: {}\n"+breakGlass); err != nil {
					t.Fatalf("publishing the break-glass key: %v\n%s", err, a.out)
				}
				a.vouch(t)
				a.writePolicy(t, addPolicy+breakGlass)
				a.answerEnrolled(hostanchor.Enrolled{HostPub: a.host.HostKey.PublicKey(), RootLogin: hostanchor.RootAccount, InstallUser: "deploy", KRLListing: true})
			}},
		{name: "a server that policy.yaml names with its target, and no --target", pin: hosts.PinKnownHosts, want: addTarget,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.vouch(t)
				a.writePolicy(t, namedPolicy)
				h.Target = ""
			}},
		{name: "a server that policy.yaml names with no target, which is reached by its name", pin: hosts.PinKnownHosts, want: "web1: {}", noTarget: true,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.vouch(t)
				enroltest.Write(t, a.owner.Config, strings.Replace(enroltest.Snapshot(a.owner.Config), "Host "+addHost+"\n", "Host "+addHost+" web1\n", 1))
				a.writePolicy(t, "hosts:\n  web1: {}\nroutine_sync_hours: 24\n")
				h.Target = ""
			}},
		{name: "a policy port, which the owner's own config does not have", pin: hosts.PinKnownHosts, want: addTarget,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.vouch(t)
				enroltest.Write(t, a.owner.Config, strings.Replace(enroltest.Snapshot(a.owner.Config), fmt.Sprintf("Port %d", a.host.Port), "Port 1", 1))
				a.writePolicy(t, fmt.Sprintf("hosts:\n  web1: {target: %s, port: %d}\nroutine_sync_hours: 24\n", addTarget, a.host.Port))
				h.Target = ""
			}},
		{name: "a key that a --fingerprint vouches for", pin: hosts.PinFingerprint, want: addTarget,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) { h.Fingerprint = a.fingerprint() }},
		{name: "a key that nothing vouches for, and the fingerprint that the owner read on the server, which confirms it in 1 run", pin: hosts.PinFingerprint, want: addTarget,
			prepare: func(_ *testing.T, a *addWorld, _ *HostAdd) { a.admin.In = strings.NewReader(a.fingerprint() + "\ny\n") }},
		{name: "a key that nothing vouches for, and a person who skips the check, which is applied and not confirmed", pin: hosts.PinFirstUse, want: addTarget,
			wantLook: "is not confirmed",
			prepare:  func(_ *testing.T, a *addWorld, _ *HostAdd) { a.admin.In = strings.NewReader("\ny\n") }},
		{name: "an installed host and a release, which a host with no tlmaccess-apply is installed from", pin: hosts.PinKnownHosts, want: addTarget,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.vouch(t)
				key := enroltest.NewSigner(t)
				h.Release, h.Keys = enroltest.WriteRelease(t, release.Target{GOOS: "linux", GOARCH: "amd64"}, key), []ssh.PublicKey{key.PublicKey()}
				a.host.ScriptContaining(probeMarker, enroltest.Reply{Text: "Linux\nx86_64\nabsent\n"}, enroltest.Reply{Text: "Linux\nx86_64\ninstalled\n"})
				a.host.ScriptContaining("tar -xf", enroltest.Reply{})
			}},
		{name: "a changed key that a --fingerprint accepts, over a record with a key document", pin: hosts.PinFingerprint, want: addTarget,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.saveStore(t, hosts.Hosts{"web1": {Key: keyLineOf(t), ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1, KeyDoc: &hosts.KeptKeyDoc{Floor: 1}}})
				h.Fingerprint = a.fingerprint()
			}},
		{name: "a --service that the host reaches the coordinator at, which the anchor carries with this device's pin", pin: hosts.PinKnownHosts, want: addTarget,
			wantService: "https://coordinator.lan.test:8443",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.vouch(t)
				h.Service = "https://coordinator.lan.test:8443"
			}},
		{name: "a --service that is no https origin", wantUsage: "--service", untouched: true,
			prepare: func(_ *testing.T, _ *addWorld, h *HostAdd) { h.Service = "http://coordinator.lan.test" }},
		{name: "a name that the file lacks and no --target", wantUsage: "--target USER@HOST", untouched: true,
			prepare: func(_ *testing.T, _ *addWorld, h *HostAdd) { h.Target = "" }},
		{name: "a --target that the file contradicts", wantUsage: "--target says", untouched: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.writePolicy(t, "hosts:\n  web1: {target: root@elsewhere.test}\nroutine_sync_hours: 24\n")
			}},
		{name: "a name that is no host name", wantUsage: "is not a host name", untouched: true, prepare: func(_ *testing.T, _ *addWorld, h *HostAdd) { h.Name = "Web 1" }},
		{name: "a fingerprint in another spelling", wantUsage: "SHA256", untouched: true, prepare: func(_ *testing.T, _ *addWorld, h *HostAdd) { h.Fingerprint = "MD5:aa" }},
		{name: "a --target for a server that the file gives no target", wantUsage: "reached by its name", untouched: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.writePolicy(t, "hosts:\n  web1: {}\nroutine_sync_hours: 24\n")
			}},
		{name: "a target in the file with no user, which reaches a server but is no target", wantErr: enrol.ErrBadTarget, untouched: true,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.writePolicy(t, "hosts:\n  web1: {target: web2}\nroutine_sync_hours: 24\n")
				h.Target = ""
			}},
		{name: "a record with the key that the host presents and a head that lacks the host, which is enrolled again with the record kept", pin: hosts.PinKnownHosts, want: addTarget,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.saveStore(t, hosts.Hosts{"web1": {Key: a.hostKeyLine(), ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}})
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAddWorld(t)
			h := a.args(t)
			if tc.prepare != nil {
				tc.prepare(t, a, &h)
			}
			policyBefore, hostsBefore := a.policyBytes(t), a.hostsBytes(t)
			err := a.add(t, h)
			var usage *UsageError
			var look *LookError
			switch {
			case tc.wantUsage != "":
				if !errors.As(err, &usage) || !strings.Contains(err.Error(), tc.wantUsage) {
					t.Fatalf("AddHost = %v, want a usage error that says %q", err, tc.wantUsage)
				}
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("AddHost = %v, want %v", err, tc.wantErr)
				}
			case tc.wantLook != "":
				if !errors.As(err, &look) || !strings.Contains(err.Error(), tc.wantLook) || !strings.Contains(err.Error(), "--fingerprint "+a.fingerprint()) {
					t.Fatalf("AddHost = %v, want a look that says %q and sends the owner to a run of host add with the key's --fingerprint", err, tc.wantLook)
				}
			case err != nil:
				t.Fatalf("AddHost: %v\n%s", err, a.out)
			}
			if tc.untouched {
				if !bytes.Equal(a.policyBytes(t), policyBefore) || !bytes.Equal(a.hostsBytes(t), hostsBefore) || len(a.ranOnHost()) != 0 {
					t.Errorf("a refusal changed policy.yaml or hosts.json, or went past the host's key: ran %q", a.ranOnHost())
				}
				return
			}
			if !a.askedToListKRL() {
				t.Errorf("the host was not asked to list a key revocation list, so the probe did not log in to a host that the head does not name")
			}
			record := a.hostStore(t)["web1"]
			if record.Key != a.hostKeyLine() || record.ReportKey != lineOf(a.report.PublicKey()) || record.Pin != tc.pin || record.KeyDoc == nil || len(a.co.hostKeyPuts) != 1 {
				t.Errorf("the record of web1 is %+v after %d key documents were sent, want its key, its report key, the pin %s and the key document", record, len(a.co.hostKeyPuts), tc.pin)
			}
			if tc.wantService != "" {
				sent := a.anchorSent(t)
				service, serviceErr := a.state(t).Service()
				if serviceErr != nil {
					t.Fatal(serviceErr)
				}
				if sent.Coordinator.URL() != tc.wantService || sent.Coordinator.Pin() != service.Pin() {
					t.Errorf("the anchor sent to the host holds %s with pin %s, want %s with this device's pin %s", sent.Coordinator.URL(), sent.Coordinator.Pin(), tc.wantService, service.Pin())
				}
			}
			wantTarget := addTarget
			if tc.noTarget {
				wantTarget = ""
			}
			if entry, ok := a.headDoc(t).Hosts.Get("web1"); !ok || entry.Target != wantTarget || entry.RootAccount != tc.rootAccount || !strings.Contains(string(a.policyBytes(t)), tc.want) {
				t.Errorf("the published policy holds %+v for web1 (%v), and policy.yaml is\n%s", entry, ok, a.policyBytes(t))
			}
			if want := "web1 is enrolled: pin " + string(tc.pin) + " " + a.fingerprint() + ", and it has taken your policy"; tc.wantLook == "" && !strings.Contains(a.out.String(), want) {
				t.Errorf("the output lacks %q:\n%s", want, a.out)
			}
		})
	}
}

func TestHostAddRefusesWhatItMustNotTrust(t *testing.T) {
	t.Parallel()
	staleReport := func(r *hostreport.AppliedReport) { r.Hash = "sha256:" + strings.Repeat("0", 64) }
	tests := []struct {
		name      string
		prepare   func(t *testing.T, a *addWorld, h *HostAdd)
		wantErr   error
		look      string
		published bool
		enrolled  bool
		unreached bool
	}{
		{name: "an answer of enroll with another host_pub than the pin", wantErr: enrol.ErrHostPubNotPin, enrolled: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.answerWith(enroltest.NewSigner(t).PublicKey())
			}},
		{name: "an answer whose sshd lets neither root nor Tilism Access's root account in", wantErr: ErrRootBlocked, enrolled: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.answerEnrolled(hostanchor.Enrolled{HostPub: a.host.HostKey.PublicKey(), RootLogin: hostanchor.RootBlocked, RootLoginWhy: "AllowUsers does not list it", KRLListing: true})
			}},
		{name: "break-glass keys on a server that only Tilism Access's root account reaches, whose target's user the host says no person logs in to",
			wantErr: ErrBreakGlassAccount, enrolled: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.writePolicy(t, addPolicy+"break_glass: ["+emergencyKey(t)+"]\n")
				a.answerEnrolled(hostanchor.Enrolled{HostPub: a.host.HostKey.PublicKey(), RootLogin: hostanchor.RootAccount, KRLListing: true})
			}},
		{name: "break-glass keys on a server that only Tilism Access's root account reaches, whose entry has no target", wantErr: ErrBreakGlassAccount, enrolled: true,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.vouch(t)
				enroltest.Write(t, a.owner.Config, strings.Replace(enroltest.Snapshot(a.owner.Config), "Host "+addHost+"\n", "Host "+addHost+" web1\n", 1))
				a.writePolicy(t, "hosts:\n  web1: {}\nroutine_sync_hours: 24\nbreak_glass: ["+emergencyKey(t)+"]\n")
				h.Target = ""
				a.answerEnrolled(hostanchor.Enrolled{HostPub: a.host.HostKey.PublicKey(), RootLogin: hostanchor.RootAccount, InstallUser: "deploy", KRLListing: true})
			}},
		{name: "an answer whose ssh-keygen can't list a KRL", wantErr: enrol.ErrNoKRLListing, enrolled: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.answerEnrolled(hostanchor.Enrolled{HostPub: a.host.HostKey.PublicKey(), RootLogin: hostanchor.RootDirect})
			}},
		{name: "no terminal, for a host that known_hosts vouches for, which the publish would refuse after the enrol", wantErr: ErrNeedsTerminal, unreached: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.admin.Terminal = false
			}},
		{name: "a host key that the published policy revokes, though known_hosts vouches for it", wantErr: ErrHostKeyRevoked,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.phonePublishes(t, func(d *policydoc.Doc) { d.RevokedHostKeys = policydoc.NewList(a.hostKeyLine()) })
			}},
		{name: "another command's lock before the host is touched", wantErr: localstate.ErrBusy,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				ml, err := localstate.LockMode(a.paths)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = ml.Release() })
			}},
		{name: "a report that names a document before the one that was sent", look: "has not reported applying it", published: true, enrolled: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.co.reports = map[string]func(*hostreport.AppliedReport){"web1": staleReport}
			}},
		{name: "a report that says the host refused the document that was sent", look: `refused version 2 of the policy: "no way"`, published: true, enrolled: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.co.reports = map[string]func(*hostreport.AppliedReport){"web1": func(r *hostreport.AppliedReport) {
					r.Rejected = hostreport.Rejection{Hash: r.Hash, Text: "no way", Version: r.Version}
					staleReport(r)
				}}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAddWorld(t)
			h := a.args(t)
			if tc.prepare != nil {
				tc.prepare(t, a, &h)
			}
			policyBefore, hostsBefore, requests := a.policyBytes(t), a.hostsBytes(t), len(a.co.requests)
			err := a.add(t, h)
			var look *LookError
			switch {
			case tc.look != "":
				if !errors.As(err, &look) || !strings.Contains(err.Error(), tc.look) {
					t.Fatalf("AddHost = %v, want a look that says %q", err, tc.look)
				}
			case !errors.Is(err, tc.wantErr):
				t.Fatalf("AddHost = %v, want %v", err, tc.wantErr)
			}
			if (len(a.co.requests) > requests) != tc.published || (len(a.ranOnHost()) > 0) != tc.enrolled {
				t.Errorf("the coordinator took %d policies and the host ran %q, want a policy: %v and a host that was %s", len(a.co.requests)-requests, a.ranOnHost(), tc.published, map[bool]string{true: "enrolled", false: "left alone"}[tc.enrolled])
			}
			if tc.unreached && len(a.host.Seen()) != 0 {
				t.Errorf("the host was connected to %d times by a run that was refused before the probe", len(a.host.Seen()))
			}
			if !tc.published && (!bytes.Equal(a.policyBytes(t), policyBefore) || !bytes.Equal(a.hostsBytes(t), hostsBefore)) {
				t.Errorf("a refusal changed policy.yaml or hosts.json:\n%s", a.policyBytes(t))
			}
		})
	}
}

func TestHostAddNeedsAPublishedPolicyAndReachesNoHostWithout(t *testing.T) {
	t.Parallel()
	w := newWorld(t, "", nil)
	host := enroltest.NewServer(t, false)
	owner := enroltest.NewOwner(t, host, "web1.test")
	err := w.publisher().AddHost(t.Context(), HostAdd{Name: "web1", Target: addTarget, ProbeConfig: enrol.ProbeConfig{Environ: os.Environ(), Config: owner.Config}})
	if !errors.Is(err, ErrNoHead) || len(host.Seen()) != 0 {
		t.Errorf("AddHost = %v after %d connections to the host, want %v and none", err, len(host.Seen()), ErrNoHead)
	}
}

func TestHostAddRunsNoSSHUnderTheOwnerLock(t *testing.T) {
	t.Parallel()
	a := newAddWorld(t)
	a.vouch(t)
	var mu sync.Mutex
	var tries int
	var busy []string
	a.host.OnCommand(func(command string) {
		err := a.admin.LockedState(func(localstate.Paths, *keys.State) error { return nil })
		mu.Lock()
		defer mu.Unlock()
		tries++
		if err != nil {
			busy = append(busy, fmt.Sprintf("%q met %v", command, err))
		}
	})
	if err := a.add(t, a.args(t)); err != nil {
		t.Fatalf("AddHost: %v\n%s", err, a.out)
	}
	if mu.Lock(); tries < 5 || len(busy) != 0 {
		t.Errorf("the host was asked %d times, and the owner lock was held when it was asked: %q", tries, busy)
	}
	mu.Unlock()
}

// lockAtEnroll has another command take the owner-state lock when the host first answers enroll, as the app's own reads
// do, and release it after hold, or when the returned function is called if hold is 0.
func (a *addWorld) lockAtEnroll(t *testing.T, hold time.Duration) (release func()) {
	t.Helper()
	var once sync.Once
	var mu sync.Mutex
	var held *localstate.ModeLock
	release = func() {
		mu.Lock()
		defer mu.Unlock()
		if held != nil {
			_ = held.Release()
			held = nil
		}
	}
	t.Cleanup(release)
	a.host.OnCommand(func(command string) {
		if !strings.Contains(command, "enroll --again") {
			return
		}
		once.Do(func() {
			ml, err := localstate.LockMode(a.paths)
			if err != nil {
				t.Error(err) // OnCommand runs on the host's goroutine, where t.Fatal may not be called
				return
			}
			mu.Lock()
			held = ml
			mu.Unlock()
			if hold > 0 {
				time.AfterFunc(hold, release)
			}
		})
	})
	return release
}

func TestHostAddFinishesWhatAnEarlierAddLeft(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, a *addWorld, h *HostAdd) (between func())
		wantIs  error
		look    bool
		want    string
	}{
		{name: "a lock held through the publish and then released",
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) func() {
				a.lockAtEnroll(t, 300*time.Millisecond)
				return nil
			}},
		{name: "a lock that outlasts the wait, and a rerun once it ends", look: true, want: "Run it again when that command ends: tlmaccess host add web1",
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) func() { return a.lockAtEnroll(t, 0) }},
		{name: "a host that the head names with no key document, added again with its fingerprint",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) func() {
				a.leaveUnfinished(t, h)
				return nil
			}},
		{name: "a host that the head names with no key document, and a key that only a yes would pin", wantIs: ErrNoGrants, want: "--fingerprint FP",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) func() {
				a.leaveUnfinished(t, h)
				enroltest.Write(t, a.owner.KnownHosts, "")
				h.Fingerprint = ""
				return nil
			}},
		{name: "a host that the head names with no key document, and a policy.yaml that lags the head", wantIs: ErrFileBehindHead,
			want: "Bring policy.yaml up to the published policy",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) func() {
				a.leaveUnfinished(t, h)
				a.nextPolicy(t, func(d *policydoc.Doc) { d.RoutineSyncHours = 12 }, false)
				return nil
			}},
		{name: "a host that the head names with a key document and no access rules", wantIs: ErrNoGrants, want: "no access rules",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) func() {
				a.leaveUnfinished(t, h)
				doc := keyDocBy(t, a.report.PublicKey(), a.phone, time.Now())
				a.co.mu.Lock()
				defer a.co.mu.Unlock()
				a.co.hostKeys = map[string]*commonv1.Signed{"web1": doc}
				return nil
			}},
		{name: "a host that the head names with no key document, and another key at the read that logs in", wantIs: hosts.ErrFingerprint,
			want: "to a probe that logs in",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) func() {
				a.leaveUnfinished(t, h)
				other := enroltest.NewSigner(t)
				a.host.PresentAfter(1, other)
				a.host.Print(enroltest.KeyLine(other.PublicKey()))
				return nil
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAddWorld(t)
			a.vouch(t)
			h := a.args(t)
			between := tc.prepare(t, a, &h)
			policyBefore, headBefore := a.policyBytes(t), a.headDoc(t).Version
			err := a.add(t, h)
			var look *LookError
			refused := tc.wantIs != nil || tc.look
			switch {
			case !refused && err != nil:
				t.Fatalf("AddHost = %v after\n%s\nwant a run that finishes", err, a.out)
			case tc.look && (!errors.As(err, &look) || errors.Is(err, localstate.ErrBusy) || !strings.Contains(fmt.Sprint(err), tc.want)):
				t.Fatalf("AddHost = %v, want a look that wraps no busy lock, saying %q", err, tc.want)
			case tc.wantIs != nil && (!errors.Is(err, tc.wantIs) || errors.As(err, &look) || !strings.Contains(fmt.Sprint(err), tc.want)):
				t.Fatalf("AddHost = %v, want %v and no look, saying %q", err, tc.wantIs, tc.want)
			case tc.wantIs != nil && len(a.ranOnHost()) != 0:
				t.Fatalf("a refusal before the install had the host run %q", a.ranOnHost())
			case refused:
				if head := a.headDoc(t).Version; head != headBefore || !bytes.Equal(a.policyBytes(t), policyBefore) || len(a.co.hostKeyPuts) != 0 {
					t.Fatalf("a run that published nothing left the head at version %d, want %d, policy.yaml\n%s\nor %d key documents", head, headBefore, a.policyBytes(t), len(a.co.hostKeyPuts))
				}
			}
			if between != nil {
				between()
				a.admin.In = strings.NewReader("y\n")
				if err := a.add(t, h); err != nil {
					t.Fatalf("the rerun = %v after\n%s", err, a.out)
				}
			} else if refused {
				return
			}
			if _, named := a.headDoc(t).Hosts.Get("web1"); !named || a.hostStore(t)["web1"].KeyDoc == nil || len(a.co.hostKeyPuts) != 1 {
				t.Errorf("the head names web1: %v, its record is %+v, and the coordinator took %d key documents, want 1", named, a.hostStore(t)["web1"], len(a.co.hostKeyPuts))
			}
			// Every host that a run enrols was read with the logins of [enrol.Probe], which alone asks for the listing.
			if !a.askedToListKRL() {
				t.Error("the host was never asked for its KRL listing")
			}
		})
	}
}

func (a *addWorld) leaveUnfinished(t *testing.T, h *HostAdd) {
	t.Helper()
	a.writePolicy(t, fmt.Sprintf("hosts:\n  web1: {target: %s, port: %d}\nroutine_sync_hours: 24\n", addTarget, a.host.Port))
	if err := a.publisher().Publish(t.Context()); err == nil || !strings.Contains(err.Error(), "REFUSAL_SCOPE") {
		t.Fatalf("a publish that names web1 with no host add = %v, want the refusal of its grants document", err)
	}
	a.admin.In = strings.NewReader("y\n")
	h.Target, h.Fingerprint = "", a.fingerprint()
}

func TestHostAddRestoresPolicyYAMLOnlyWhenNothingNeedsTheEdit(t *testing.T) {
	t.Parallel()
	failGrants := func(*ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
		return nil, errors.New("the grants upload is down")
	}
	tests := []struct {
		name     string
		fault    string
		inject   func(t *testing.T, a *addWorld)
		kept     bool
		keyDocs  int
		want     string
		wantIs   error
		noRecord bool
	}{
		{name: "a signature that fails", fault: signertest.FaultFail, want: "is restored"},
		{name: "a policy that can't be sent", inject: func(_ *testing.T, a *addWorld) { a.co.downPublish.Store(true) }, kept: true, want: "which host add signs in 1 more approval"},
		{name: "a grants upload that fails after the policy was accepted", inject: func(_ *testing.T, a *addWorld) { a.co.answerGrants.Store(&failGrants) }, kept: true, keyDocs: 1, want: "the policy is published"},
		{name: "another device that publishes while the host is enrolled", want: "is restored", wantIs: ErrHeadMoved, noRecord: true,
			inject: func(t *testing.T, a *addWorld) {
				// OnCommand runs on the host's goroutine, where t.Fatal may not be called.
				a.host.OnCommand(func(command string) {
					if !strings.Contains(command, "enroll --again") {
						return
					}
					if _, err := a.tryNextPolicy(func(d *policydoc.Doc) { d.Expires++ }, nil); err != nil {
						t.Error(err)
					}
				})
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAddWorld(t)
			a.vouch(t)
			delegate := a.answerWithDelegateKey(t, listedIssuer)
			a.helper.set(t, signertest.FaultEnv, tc.fault)
			if tc.inject != nil {
				tc.inject(t, a)
			}
			policyBefore := a.policyBytes(t)
			err := a.add(t, a.args(t))
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "agent") || (tc.wantIs != nil && !errors.Is(err, tc.wantIs)) {
				t.Fatalf("AddHost = %v, want an error that says %q, wraps %v and never speaks of an agent", err, tc.want, tc.wantIs)
			}
			if kept := !bytes.Equal(a.policyBytes(t), policyBefore); kept != tc.kept {
				t.Errorf("policy.yaml names the host: %v, want %v:\n%s", kept, tc.kept, a.policyBytes(t))
			}
			if has := strings.Contains(string(a.policyBytes(t)), "host: web1"); has != tc.kept {
				t.Errorf("policy.yaml holds the delegation of web1: %v, want %v:\n%s", has, tc.kept, a.policyBytes(t))
			}
			record := a.hostStore(t)["web1"]
			wantKey, wantDelegate := a.hostKeyLine(), lineOf(delegate)
			if tc.noRecord {
				wantKey, wantDelegate = "", ""
			}
			if record.Key != wantKey || record.DelegateKey != wantDelegate || (record.KeyDoc != nil) != (tc.keyDocs > 0) || len(a.co.hostKeyPuts) != tc.keyDocs {
				t.Errorf("the record of web1 is %+v after %d key documents, want the key %q, the delegate key %q and %d key documents", record, len(a.co.hostKeyPuts), wantKey, wantDelegate, tc.keyDocs)
			}
		})
	}
}

func TestHostAddFailsWithoutLosingWhatItKnew(t *testing.T) {
	t.Parallel()
	t.Run("an enroll whose ssh fails", func(t *testing.T) {
		t.Parallel()
		a := newAddWorld(t)
		a.vouch(t)
		a.host.AnswerEnroll("", 1)
		policyBefore, requests := a.policyBytes(t), len(a.co.requests)
		var exit interface{ ExitCode() int }
		if err := a.add(t, a.args(t)); !errors.As(err, &exit) || exit.ExitCode() != 1 {
			t.Fatalf("AddHost = %v, want the failed ssh of enroll", err)
		}
		if !bytes.Equal(a.policyBytes(t), policyBefore) || a.hostsBytes(t) != nil || len(a.co.requests) != requests {
			t.Errorf("an enroll that failed left policy.yaml edited, a record or a policy:\n%s", a.policyBytes(t))
		}
	})
	t.Run("an enroll whose sudo wants a password names the sudoers line and a root target", func(t *testing.T) {
		t.Parallel()
		a := newAddWorld(t)
		a.vouch(t)
		a.host.RefuseEnroll("sudo: a password is required\n")
		policyBefore := a.policyBytes(t)
		err := a.add(t, a.args(t))
		for _, want := range []string{"visudo -f /etc/sudoers.d/tlmaccess", `"deploy ALL=(ALL) NOPASSWD: ALL"`, "every push to web1 needs too", "--target root@" + addHost} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("AddHost = %v, want an error that says %q", err, want)
			}
		}
		if !bytes.Equal(a.policyBytes(t), policyBefore) || a.hostsBytes(t) != nil {
			t.Errorf("an enroll that sudo refused left policy.yaml edited or a record:\n%s", a.policyBytes(t))
		}
	})
	t.Run("a coordinator that refuses its keys after the record is saved", func(t *testing.T) {
		t.Parallel()
		a := newAddWorld(t)
		a.vouch(t)
		delegate := a.answerWithDelegateKey(t, listedIssuer)
		a.host.OnCommand(func(command string) {
			if strings.Contains(command, "enroll --again") {
				down := "the coordinator is down"
				a.co.coordKeysSays.Store(&down)
			}
		})
		policyBefore, requests := a.policyBytes(t), len(a.co.requests)
		err := a.add(t, a.args(t))
		if err == nil || !strings.Contains(err.Error(), "is restored") {
			t.Fatalf("AddHost = %v, want an error that says policy.yaml is restored", err)
		}
		record := a.hostStore(t)["web1"]
		if !bytes.Equal(a.policyBytes(t), policyBefore) || len(a.co.requests) != requests || record.Key != a.hostKeyLine() || record.DelegateKey != lineOf(delegate) || record.KeyDoc != nil {
			t.Errorf("a compile that failed after the record was saved left policy.yaml\n%s\nand the record %+v after %d policies, want policy.yaml restored, no policy and the record with its delegate key and no key document",
				a.policyBytes(t), record, len(a.co.requests)-requests)
		}
	})
	t.Run("a pull that fails and a host that never reports", func(t *testing.T) {
		t.Parallel()
		a := newAddWorld(t)
		a.vouch(t)
		a.host.ScriptContaining("tlmaccess-apply pull", enroltest.Reply{Status: 1})
		a.co.reports = map[string]func(*hostreport.AppliedReport){"web1": nil}
		err := a.add(t, a.args(t))
		var look *LookError
		if !errors.As(err, &look) || !strings.Contains(err.Error(), "has not reported applying it") || !strings.Contains(a.out.String(), "Could not ask web1 to pull") {
			t.Fatalf("AddHost = %v after\n%s\nwant a look that says the host has not reported, and a pull that failed and was said", err, a.out)
		}
		record := a.hostStore(t)["web1"]
		if _, named := a.headDoc(t).Hosts.Get("web1"); !named || record.KeyDoc == nil || !strings.Contains(string(a.policyBytes(t)), "web1") {
			t.Errorf("the published policy names web1: %v, the record is %+v, and policy.yaml is\n%s", named, record, a.policyBytes(t))
		}
	})
}
