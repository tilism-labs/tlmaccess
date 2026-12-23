//go:build unix

package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/host/netdenial"
	"github.com/tilism-labs/tlmaccess/internal/host/platform"
	"github.com/tilism-labs/tlmaccess/internal/host/report"
	"github.com/tilism-labs/tlmaccess/internal/host/rootowned"
	"github.com/tilism-labs/tlmaccess/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tlmaccess/internal/host/runner/runnertest"
	"github.com/tilism-labs/tlmaccess/internal/host/spool"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/wire"
	"github.com/tilism-labs/tlmaccess/internal/host/state"
	"github.com/tilism-labs/tlmaccess/internal/hostanchor"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/internal/tpmkey"
	"github.com/tilism-labs/tlmaccess/internal/tpmkey/tpmtest"
	"github.com/tilism-labs/tlmaccess/packaging"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cmd tests:", err)
		os.Exit(1)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

const (
	testTenant  = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"
	otherTenant = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	testPin     = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testServer  = "web1"
	ekIssuer    = "Example EK CA"
)

var testNow = time.Unix(1_900_000_000, 0)

func signer(t *testing.T, name string) ssh.Signer {
	t.Helper()
	seed := sha256.Sum256([]byte("host cmd test key " + name))
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pubKey(t *testing.T, name string) ssh.PublicKey { return signer(t, name).PublicKey() }

type rig struct {
	t                               *testing.T
	paths                           Paths
	hostPub                         string
	fake                            *runnertest.Fake
	verifier                        sigdoc.Verifier
	root                            bool
	systemd                         bool
	pull                            PullTimes
	out, errOut                     bytes.Buffer
	now                             time.Time
	pipe                            *fakePipeline
	failRemove                      string
	failWrite                       string
	tpm                             *rigChip
	lostWrite                       string
	units                           fs.FS
	unitDir                         string
	releaseKey                      string
	grants                          func(*bundle.Grants)
	exit                            func(code int)
	hardBound                       time.Duration
	noExit                          bool
	cgroup                          string
	systemdErr, cgroupErr, factsErr error
	notSelf, noBus                  bool
	probe                           func() (netdenial.State, error)
	loginLog                        platform.LoginLog
	users                           []string
	usersErr                        error
	usersHang                       bool
	usersBound                      time.Duration
	receiveWait                     time.Duration
	judged                          EnrolFacts
	judgedErr                       error
	judgedFor, sudoUser             string
	join                            JoinEnv
	clock                           func() time.Time
	ca                              *fakeCA
}

type faultingRunner struct {
	*runnertest.Fake
	r *rig
}

func (f faultingRunner) Remove(path string) error {
	if f.r.failRemove != "" && path == f.r.failRemove {
		return errors.New("the rig fails this remove")
	}
	return f.Fake.Remove(path)
}

func (f faultingRunner) WriteFile(path string, data []byte, mode os.FileMode) error {
	if f.r.failWrite != "" && path == f.r.failWrite {
		return errors.New("the rig fails this write")
	}
	if f.r.lostWrite != "" && path == f.r.lostWrite {
		return nil
	}
	return f.Fake.WriteFile(path, data, mode)
}

type rigChip struct {
	*tpmtest.Chip
	creates            int
	createErr, certErr error
}

func (c *rigChip) Create() (tpmkey.Blob, error) {
	c.creates++
	if c.createErr != nil {
		return tpmkey.Blob{}, c.createErr
	}
	return c.Chip.Create()
}

func (c *rigChip) EKCertificate() ([]byte, error) {
	if c.certErr != nil {
		return nil, c.certErr
	}
	return c.Chip.EKCertificate()
}

func ekCertificate(t *testing.T, issuer string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: issuer}}
	ek := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: testNow, NotAfter: testNow.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ek, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	r := &rig{t: t, paths: Paths{Etc: filepath.Join(dir, "etc"), Base: filepath.Join(dir, "var")}, hostPub: filepath.Join(dir, "ssh_host_ed25519_key.pub"),
		fake: &runnertest.Fake{}, verifier: refusing{}, root: true, pull: PullTimes{Wait: 300 * time.Millisecond, StartAfter: time.Hour, Poll: 5 * time.Millisecond},
		now: testNow, units: packaging.Units(), unitDir: filepath.Join(dir, "units"), cgroup: "0::/system.slice/" + applyService + "\n",
		probe: func() (netdenial.State, error) { return netdenial.Denied, nil }, loginLog: platform.LoginLog{File: filepath.Join(dir, "auth.log")},
		judged: EnrolFacts{RootLogin: hostanchor.RootDirect, KRLListing: true}}
	r.write(r.loginLog.File, "")
	r.tpm = &rigChip{Chip: tpmtest.New()}
	r.tpm.EK = ekCertificate(t, ekIssuer)
	r.mkdir(r.unitDir, 0o755)
	r.mkdir(r.paths.Base, spool.BaseMode)
	for name, mode := range map[string]uint32{"inbox": spool.InboxMode, "outbox": spool.OutboxMode, "state": spool.StateMode, "sync": 0o700} {
		r.mkdir(r.path(name), mode)
	}
	r.write(r.path("sync", spool.FetcherKeyName), keyLine(p384Signer("sync").PublicKey())+"\n")
	r.write(r.hostPub, keyLine(pubKey(t, "sshd"))+"\n")
	return r
}

func (r *rig) path(rel ...string) string {
	return filepath.Join(append([]string{r.paths.Base}, rel...)...)
}

func (r *rig) mkdir(p string, mode uint32) {
	r.t.Helper()
	if err := os.Mkdir(p, 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := unix.Chmod(p, mode); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) write(p, data string) {
	r.t.Helper()
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) read(p string) string {
	r.t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // G304: a path of the test's own fixture
	if err != nil {
		return ""
	}
	return string(b)
}

type refusing struct{}

func (refusing) VerifyAll(context.Context, []ssh.PublicKey, string, []byte, [][]byte, int) (sshsig.Verified, error) {
	return sshsig.Verified{}, errors.New("this test verifies nothing")
}

func (r *rig) env(stdin string) Env {
	exit := r.exit
	if exit == nil {
		exit = func(code int) { r.t.Errorf("the verb ended itself with code %d", code) }
	}
	if r.noExit {
		exit = nil
	}
	var ca CAHost
	if r.ca != nil {
		ca = r.ca
	}
	return Env{
		CA:   ca,
		Exit: exit, HardBound: r.hardBound, UsersBound: r.usersBound, ReceiveWait: r.receiveWait,
		Stdin: strings.NewReader(stdin), Stdout: &r.out, Stderr: &r.errOut, Root: r.root, SudoUser: r.sudoUser, Paths: r.paths,
		Layout: func() (spool.Layout, error) {
			return spool.Layout{RootUID: os.Getuid(), SyncUID: os.Getuid(), SyncGID: os.Getgid()}, nil
		},
		Run:      faultingRunner{r.fake, r},
		TPM:      r.tpm,
		Verifier: func(context.Context) (sigdoc.Verifier, func(), error) { return r.verifier, func() {}, nil },
		Facts:    func() (Facts, error) { return r.facts(), r.factsErr },
		Systemd:  func() (bool, error) { return r.systemd, r.systemdErr },
		Cgroup:   func() ([]byte, error) { return []byte(r.cgroup), r.cgroupErr },
		IsSelf:   func(string) (bool, error) { return !r.notSelf, nil },
		Exists:   func(path string) bool { return path == systemBusSocket && !r.noBus },
		Probe:    func() (netdenial.State, error) { return r.probe() },
		Pipeline: func(_ context.Context, st *state.Store, _ sigdoc.Verifier) (Pipeline, error) {
			if r.pipe == nil {
				return nil, errors.New("this test runs no pipeline")
			}
			r.pipe.store = st
			return r.pipe, nil
		},
		Clock: r.clockOrNow(), ReleaseKey: r.releaseKey,
		Build: "v-test@0123abcd", Version: "v-test", Pull: r.pull, Join: r.join, Units: r.units, UnitDir: r.unitDir,
	}
}

func (r *rig) clockOrNow() func() time.Time {
	if r.clock != nil {
		return r.clock
	}
	return func() time.Time { return r.now }
}

func (r *rig) facts() Facts {
	return Facts{HostPub: r.hostPub, Systemd: r.systemd, Logins: report.Reader{Log: r.loginLog, Run: faultingRunner{r.fake, r}},
		Users: func(ctx context.Context) ([]string, bool, error) {
			if r.usersHang {
				<-ctx.Done()
				return nil, false, errors.New("getent passwd: signal: killed")
			}
			return r.users, false, r.usersErr
		},
		Enrol: func(_ context.Context, sudoUser string) (EnrolFacts, error) {
			r.judgedFor = sudoUser
			return r.judged, r.judgedErr
		}}
}

func (r *rig) run(stdin string, args ...string) int {
	r.out.Reset()
	r.errOut.Reset()
	return Main(r.t.Context(), args, r.env(stdin))
}

func anchor(t *testing.T, tenant string) string {
	t.Helper()
	return anchorWith(t, func(a *hostanchor.Anchor) { a.Tenant = tenant })
}

func anchorWith(t *testing.T, edit func(*hostanchor.Anchor)) string {
	t.Helper()
	coord, err := svc.New("https://coordinator.example.com", testPin, "", "")
	if err != nil {
		t.Fatal(err)
	}
	a := hostanchor.Anchor{Tenant: testTenant, Server: testServer, AdminKeys: []ssh.PublicKey{pubKey(t, "admin")}, Threshold: 1, Coordinator: coord}
	edit(&a)
	b, err := hostanchor.Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (r *rig) enrolled(tenant string) *rig {
	r.t.Helper()
	if code := r.run(anchor(r.t, tenant), "enroll"); code != 0 {
		r.t.Fatalf("enroll exited %d: %s", code, r.errOut.String())
	}
	return r
}

func (r *rig) applied() (hostreport.AppliedReport, error) {
	r.t.Helper()
	s, err := wire.ParseSealed([]byte(r.read(r.path("outbox", spool.AppliedName))))
	if err != nil {
		return hostreport.AppliedReport{}, err
	}
	key, err := loadReportKey(r.paths.Etc)
	if err != nil {
		return hostreport.AppliedReport{}, err
	}
	if _, err := sshsig.Verify([]ssh.PublicKey{key.PublicKey()}, hostreport.NamespaceApplied, s.Payload, s.Sig); err != nil {
		return hostreport.AppliedReport{}, err
	}
	return hostreport.DecodeApplied(s.Payload)
}

func (r *rig) decode(v any) error {
	_, err := canon.Decode(bytes.TrimSuffix(r.out.Bytes(), []byte("\n")), canon.Limits{MaxBytes: 4 << 10, MaxDepth: 1, MaxKey: 16,
		MaxString: 1 << 10, MaxEntries: 4, MaxValues: 8, MaxHeld: 16 << 10}, v)
	return err
}
