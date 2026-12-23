package login

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/gate"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/keys/keystest"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/internal/signer/signertest"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tlmaccess/pkg/proto/wire"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const helperEnv = "TLMACCESS_LOGIN_TEST_HELPER"

// TestMain makes the test binary the exec helper: a signer command of "TESTBINARY --" runs signertest, whose fixed key is the
// world's admin key.
func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		args := os.Args[1:]
		if i := slices.Index(args, "--"); i >= 0 {
			args = args[i+1:]
		}
		os.Exit(signertest.Serve(args, os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// coordinatorFake is the coordination service's GetPolicy over the real Connect handler type, which is all that following a head
// asks of it.
type coordinatorFake struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	policy *commonv1.Entry
	down   atomic.Bool
}

func (f *coordinatorFake) GetPolicy(_ context.Context, req *ownerv1.GetPolicyRequest) (*ownerv1.GetPolicyResponse, error) {
	if f.down.Load() {
		return nil, connect.NewError(connect.CodeUnavailable, "down")
	}
	if req.Version != nil && *req.Version != 1 {
		return nil, connect.NewError(connect.CodeNotFound, "")
	}
	return &ownerv1.GetPolicyResponse{Policy: f.policy}, nil
}

type world struct {
	t        *testing.T
	admin    keys.Admin
	paths    localstate.Paths
	out      *bytes.Buffer
	errOut   *bytes.Buffer
	co       *coordinatorFake
	verifier *sshsig.OpenSSHVerifier
	logPath  string
	exe      string
	head     policydoc.Doc
	state    keys.State
	skew     atomic.Int64
}

func (w *world) later(d time.Duration) { w.skew.Store(int64(d / time.Second)) }

func newWorld(t *testing.T, edits ...func(*policydoc.Doc)) *world {
	t.Helper()
	// A unix socket's path is limited, and t.TempDir() names its directory after the test.
	dir, err := os.MkdirTemp("", "l") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	t.Setenv(helperEnv, "1")
	t.Setenv("GORACE", "atexit_sleep_ms=0") // the race detector would make each helper wait 1 s before it exits
	adminKey := signertest.PublicKey()
	head := policydoc.Doc{
		Tenant: tenant, Version: 1, Expires: epoch.Unix() + 7200,
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: keyLine(adminKey), Label: "mac", Kind: signer.StorageSoftware}),
		AdminThreshold: 1,
		Hosts: entries(
			hostEntry("s1", policydoc.Host{Target: "alice@s1.example.test"}),
			hostEntry("s2", policydoc.Host{Target: "owner@s2.example.test", RootAccount: "tlmroot"}),
		),
		Grants: policydoc.NewList(owner("ops", "*"), owner("root", "*")),
	}
	for _, edit := range edits {
		edit(&head)
	}
	raw, err := policydoc.Encode(&head)
	if err != nil {
		t.Fatal(err)
	}
	cfg := signer.Config{Kind: signer.KindExec, Cmd: []string{os.Args[0], "--"}, Pub: signertest.Pub()}
	g, err := gate.Load(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	g = g.WithBaseline(gate.Baseline{NewAccount: true})
	if err := g.Register(policydoc.Namespace, raw); err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(g, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "helper-calls")
	t.Setenv(signertest.LogEnv, logPath)

	readPriv := keystest.NewReadKey(t)
	readLine, err := ssh.NewPublicKey(&readPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	co := &coordinatorFake{policy: &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}}}
	server := wire.NewServer()
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), co)
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(readauth.Header) == "" && r.Header.Get(readauth.CallHeader) == "" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	service, err := svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "ensure-stub")
	testexe.Write(t, exe, "#!/bin/sh\nexit 0\n")
	w := &world{t: t, out: &bytes.Buffer{}, errOut: &bytes.Buffer{}, co: co, logPath: logPath, head: head, verifier: newVerifier(t), exe: exe}
	w.admin = keys.New(getenv)
	w.admin.Terminal, w.admin.In, w.admin.Out, w.admin.Err = true, strings.NewReader(""), w.out, w.errOut
	w.admin.Now = func() time.Time { return epoch.Add(time.Duration(w.skew.Load()) * time.Second) }
	w.admin.StartLoginAgent = keystest.ServeLoginHolder(t, nil)
	if w.paths, err = localstate.Resolve(getenv, "", ""); err != nil {
		t.Fatal(err)
	}
	w.state = keys.State{
		Keys:    []keys.Key{{Label: "mac", Pub: keyLine(adminKey), Storage: signer.StorageSoftware, Kind: signer.StorageSoftware, Signer: cfg}},
		ReadKey: keyLine(readLine), ReadKeyStore: keystest.PlaceReadKey(t, &w.admin, w.paths.Owner, readPriv), Tenant: tenant,
		CoordinatorURL: service.URL(), CoordinatorPin: service.Pin().String(),
		Published: true, Head: &keys.Head{Version: 1, Hash: policydoc.Hash(raw), Threshold: 1},
	}
	if err := keys.Save(w.paths.Owner, w.state); err != nil {
		t.Fatal(err)
	}
	return w
}

// newVerifier is the dual verifier of the build image. Outside the image the test is skipped and inside it fails, so that a
// change to the container cannot drop these tests unnoticed.
func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TLMACCESS_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "login-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) }) //nolint:gosec // scratch is the directory MkdirTemp just made
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatalf("NewOpenSSHVerifier: %v", err)
	}
	return v
}

func (w *world) run(life time.Duration) error {
	w.t.Helper()
	return Login{Admin: w.admin, Life: life, Verifier: w.verifier, Exe: w.exe}.Run(w.t.Context())
}

// signs counts the helper's sign calls; opening the key (`pub`) is not one.
func (w *world) signs() int {
	w.t.Helper()
	got, err := signertest.Signing(w.logPath)
	if err != nil {
		w.t.Fatal(err)
	}
	return len(got)
}

// helperCalls counts every helper run, `pub` included, which is how opening an admin key shows.
func (w *world) helperCalls() int {
	w.t.Helper()
	b, err := os.ReadFile(w.logPath)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return bytes.Count(b, []byte("\n"))
}

func (w *world) certPath() string { return filepath.Join(w.paths.Owner, CertFile) }

func (w *world) storedCert() *ssh.Certificate {
	w.t.Helper()
	raw, err := os.ReadFile(w.certPath())
	if err != nil {
		w.t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		w.t.Fatal(err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		w.t.Fatalf("%s holds a %T, not a certificate", CertFile, pub)
	}
	return cert
}
