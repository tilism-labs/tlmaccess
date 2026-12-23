package push

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/held"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
	"github.com/tilism-labs/tlmaccess/internal/enroltest"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/internal/sshsigtest"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

const tenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

const okAnswer = `{"applied":"","dangers":0,"grants":{"accepted":1},"records":{},"refused":[],"unread":0,"v":1}`

type world struct {
	t          *testing.T
	admin      keys.Admin
	paths      localstate.Paths
	out        *bytes.Buffer
	errOut     *bytes.Buffer
	servers    map[string]*receiveServer
	names      []string
	hosts      map[string]policydoc.Host
	grants     []policydoc.Grant
	pins       hosts.Hosts
	hops       string
	headErr    error
	exe        string
	withheld   func(ctx context.Context, server string, report hostreport.AppliedReport, sent *held.Document) []enrol.Finding
	owner      ssh.Signer
	reportKeys map[string]ssh.Signer
}

var clock = time.Unix(1_900_000_000, 0)

func newWorld(t *testing.T, serverNames ...string) *world {
	t.Helper()
	dir, err := os.MkdirTemp("", "p") //nolint:usetesting // see above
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
	w := &world{t: t, out: &bytes.Buffer{}, errOut: &bytes.Buffer{}, servers: map[string]*receiveServer{}, names: serverNames,
		hosts: map[string]policydoc.Host{}, pins: hosts.Hosts{}, owner: enroltest.NewSigner(t), reportKeys: map[string]ssh.Signer{}}
	w.admin = keys.New(getenv)
	w.admin.State, w.admin.Out, w.admin.Err = filepath.Join(dir, "state"), w.out, w.errOut
	w.admin.Now = func() time.Time { return clock }
	if w.paths, err = localstate.Resolve(getenv, w.admin.State, ""); err != nil {
		t.Fatal(err)
	}
	if err := keys.Save(w.paths.Owner, keys.State{Keys: []keys.Key{{Label: "mac", Pub: keyLine(t)}}}); err != nil {
		t.Fatal(err)
	}
	w.exe = filepath.Join(dir, "ensure-stub")
	testexe.Write(t, w.exe, "#!/bin/sh\nexit 0\n")
	for _, name := range serverNames {
		s := newReceiveServer(t, answerOf(0, okAnswer))
		w.servers[name] = s
		w.hosts[name] = policydoc.Host{Target: "ops@127.0.0.1", Port: uint64(s.port)} //nolint:gosec // G115: a port is not negative
		w.reportKeys[name] = enroltest.NewReportSigner(t)
		w.pins[name] = hosts.Host{Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.key.PublicKey()))), ReportKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(enroltest.NewReportSigner(t).PublicKey()))),
			Pin: hosts.PinKnownHosts, EnrolledAt: 1}
	}
	return w
}

func keyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func (w *world) head() policydoc.Doc {
	w.t.Helper()
	pairs := make([]policydoc.Entry[policydoc.Host], len(w.names))
	for i, name := range w.names {
		pairs[i] = policydoc.Entry[policydoc.Host]{Name: name, Value: w.hosts[name]}
	}
	entries, err := policydoc.NewEntries(pairs...)
	if err != nil {
		w.t.Fatal(err)
	}
	doc := policydoc.Doc{Tenant: tenant, Version: 1, AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: signerLine(w.owner), Label: "mac", Kind: "software"}),
		AdminThreshold: 1, Hosts: entries}
	if len(w.grants) > 0 {
		doc.Grants = policydoc.NewList(w.grants...)
	}
	return doc
}

func signerLine(s ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func (w *world) verifier(context.Context, localstate.Paths) (sigdoc.Verifier, error) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return nil, err
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		return nil, err
	}
	return sshsig.NewOpenSSHVerifier(w.t.Context(), keygen, sshsigtest.ScratchDir(w.t))
}

func (w *world) prepare(p Pusher, wanted []string) (prepared, error) {
	w.t.Helper()
	s, err := keys.Load(w.paths.Owner)
	if err != nil {
		w.t.Fatal(err)
	}
	return p.prepare(w.t.Context(), w.paths, s.Grants, wanted)
}

func (w *world) pusher(environ ...string) Pusher {
	w.t.Helper()
	if err := hosts.Save(w.paths.Owner, w.pins); err != nil {
		w.t.Fatal(err)
	}
	if w.hops != "" {
		if err := localstate.WriteFile(filepath.Join(w.paths.Owner, sshconfig.HopsFile), []byte(w.hops)); err != nil {
			w.t.Fatal(err)
		}
	}
	head := w.head()
	return Pusher{
		Admin:    w.admin,
		Head:     func(context.Context, localstate.Paths) (policydoc.Doc, error) { return head, w.headErr },
		Verifier: w.verifier,
		Withheld: w.withheld,
		Exe:      w.exe,
		Environ:  append([]string{"HOME=" + filepath.Dir(w.paths.Owner), "PATH=" + os.Getenv("PATH")}, environ...),
	}
}

func (w *world) push(args ...string) (string, error) {
	w.t.Helper()
	w.out.Reset()
	err := w.pusher().Push(w.t.Context(), args)
	return w.out.String(), err
}

func (w *world) keepGrants(server string, versions ...uint64) {
	w.t.Helper()
	docs := make([]*commonv1.Entry, len(versions))
	for i, v := range versions {
		docs[i] = grantsEntry(w.t, server, v)
	}
	if err := held.KeepGrants(w.paths.Owner, w.head(), docs); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) plantHeld(server, file string) {
	w.t.Helper()
	dir := filepath.Join(w.paths.Owner, "held", "grants", server)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte("{"), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) keepRecord(ts uint64) {
	w.t.Helper()
	if err := held.KeepRecord(w.paths.Owner, recordEntry(w.t, ts)); err != nil {
		w.t.Fatal(err)
	}
}

func grantsEntry(t *testing.T, server string, version uint64) *commonv1.Entry {
	t.Helper()
	g := bundle.Grants{Tenant: tenant, Server: server, Version: version, Expires: 2_000_000_000,
		AdminKeys: bundle.NewList(keyLine(t)), AdminThreshold: 1}
	if version > 1 {
		g.Previous = "sha256:" + strings.Repeat("0", 64)
	}
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Entry{Object: raw, Sigs: [][]byte{[]byte("sig-" + strconv.FormatUint(version, 10))}}
}

func recordEntry(t *testing.T, ts uint64) *commonv1.Entry {
	t.Helper()
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: tenant, Role: "owner", Scope: "tenant", TS: ts, Add: bundle.NewList(bundle.Target{Key: keyLine(t)})})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(enroltest.NewSigner(t), bundle.NamespaceRevokeOwner, raw)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}}
}
