package enrol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/ownerssh"
	"github.com/tilism-labs/tlmaccess/internal/enroltest"
	"github.com/tilism-labs/tlmaccess/internal/hostanchor"
	"github.com/tilism-labs/tlmaccess/internal/hostanswer"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const coordinatorPin = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// answerOf is the bytes that enroll prints for these 2 keys on a host whose sshd lets root in. It is a literal and not
// [hostanchor.EncodeEnrolled], so that a change to the encoder that a host would print differently fails here.
func answerOf(host, report ssh.PublicKey) string {
	return fmt.Sprintf(`{"host_pub":%q,"krl_listing":true,"report_pub":%q,"root_login":"direct","v":2}`+"\n", enroltest.Line(host), enroltest.Line(report))
}

func TestEnrollTakesOnlyAnAnswerItKnows(t *testing.T) {
	report := enroltest.NewReportSigner(t).PublicKey()
	delegate := enroltest.NewECDSASigner(t)
	tests := []struct {
		name         string
		answer       func(pin ssh.PublicKey) string
		status       uint32
		wantErr      error
		wantExit     int
		wantDelegate ssh.PublicKey
	}{
		{name: "the bytes of version 2, with the pinned host key", answer: func(pin ssh.PublicKey) string { return answerOf(pin, report) }},
		{
			name:    "another host key than the pin",
			answer:  func(ssh.PublicKey) string { return answerOf(enroltest.NewSigner(t).PublicKey(), report) },
			wantErr: ErrHostPubNotPin,
		},
		{
			name: "an answer of version 3",
			answer: func(pin ssh.PublicKey) string {
				return strings.Replace(answerOf(pin, report), `"v":2`, `"v":3`, 1)
			},
			wantErr: hostanchor.ErrEnrolled,
		},
		{
			name: "a delegate key that is ed25519, which a TPM has not",
			answer: func(pin ssh.PublicKey) string {
				return fmt.Sprintf(`{"delegate_pub":%q,"host_pub":%q,"krl_listing":true,"report_pub":%q,"root_login":"direct","v":2}`+"\n", enroltest.Line(report), enroltest.Line(pin), enroltest.Line(report))
			},
			wantErr: hostanchor.ErrEnrolled,
		},
		{
			name: "a delegate key that is P-256, with the issuer of its certificate",
			answer: func(pin ssh.PublicKey) string {
				return fmt.Sprintf(`{"delegate_pub":%q,"ek_issuer":%q,"host_pub":%q,"krl_listing":true,"report_pub":%q,"root_login":"direct","v":2}`+"\n", enroltest.Line(delegate.PublicKey()), "CN=A CA,O=Google LLC",
					enroltest.Line(pin), enroltest.Line(report))
			},
			wantDelegate: delegate.PublicKey(),
		},
		{
			name:    "a report key that is P-256",
			answer:  func(pin ssh.PublicKey) string { return answerOf(pin, enroltest.NewECDSASigner(t).PublicKey()) },
			wantErr: hostanchor.ErrEnrolled,
		},
		{name: "more than the cap", answer: func(ssh.PublicKey) string { return strings.Repeat("a", 8<<10) }, wantErr: ownerssh.ErrTooLong},
		{name: "a host whose sudo needs a password", answer: func(ssh.PublicKey) string { return "" }, status: 1, wantExit: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, false)
			pin := r.host.HostKey.PublicKey()
			r.host.AnswerEnroll(tt.answer(pin), tt.status)
			s, err := OpenSession(r.probeConfig(), testTarget, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			got, err := Enroll(t.Context(), s, anchorOf(t))
			var exit *exec.ExitError
			switch {
			case tt.wantExit != 0 && (!errors.As(err, &exit) || exit.ExitCode() != tt.wantExit):
				t.Fatalf("Enroll = %+v, %v, want a failed ssh that ended with %d", got, err, tt.wantExit)
			case tt.wantExit == 0 && !errors.Is(err, tt.wantErr):
				t.Fatalf("Enroll = %v, want %v", err, tt.wantErr)
			}
			if err != nil {
				if got.ReportPub != nil || got.HostPub != nil {
					t.Errorf("Enroll refused and still returned %+v", got)
				}
				return
			}
			if !bytes.Equal(got.ReportPub.Marshal(), report.Marshal()) || !bytes.Equal(got.HostPub.Marshal(), pin.Marshal()) {
				t.Errorf("Enroll returned %s and %s, want the answer's 2 keys", enroltest.Line(got.HostPub), enroltest.Line(got.ReportPub))
			}
			if (tt.wantDelegate == nil) != (got.DelegatePub == nil) || tt.wantDelegate != nil && !bytes.Equal(got.DelegatePub.Marshal(), tt.wantDelegate.Marshal()) {
				t.Errorf("Enroll returned the delegate key %v, want %v", got.DelegatePub, tt.wantDelegate)
			}
		})
	}
}

func TestARefusedEnrolmentWithNoCoordinatorNamesAnOldServerRelease(t *testing.T) {
	head := headOf(signerOf(t, 1), signerOf(t, 2))
	head.Tenant, head.AdminThreshold = tenant, 2
	local := svc.LocalService()
	for _, tc := range []struct {
		name string
		svc  *svc.Service
		want bool
	}{{"no coordinator", local, true}, {"a coordinator", nil, false}} {
		t.Run(tc.name, func(t *testing.T) {
			a := anchorOf(t)
			if tc.svc != nil {
				var err error
				if a, err = NewAnchor(head, tc.svc, host, 5, ""); err != nil {
					t.Fatal(err)
				}
			}
			r := newRig(t, false)
			pin := r.host.HostKey.PublicKey()
			r.host.AnswerEnroll("", 1)
			s, err := OpenSession(r.probeConfig(), testTarget, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			_, err = Enroll(t.Context(), s, a)
			if err == nil || errors.Is(err, ErrNoCoordinatorRefused) != tc.want {
				t.Fatalf("Enroll of an anchor with %s = %v, want the old-release advice %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestEnrollRefusesASessionThatHoldsNoPin(t *testing.T) {
	owner := OwnerConfig{path: "/nonexistent/config", refused: map[string]string{"web1": ""}, users: map[string]string{"web1": "ops"}}
	s, err := owner.Open(nil, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(t.Context(), s, anchorOf(t)); !errors.Is(err, ErrNotPinned) {
		t.Fatalf("Enroll = %v, want %v", err, ErrNotPinned)
	}
}

func TestEnrollSendsTheAnchorOfTheFollowedHead(t *testing.T) {
	r := newRig(t, false)
	pin := r.host.HostKey.PublicKey()
	r.host.AnswerEnroll(answerOf(pin, enroltest.NewReportSigner(t).PublicKey()), 0)
	s, err := OpenSession(r.probeConfig(), testTarget, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	a := anchorOf(t)
	if _, err := Enroll(t.Context(), s, a); err != nil {
		t.Fatal(err)
	}
	want, err := hostanchor.Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	conns := r.host.Seen()
	if len(conns) != 1 {
		t.Fatalf("the host saw %d connections, want 1", len(conns))
	}
	if conns[0].Command != enrollCommand || !bytes.Equal(conns[0].Stdin, want) {
		t.Fatalf("the host ran %q with %q on its standard input, want %q with %q", conns[0].Command, conns[0].Stdin, enrollCommand, want)
	}
	got, err := hostanchor.Decode(conns[0].Stdin)
	if err != nil {
		t.Fatal(err)
	}
	if got.Tenant != tenant || got.Server != host || got.Version != 5 || len(got.AdminKeys) != 2 || got.Threshold != 2 {
		t.Errorf("the host read tenant %s, server %s, version %d, %d admin keys and threshold %d, want the head's: 2 keys and 2", got.Tenant,
			got.Server, got.Version, len(got.AdminKeys), got.Threshold)
	}
}

func TestPullRunsTheHostsPullAndSaysWhyItFailed(t *testing.T) {
	tests := []struct {
		name     string
		reply    enroltest.Reply
		wantErr  error
		wantExit int
	}{
		{name: "a pull that ends well", reply: enroltest.Reply{Text: "pulled\n"}},
		{name: "a pull that fails", reply: enroltest.Reply{Status: 1}, wantExit: 1},
		{name: "a pull that prints more than the cap", reply: enroltest.Reply{Text: strings.Repeat("a", maxPullOutput+1)}, wantErr: ownerssh.ErrTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, false)
			r.host.Script(pullCommand, tt.reply)
			s, err := OpenSession(r.probeConfig(), testTarget, r.host.HostKey.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			err = Pull(t.Context(), s)
			var exit *exec.ExitError
			switch {
			case tt.wantExit != 0 && (!errors.As(err, &exit) || exit.ExitCode() != tt.wantExit):
				t.Errorf("Pull = %v, want a failed ssh that ended with %d", err, tt.wantExit)
			case tt.wantExit == 0 && !errors.Is(err, tt.wantErr):
				t.Errorf("Pull = %v, want %v", err, tt.wantErr)
			}
			if conns := r.host.Seen(); len(conns) != 1 || conns[0].Command != pullCommand {
				t.Errorf("the host saw %+v, want 1 connection that ran %q", conns, pullCommand)
			}
		})
	}
}

func TestRollbackTakesOnlyARolledBackAnswer(t *testing.T) {
	const danger = hostanswer.DangerNote + "this server is rolled back, but the sudoers drop-ins may still be there"
	tests := []struct {
		name    string
		reply   enroltest.Reply
		wantErr error
		wantIn  string
		dangers []string
	}{
		{name: "rolled back, with status 0, a banner and the danger note that every done rollback prints",
			reply: enroltest.Reply{Text: `{"rolled_back":true,"v":1}` + "\n", Stderr: "Welcome to web1\n" + hostanswer.DangerNote + hostanswer.RolledBackDanger + "\n"}},
		{name: "rolled back, with a danger note behind a banner longer than the stderr cap",
			reply:   enroltest.Reply{Text: `{"rolled_back":true,"v":1}` + "\n", Stderr: strings.Repeat("x", 2*maxStderr) + "\n" + danger + "\n"},
			dangers: []string{danger}},
		{name: "pending, with the status that the host fails with", reply: enroltest.Reply{Text: `{"pending":true,"rolled_back":false,"v":1}` + "\n", Stderr: "tlmaccess-apply: the rollback is pending\n", Status: 1},
			wantErr: ErrRollbackPending, wantIn: `"tlmaccess-apply: the rollback is"`},
		{name: "rolled back, with a status other than 0", reply: enroltest.Reply{Text: `{"rolled_back":true,"v":1}` + "\n", Status: 1}, wantErr: ErrNotRolledBack, wantIn: "exit status 1"},
		{name: "sudo that wants a password", reply: enroltest.Reply{Stderr: "sudo: a password is required\n", Status: 1}, wantErr: ErrNotRolledBack, wantIn: `"sudo: a password is required"`},
		{name: "an answer that is not the host's", reply: enroltest.Reply{Text: "ok\n"}, wantErr: ErrNotRolledBack, wantIn: "not one that Tilism Access reads"},
		{name: "an answer of version 2", reply: enroltest.Reply{Text: `{"rolled_back":true,"v":2}` + "\n"}, wantErr: ErrNotRolledBack, wantIn: "not one that Tilism Access reads"},
		{name: "an answer over the cap", reply: enroltest.Reply{Text: strings.Repeat("a", hostanswer.MaxAnswer+1)}, wantErr: ownerssh.ErrTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, false)
			r.host.Script(rollbackCommand, tt.reply)
			s, err := OpenSession(r.probeConfig(), testTarget, r.host.HostKey.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			dangers, err := Rollback(t.Context(), s)
			if !errors.Is(err, tt.wantErr) || !slices.Equal(dangers, tt.dangers) {
				t.Fatalf("Rollback = %q, %v; want %q, %v", dangers, err, tt.dangers, tt.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), tt.wantIn) {
				t.Errorf("the error %q does not hold %q", err, tt.wantIn)
			}
			if conns := r.host.Seen(); len(conns) != 1 || conns[0].Command != rollbackCommand {
				t.Errorf("the host saw %+v, want 1 connection that ran %q", conns, rollbackCommand)
			}
		})
	}
}

const coordinatorURL = "https://coordinator.example.com"

func caRoot(t *testing.T) (string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), svc.CAPin(der).String()
}

func caServices(url, pin, root string) policydoc.Services {
	return policydoc.Services{CoordinatorURL: url, CoordinatorPin: pin, CoordinatorRoot: root}
}

func TestCoordinatorRootIsTheHeadsForThisDevicesPin(t *testing.T) {
	root, pin := caRoot(t)
	_, otherPin := caRoot(t)
	for _, c := range []struct {
		name      string
		devicePin string
		head      policydoc.Services
		want      string
		wantErr   error
	}{
		{"a leaf pin needs no root", coordinatorPin, policydoc.Services{}, "", nil},
		{"a head that names this coordinator and pin", pin, caServices(coordinatorURL, pin, root), root, nil},
		{"a head that names another pin", pin, caServices(coordinatorURL, otherPin, root), "", ErrNoCoordinatorRoot},
		{"a head that names another coordinator", pin, caServices("https://other.example.com", pin, root), "", ErrNoCoordinatorRoot},
	} {
		t.Run(c.name, func(t *testing.T) {
			service, err := svc.FromToken(coordinatorURL, c.devicePin)
			if err != nil {
				t.Fatal(err)
			}
			got, err := CoordinatorRoot(policydoc.Doc{Services: c.head}, service)
			if !errors.Is(err, c.wantErr) || got != c.want {
				t.Errorf("CoordinatorRoot = %q, %v; want %q, %v", got, err, c.want, c.wantErr)
			}
		})
	}
}

func TestAnAnchorOfACAPinCarriesTheHeadsRoot(t *testing.T) {
	root, pin := caRoot(t)
	head := headOf(signerOf(t, 1), signerOf(t, 2))
	head.Tenant, head.AdminThreshold, head.Services = tenant, 2, caServices(coordinatorURL, pin, root)
	service, err := svc.FromToken(coordinatorURL, pin)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, reach, wantURL string }{
		{"the URL of this device", "", coordinatorURL},
		{"a URL that the host reaches the coordinator at", "https://coordinator.lan.test:8443", "https://coordinator.lan.test:8443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := NewAnchor(head, service, host, 5, tc.reach)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := hostanchor.Encode(a)
			if err != nil {
				t.Fatal(err)
			}
			got, err := hostanchor.Decode(raw)
			if err != nil {
				t.Fatal(err)
			}
			if got.Coordinator.URL() != tc.wantURL || got.CoordinatorCA != root || got.Coordinator.Root() == nil || got.Coordinator.Pin().String() != pin {
				t.Errorf("the host read the URL %s, root %q and pin %s, want %s, the head's root and %s", got.Coordinator.URL(), got.CoordinatorCA, got.Coordinator.Pin(), tc.wantURL, pin)
			}
		})
	}
}

func anchorOf(t *testing.T) hostanchor.Anchor {
	t.Helper()
	head := headOf(signerOf(t, 1), signerOf(t, 2))
	head.Tenant, head.AdminThreshold = tenant, 2
	service, err := svc.New("https://coordinator.example.com", coordinatorPin, "", "")
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAnchor(head, service, host, 5, "")
	if err != nil {
		t.Fatal(err)
	}
	return a
}
