package approver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	coordclient "github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
	"github.com/tilism-labs/tlmaccess/pkg/agentdoc"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	approverv1 "github.com/tilism-labs/tlmaccess/pkg/proto/approver/v1"
	"github.com/tilism-labs/tlmaccess/pkg/proto/approver/v1/approverv1connect"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	protowire "github.com/tilism-labs/tlmaccess/pkg/proto/wire"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

type tlsCoordinator struct {
	approverv1connect.UnimplementedApproverServiceHandler
	docs    []policydoc.Signed
	listed  []*ownerv1.AccessRequest
	service *svc.Service

	mu       sync.Mutex
	approved []*approverv1.ApproveRequest
	rejected []string
	accepted []string
}

func (c *tlsCoordinator) ListPending(context.Context, *approverv1.ListPendingRequest) (*approverv1.ListPendingResponse, error) {
	return &approverv1.ListPendingResponse{Requests: c.listed}, nil
}

func (c *tlsCoordinator) GetPolicy(_ context.Context, r *approverv1.ApproverServiceGetPolicyRequest) (*approverv1.ApproverServiceGetPolicyResponse, error) {
	if r.GetVersion() < 1 || r.GetVersion() > uint64(len(c.docs)) {
		return nil, connect.NewError(connect.CodeNotFound, "")
	}
	d := c.docs[r.GetVersion()-1]
	return &approverv1.ApproverServiceGetPolicyResponse{Policy: &commonv1.Entry{Object: d.Doc, Sigs: d.Sigs}}, nil
}

func (c *tlsCoordinator) Approve(_ context.Context, r *approverv1.ApproveRequest) (*approverv1.ApproveResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.approved = append(c.approved, r)
	return stored(), nil
}

func newTLSCoordinator(t *testing.T, docs []policydoc.Signed, listed ...*ownerv1.AccessRequest) *tlsCoordinator {
	t.Helper()
	c := &tlsCoordinator{docs: docs, listed: listed}
	server := protowire.NewServer()
	approverv1connect.RegisterApproverServiceHandler(server.Connect(), c)
	next, err := protowire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	verifier := newVerifier(t)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err == nil {
			err = c.checkToken(r, body, verifier)
		}
		c.mu.Lock()
		if err != nil {
			c.rejected = append(c.rejected, r.URL.Path+": "+err.Error())
		} else {
			c.accepted = append(c.accepted, r.URL.Path)
		}
		c.mu.Unlock()
		if err != nil {
			http.Error(w, "the token is not good", http.StatusUnauthorized)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	if c.service, err = svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *tlsCoordinator) checkToken(r *http.Request, body []byte, v readauth.Verifier) error {
	key := signerN(3).PublicKey()
	expect := readauth.Expect{Tenant: r.Header.Get(coordclient.TenantHeader), Services: []*svc.Service{c.service}, Procedure: r.URL.Path, Now: epoch}
	if expect.Tenant != tenant {
		return fmt.Errorf("the tenant header is %q", expect.Tenant)
	}
	if strings.HasSuffix(r.URL.Path, "/Approve") {
		tok, err := readauth.ParseCall(r.Header.Get(readauth.CallHeader))
		if err != nil {
			return err
		}
		if err = tok.Check(expect); err == nil {
			_, err = tok.CheckBody(body, key)
		}
		if err == nil {
			_, err = tok.Verify(r.Context(), v, key)
		}
		return err
	}
	tok, err := readauth.Parse(r.Header.Get(readauth.Header))
	if err != nil {
		return err
	}
	if err = tok.Check(expect); err == nil {
		_, err = tok.Verify(r.Context(), v, key)
	}
	return err
}

type approverSetup struct {
	cfg  Config
	co   *tlsCoordinator
	logs bytes.Buffer
}

func newApproverSetup(t *testing.T, listed ...*ownerv1.AccessRequest) *approverSetup {
	t.Helper()
	docs := chain(t, unchanged)
	base := scratchDir(t)
	block, err := ssh.MarshalPrivateKey(keyN(3), "test delegate")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(base, "delegate.key")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(base, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	seedIn(t, state, anchorOf(docs))
	co := newTLSCoordinator(t, docs, listed...)
	return &approverSetup{co: co, cfg: Config{
		CoordinatorURL: co.service.URL(), CoordinatorPin: co.service.Pin().String(), Tenant: tenant,
		KeyFile: keyFile, StateDir: state, Rules: []RuleConfig{matching},
	}}
}

func (s *approverSetup) logger() *slog.Logger { return slog.New(slog.NewJSONHandler(&s.logs, nil)) }

func (s *approverSetup) start(t *testing.T) (*Approver, error) {
	t.Helper()
	a, err := start(t.Context(), s.cfg, s.logger(), func() time.Time { return epoch })
	if err == nil {
		t.Cleanup(func() { _ = a.state.Close() })
	}
	return a, err
}

func (s *approverSetup) onePass(t *testing.T, a *Approver) error {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l := newLoop(a.Pass, time.Second, func() time.Time { return epoch }, s.logger())
	l.sleep = func(context.Context, time.Duration) error { cancel(); return ctx.Err() }
	return l.run(ctx)
}

func TestStartRefusesWhatTheFilesAndTheWiringCannotBelieve(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(t *testing.T, s *approverSetup)
		want error
	}{
		{"a key file that the group may read", func(t *testing.T, s *approverSetup) { chmod(t, s.cfg.KeyFile, 0o640) }, ErrUntrusted},
		{"a key file that holds no key", func(t *testing.T, s *approverSetup) { writeFile(t, s.cfg.KeyFile, "not a key") }, ErrConfig},
		{"a key file that is encrypted", func(t *testing.T, s *approverSetup) {
			t.Setenv("SSH_ASKPASS_REQUIRE", "never")
			block, err := ssh.MarshalPrivateKeyWithPassphrase(keyN(3), "test delegate", []byte("passphrase"))
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, s.cfg.KeyFile, string(pem.EncodeToMemory(block)))
		}, errEncryptedKey},
		{"a state directory that the group may write", func(t *testing.T, s *approverSetup) { chmod(t, s.cfg.StateDir, 0o770) }, ErrUntrusted},
		{"a coordinator that is not an https URL", func(_ *testing.T, s *approverSetup) { s.cfg.CoordinatorURL = "http://coordinator.example.test" }, ErrConfig},
		{"a tenant that is not a UUID", func(_ *testing.T, s *approverSetup) { s.cfg.Tenant = "acme" }, ErrConfig},
		{"no rules", func(_ *testing.T, s *approverSetup) { s.cfg.Rules = nil }, ErrConfig},
		{"hours that start and end together", func(_ *testing.T, s *approverSetup) { s.cfg.WindowHours = "09-09" }, ErrConfig},
		{"a token file that is not there", func(t *testing.T, s *approverSetup) { s.cfg.CITokensFile = filepath.Join(t.TempDir(), "none") }, ErrConfig},
		{"no ssh-keygen", func(t *testing.T, _ *approverSetup) { t.Setenv("PATH", t.TempDir()) }, ErrConfig},
		{"an ssh-keygen that fails the verifier's probe", func(t *testing.T, _ *approverSetup) {
			bin := t.TempDir() // not the scratch directory, which the build image mounts without exec
			program := filepath.Join(bin, "ssh-keygen")
			testexe.Write(t, program, "#!/bin/sh\nexit 1\n")
			t.Setenv("PATH", bin)
		}, sshsig.ErrOpenSSHUnsupported},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newApproverSetup(t)
			row.edit(t, s)
			if _, err := s.start(t); !errors.Is(err, row.want) {
				t.Errorf("start = %v; want %v", err, row.want)
			}
		})
	}
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestStartSignsEveryCallWithTheTokenOfItsKind(t *testing.T) {
	s := newApproverSetup(t, agentM(t, nil))
	a, err := s.start(t)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.onePass(t, a); err != nil {
		t.Fatal(err)
	}
	s.co.mu.Lock()
	defer s.co.mu.Unlock()
	if len(s.co.rejected) != 0 || len(s.co.approved) != 1 {
		t.Errorf("the coordinator refused %v and was sent %d certificates; want no refusal and 1 certificate (accepted: %v)", s.co.rejected, len(s.co.approved), s.co.accepted)
	}
}

func TestPassLogsNoTokenOrReasonOfAnyRequestToStderr(t *testing.T) {
	const refusedToken, approvedToken = "canary-refused-0001", "canary-approved-0002"
	withToken := func(id int, token string) *ownerv1.AccessRequest {
		return agentM(t, func(q *agentdoc.Request) {
			q.ID, q.CIToken, q.Reason, q.TTL = fmt.Sprintf("a%031x", id), token, "deploy for job "+token, 300
		})
	}
	s := newApproverSetup(t, withToken(1, refusedToken), withToken(2, approvedToken))
	s.cfg.Rules = []RuleConfig{{Agent: "agent-m", Host: "s1", Account: "deploy", MaxTTL: "10m"}}
	s.cfg.CITokensFile = tokenFile(t, tokenEntry(approvedToken, epoch.Unix()+600))
	a, err := s.start(t)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.onePass(t, a); err != nil {
		t.Fatal(err)
	}
	got := s.logs.String()
	if strings.Count(got, `"decision":"approved"`) != 1 || strings.Count(got, `"decision":"refused"`) != 1 || strings.Count(got, `"reason_code":"ci_token"`) != 1 {
		t.Fatalf("the log does not hold 1 approval and 1 refusal by the CI check:\n%s", got)
	}
	for _, token := range []string{refusedToken, approvedToken} {
		if strings.Contains(got, token) {
			t.Errorf("the log holds the token %s", token)
		}
	}
	if sum := sha256.Sum256([]byte(approvedToken)); strings.Contains(got, fmt.Sprintf("%x", sum)) {
		t.Errorf("the log holds the hash of a token")
	}
}
