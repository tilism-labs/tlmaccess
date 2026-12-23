package localstore

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/pkg/proto/agent/v1/agentv1connect"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const (
	ownTenant   = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	otherTenant = "123e4567-e89b-42d3-a456-426614174001"
)

func TestTheStoreOpensOnlyForALocalOwnerAndAnswersNoTokenOfAnotherAccount(t *testing.T) {
	managed := t.TempDir()
	if err := keys.Save(managed, keys.State{Tenant: ownTenant, CoordinatorURL: "https://coord.example.com", CoordinatorPin: svc.LocalPin}); err != nil {
		t.Fatal(err)
	}
	if _, err := Handler(managed); !errors.Is(err, ErrNotLocal) {
		t.Fatalf("Handler over a managed owner state = %v, want %v", err, ErrNotLocal)
	}

	local := t.TempDir()
	if err := keys.Save(local, keys.State{Tenant: ownTenant, CoordinatorURL: svc.LocalURL, CoordinatorPin: svc.LocalPin}); err != nil {
		t.Fatal(err)
	}
	h, err := Handler(local)
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	service := svc.LocalService()
	for _, tc := range []struct {
		tenant  string
		refused bool
	}{{otherTenant, true}, {ownTenant, false}} {
		aud, err := readauth.Audience(tc.tenant, service)
		if err != nil {
			t.Fatal(err)
		}
		tok, err := readauth.Make(signer, aud, agentv1connect.AgentServiceGetPolicyProcedure, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, agentv1connect.AgentServiceGetPolicyProcedure, strings.NewReader("{}"))
		req.Header.Set(readauth.Header, tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if refused := rec.Code == http.StatusUnauthorized && strings.Contains(rec.Body.String(), "only its own account"); refused != tc.refused {
			t.Errorf("a token for tenant %s got %d %q, want refused %v", tc.tenant, rec.Code, rec.Body.String(), tc.refused)
		}
	}
}
