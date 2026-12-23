package publish

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tlmaccess/pkg/proto/wire"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// TestALocalAgentRevokeSucceedsOnlyOnceTheHeadNoLongerNamesTheAgent drives agent revoke on an account with no service, whose
// agent signs its own logins with a ca_key that only a head without the agent stops trusting.
func TestALocalAgentRevokeSucceedsOnlyOnceTheHeadNoLongerNamesTheAgent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before func(t *testing.T, w *revokeWorld, ctx context.Context)
		holds  bool
	}{
		{"a plain revoke", func(*testing.T, *revokeWorld, context.Context) {}, false},
		{"a signed pair that holds the agent waits", func(t *testing.T, w *revokeWorld, ctx context.Context) {
			w.writePolicy(t, w.original+"break_glass: ["+emergencyKey(t)+"]\n")
			w.co.downPublish.Store(true)
			if err := w.publisher().Publish(ctx); err == nil || w.keptChange(t).Pair == nil {
				t.Fatalf("the publish that should keep a pair: %v", err)
			}
			w.co.downPublish.Store(false)
			w.answer("y", "y", "y", "y")
		}, true},
		{"policy.yaml already lacks the agent", func(t *testing.T, w *revokeWorld, _ context.Context) {
			w.writePolicy(t, "hosts: {"+botServer+": {}}\nroles:\n  deploy: {account: deploy}\n")
		}, true},
		{"an offline revoke came first", func(t *testing.T, w *revokeWorld, ctx context.Context) {
			if err := w.publisher().RevokeAgentOffline(ctx, botName); !errors.Is(err, ErrRecordHeld) {
				t.Fatalf("the offline revoke: %v", err)
			}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, ctx := localAgentWorld(t)
			tc.before(t, w, ctx)
			err := w.publisher().RevokeAgent(ctx, botName)
			_, named := w.headDoc(t).Agents.Get(botName)
			if named != tc.holds || errors.Is(err, ErrHeadHoldsAgent) != named || named && !AfterRecord(err) || !named && err != nil {
				t.Fatalf("head names the agent: %v (want %v), err: %v\n%s", named, tc.holds, err, w.out)
			}
		})
	}
}

// TestAddingALocalAgentOffersNoHostedCA adds a second agent on an account with no service, whose agents sign their own logins,
// so the publish names no coordination service and binds no hosted CA.
func TestAddingALocalAgentOffersNoHostedCA(t *testing.T) {
	w, ctx := localAgentWorld(t)
	_, caLine := ed25519Signer(t)
	binds := w.co.binds.Load()
	if err := w.publisher().publishAgent(ctx, w.paths, "bot2", keyLineOf(t), caLine, "the code matched"); err != nil {
		t.Fatalf("publishAgent: %v\n%s", err, w.out)
	}
	if got := w.co.binds.Load() - binds; got != 0 || strings.Contains(w.out.String(), "coordination service") {
		t.Errorf("%d calls of BindHostedCA and this output, want none and no coordination service:\n%s", got, w.out)
	}
}

// localAgentWorld is a published account with no service whose 1 agent has a ca_key and a grant on botServer.
func localAgentWorld(t *testing.T) (*revokeWorld, context.Context) {
	t.Helper()
	_, caLine := ed25519Signer(t)
	base := newWorld(t, "", func(s *keys.State) { s.CoordinatorURL, s.CoordinatorPin = svc.LocalURL, svc.LocalPin })
	w := &revokeWorld{world: base, botLine: keyLineOf(t)}
	w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{})
	server := wire.NewServer()
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), w.co)
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if w.co.downPublish.Load() && strings.HasSuffix(r.URL.Path, "/PublishPolicy") {
			http.Error(rw, "down", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(rw, r)
	})
	ctx := coordinator.WithLocal(t.Context(), func() (http.Handler, error) { return h, nil })
	w.original = "hosts: {" + botServer + ": {}}\nroles:\n  deploy: {account: deploy}\nagents:\n  " + botName + ": {key: " + w.botLine +
		", ca_key: " + caLine + "}\ngrants:\n  - {who: " + botName + ", as: deploy, on: " + botServer + "}\n"
	if err := w.publisher().Publish(ctx); err != nil {
		t.Fatalf("the first publish: %v\n%s", err, w.out)
	}
	w.writePolicy(t, w.original)
	w.answer("y", "y", "y", "y")
	if err := w.publisher().Publish(ctx); err != nil {
		t.Fatalf("the publish of the agent: %v\n%s", err, w.out)
	}
	w.answer("y", "y", "y", "y")
	w.out.Reset()
	return w, ctx
}
