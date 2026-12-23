package localstore

import (
	"context"
	"net/http"

	agentv1 "github.com/tilism-labs/tlmaccess/pkg/proto/agent/v1"
	"github.com/tilism-labs/tlmaccess/pkg/proto/agent/v1/agentv1connect"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
)

// agent_ answers an agent's read of the policy. An agent of an account with no service is made by agent add on its
// owner's device, so no invite or join is ever answered here.
type agent_ struct {
	agentv1connect.UnimplementedAgentServiceHandler
	s *Store
}

// withAudience answers 401 to a call whose token is for another audience than aud, the owner state's own tenant at
// [svc.LocalURL], so that an agent or owner directory of another account on this device is never answered from this
// one's files. aud is "" over a state with no account yet ([Handler]). Nothing here verifies the token's signature: the
// store answers only processes that can read the owner state directory, which could read the store's file as well.
func withAudience(next http.Handler, aud string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var got string
		if t, err := readauth.ParseCall(r.Header.Get(readauth.CallHeader)); err == nil {
			got = t.Claims().Aud
		} else if t, err := readauth.Parse(r.Header.Get(readauth.Header)); err == nil {
			got = t.Claims().Aud
		}
		if aud != "" && got != "" && got != aud {
			http.Error(w, "this device answers only its own account with no service", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a agent_) GetPolicy(ctx context.Context, req *agentv1.AgentServiceGetPolicyRequest) (*agentv1.AgentServiceGetPolicyResponse, error) {
	e, err := a.s.policy(ctx, req.Version, req.GetIfNot())
	if err != nil || e == nil {
		return nil, notFoundOr(err)
	}
	return &agentv1.AgentServiceGetPolicyResponse{Policy: e}, nil
}
