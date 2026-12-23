package publish

import (
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/client/relaypin"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

func TestAddingAnAgentGivesTheRoutineCAToTheHostedCAOnlyWhereItCanHoldItAndSaysOtherwise(t *testing.T) {
	t.Parallel()
	const vendorRefused = serversChanged + "grants:\n  - {who: bot, as: deploy, on: web1, ttl: 2h}\n"
	const boundedGrant = serversChanged + "grants:\n  - {who: bot, as: deploy, on: web1, command: uptime}\n"
	unimplemented := func(hostedCA) func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
		return func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
			return nil, connect.NewError(connect.CodeUnimplemented, "no CA here")
		}
	}
	tests := []struct {
		name      string
		file      string
		setUp     func(t *testing.T, w *world)
		unpinned  bool
		answer    func(h hostedCA) func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error)
		wantErr   error
		wantBinds int64
		hosted    bool
		says      []string
		neverSays []string
	}{
		{name: "a head that names no routine CA", wantBinds: 1, hosted: true,
			says: []string{"Signing this gives your routine CA to Tilism Access.", "Tilism Access's hosted CA runs the routine CA"}},
		{name: "a routine grant that opens a plain shell", file: serversChanged + "grants:\n  - {who: bot, as: deploy, on: web1}\n", wantBinds: 1, hosted: true,
			says: []string{`"bot" as "deploy" on "web1" opens a plain shell`}},
		{name: "a head whose routine CA is on a server", wantBinds: 0, setUp: func(t *testing.T, w *world) {
			t.Helper()
			if err := w.moveCA(t, caMove(t)); err != nil {
				t.Fatalf("moving the CA to a server: %v", err)
			}
		}},
		{name: "a routine grant that a vendor-held CA can't have, which no CA-less policy compiles either", file: vendorRefused, wantBinds: 0, wantErr: policy.ErrRefused,
			says:      []string{"policy.yaml:", "can't hold your routine CA while policy.yaml has these grants", "nothing was published and the agent was not added", "tlmaccess ca managed", "tlmaccess ca host SERVER"},
			neverSays: []string{"adds the agent with no routine CA"}},
		{name: "a service that the release has no key for", unpinned: true, wantBinds: 0,
			says: []string{"Your coordination service hosts no routine CA. This publish adds the agent with no routine CA", "tlmaccess ca host SERVER"}},
		{name: "a service that hosts no CA", wantBinds: 1, answer: unimplemented,
			says: []string{"Your coordination service hosts no routine CA. This publish adds the agent with no routine CA", "tlmaccess ca host SERVER"}},
		{name: "a service that hosts no CA, and a routine grant that no CA-less policy compiles", file: boundedGrant, wantBinds: 1, wantErr: policy.ErrRefused, answer: unimplemented,
			says:      []string{"Your coordination service hosts no routine CA.", "nothing was published and the agent was not added", "tlmaccess ca host SERVER"},
			neverSays: []string{"adds the agent with no routine CA"}},
		{name: "a binding that is not the hosted CA's", wantBinds: 1, wantErr: sshsig.ErrUntrustedKey,
			answer: func(h hostedCA) func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
				return func(req *ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
					return h.answer(t, req, nil, h.key, h.key)
				}
			}},
		{name: "the hosted CA's refusal", wantBinds: 1, wantErr: ErrCAHostedRefused,
			answer: func(hostedCA) func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
				return func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
					return &ownerv1.BindHostedCAResponse{Result: &ownerv1.BindHostedCAResponse_Refusal{Refusal: ownerv1.Refusal_REFUSAL_INVALID}}, nil
				}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, h := managedWorld(t)
			if tc.setUp != nil {
				tc.setUp(t, w)
			}
			if tc.file != "" {
				w.writePolicy(t, tc.file)
			}
			if tc.answer != nil {
				w.bindsWith(tc.answer(h))
			}
			table := pinned(t, w.co.service, h.relayLine)
			if tc.unpinned {
				table = relaypin.Table{}
			}
			aw := &agentWorld{w}
			before, requests, binds := aw.file(t), len(w.co.requests), w.co.binds.Load()
			w.out.Reset()
			w.admin.In = strings.NewReader("y\n")
			p := w.publisher()
			p.RelayPins = table
			err := p.publishAgent(t.Context(), w.paths, "bot", keyLineOf(t), "", "the code matched")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("publishAgent = %v, want %v\n%s", err, tc.wantErr, w.out)
			}
			if got := w.co.binds.Load() - binds; got != tc.wantBinds {
				t.Errorf("%d calls of BindHostedCA, want %d", got, tc.wantBinds)
			}
			told := w.out.String()
			if err != nil {
				told += "\n" + err.Error()
			}
			for _, want := range tc.says {
				if !strings.Contains(told, want) {
					t.Errorf("the owner was not told %q:\n%s", want, told)
				}
			}
			for _, never := range tc.neverSays {
				if strings.Contains(told, never) {
					t.Errorf("the owner was told %q, which the publish does not do:\n%s", never, told)
				}
			}
			if tc.wantErr != nil {
				if sent := len(w.co.requests) - requests; sent != 0 || string(aw.file(t)) != string(before) {
					t.Errorf("%d policies were sent and policy.yaml is %q, want none and %q", sent, aw.file(t), before)
				}
				return
			}
			if sent := len(w.co.requests) - requests; sent != 1 {
				t.Fatalf("%d policies were sent, want 1 for the agent and the CA together", sent)
			}
			doc := w.lastPolicy(t)
			if _, held := doc.Agents.Get("bot"); !held {
				t.Errorf("the published policy lacks the agent")
			}
			host := doc.CAHost
			if hosted := host.Name == names.HostedCAHost && doc.RoutineCA != "" && doc.RoutineCAOperator == ""; hosted != tc.hosted {
				t.Errorf("the policy names the hosted CA = %v (%q run by %q at %q), want %v", hosted, doc.RoutineCA, doc.RoutineCAOperator, host.Name, tc.hosted)
			}
			if tc.hosted {
				if strings.Contains(told, "the machine \""+names.HostedCAHost) || strings.Contains(told, hostedKeyComment) {
					t.Errorf("the owner reads the hosted CA as a machine, or reads the vendor's comment:\n%s", told)
				}
				if doc.RoutineCA != strings.TrimSuffix(h.keyLine, " "+hostedKeyComment)+" "+names.HostedCAHost {
					t.Errorf("the routine CA is %q, want the binding's key with the fixed comment", doc.RoutineCA)
				}
			}
		})
	}
}
