package coordinator

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tlmaccess/internal/client/handoff"
	"github.com/tilism-labs/tlmaccess/internal/client/loopback"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tlmaccess/pkg/proto/wire"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
	"github.com/tilism-labs/tlmaccess/pkg/svc/dial"
)

// GetSignUp asks the service s how it makes accounts, with no token and no tenant. Its answer is the service's word, which
// the caller checks.
func GetSignUp(ctx context.Context, s *svc.Service) (*ownerv1.GetSignUpResponse, error) {
	return callTokenless(ctx, s, ownerv1connect.NewOwnerServiceClient, ownerv1connect.OwnerServiceClient.GetSignUp, &ownerv1.GetSignUpRequest{})
}

// SignUp sends req with no token and no tenant, because the sign-up makes the tenant and its code is what authenticates
// it. Its answer is the service's word, which the caller checks.
func SignUp(ctx context.Context, s *svc.Service, req *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
	return callTokenless(ctx, s, ownerv1connect.NewOwnerServiceClient, ownerv1connect.OwnerServiceClient.SignUp, req)
}

// SignUpNet is the network half of `tlmaccess init owner --service` and of the app's `--begin` and `--finish` for the owner
// setup, which links no network client.
func SignUpNet(open loopback.Opener) machine.SignUpNet {
	return machine.SignUpNet{
		Offer: GetSignUp,
		HandOff: func(ctx context.Context, console, challenge string, use func(context.Context, machine.SignUpCode) error) error {
			err := handoff.Run(ctx, handoff.Input{Console: console, Purpose: handoff.PurposeSignUp, Challenge: challenge, Open: open},
				func(ctx context.Context, got handoff.Got) error {
					return use(ctx, machine.SignUpCode{Code: got.Code, Provider: got.Provider, Identity: got.Identity})
				})
			if errors.Is(err, loopback.ErrSecondRequest) {
				return fmt.Errorf("%w: %w", machine.ErrSecondCode, err)
			}
			return err
		},
		Call: func(ctx context.Context, s *svc.Service, req *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, machine.SignUpFailure, error) {
			resp, err := SignUp(ctx, s, req)
			return resp, signUpFailure(err), err
		},
		AppURL: func(console, challenge string, inCall bool) (string, error) {
			client := handoff.ClientMac
			if inCall {
				client = handoff.ClientIPhone
			}
			return handoff.AppURL(handoff.Input{Console: console, Purpose: handoff.PurposeSignUp, Challenge: challenge}, client)
		},
	}
}

// signUpFailure is how a SignUp call failed. An error that the service did not send, such as a connection reset after the
// request went out, is a transport failure, because the service may have acted on the request.
func signUpFailure(err error) machine.SignUpFailure {
	if err == nil {
		return machine.SignUpAnswered
	}
	ce, said := wire.Verdict(err)
	if !said {
		return machine.SignUpTransport
	}
	if f, ok := remoteFailures[ce.Code()]; ok {
		return f
	}
	return machine.SignUpRefused
}

// remoteFailures are the codes of the service that a sign-up tells apart. Every other code is [machine.SignUpRefused].
var remoteFailures = map[connect.Code]machine.SignUpFailure{
	connect.CodeUnauthenticated:   machine.SignUpUnauthenticated,
	connect.CodeResourceExhausted: machine.SignUpExhausted,
	connect.CodeUnavailable:       machine.SignUpUnavailable,
	connect.CodeInvalidArgument:   machine.SignUpInvalid,
	connect.CodeUnimplemented:     machine.SignUpUnimplemented,
}

// callTokenless is [callOn] for a call that carries no token and sends no [TenantHeader], so that the 2 paths differ
// only in the token.
func callTokenless[C, Q, R any](ctx context.Context, s *svc.Service, newClient func(*connect.Client) C,
	method func(C, context.Context, *Q) (*R, error), req *Q) (*R, error) {
	return callUnder(ctx, s, "", newClient, method, req)
}

// callUnder is [callTokenless] with handle in [HandleHeader], or none when it is "". It is the 1 path of a call that
// carries no token, so a handle never travels beside one.
func callUnder[C, Q, R any](ctx context.Context, s *svc.Service, handle string, newClient func(*connect.Client) C,
	method func(C, context.Context, *Q) (*R, error), req *Q) (*R, error) {
	hc, err := dial.Client(s, dial.OneRequest())
	if err != nil {
		return nil, fmt.Errorf("coordinator: %w", err)
	}
	tc := &tokenClient{next: hc, handle: handle}
	return send(ctx, wire.NewClient(tc, s.URL()), tc, newClient, method, req)
}
