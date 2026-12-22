// Package coordinator is the token transport of the clients of the coordination service. A call that changes state
// carries a call token made from the exact bytes that go on the wire, so no call site can sign one message and send
// another.
package coordinator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tlmaccess/pkg/proto/wire"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
	"github.com/tilism-labs/tlmaccess/pkg/svc/dial"
)

// TenantHeader is the request header that chooses the tenant of a call. It only selects: the token's audience names the
// tenant again, and the coordinator holds the 2 to each other.
const TenantHeader = "Tlmaccess-Tenant"

// Signer makes the value of the [readauth.CallHeader] header for a call to proc, whose request message is body, to the
// audience aud.
type Signer func(aud, proc string, body []byte) (string, error)

// PublishPolicy sends req to the service s as the owner of tenant. A refusal by the limit on new heads is waited out and
// sent again as w says, with a new token for the same req.
func PublishPolicy(ctx context.Context, w Waiter, s *svc.Service, tenant string, sign Signer, req *ownerv1.PublishPolicyRequest) (*ownerv1.PublishPolicyResponse, error) {
	return resendAfterLimit(ctx, w, policyLimitLine, ownerv1connect.OwnerServicePublishPolicyProcedure, req, func() (*ownerv1.PublishPolicyResponse, error) {
		return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.PublishPolicy, req)
	})
}

// GetPolicy returns the policy entry that the service s stores as version of tenant's chain, and ok false when it stores none.
// It is the service's word, and a reply that holds no entry is an error, since only an answer to a request with an `if_not` may
// hold none.
func GetPolicy(ctx context.Context, s *svc.Service, tenant string, sign Signer, version uint64) (entry *commonv1.Entry, ok bool, err error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.GetPolicy, &ownerv1.GetPolicyRequest{Version: &version})
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return nil, false, nil
	case err != nil:
		return nil, false, err
	case resp.GetPolicy() == nil:
		return nil, false, fmt.Errorf("coordinator: the answer for policy version %d holds no policy", version)
	}
	return resp.GetPolicy(), true, nil
}

// PublishGrants sends req, a grants document, to the service s as the owner of tenant; the document is what counts and not
// the token, so sign may be the read key's. A refusal by the limit on new heads is waited out as [PublishPolicy]'s is.
func PublishGrants(ctx context.Context, w Waiter, s *svc.Service, tenant string, sign Signer, req *ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
	return resendAfterLimit(ctx, w, grantsLimitLine, ownerv1connect.OwnerServicePublishGrantsProcedure, req, func() (*ownerv1.PublishGrantsResponse, error) {
		return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.PublishGrants, req)
	})
}

// GetGrants returns the grants document entry that the service s holds as the head of server's chain, and ok false when it
// holds none. It is the service's word, and a reply that holds no entry is an error, since only an answer to a request with an
// `if_not` may hold none.
func GetGrants(ctx context.Context, s *svc.Service, tenant string, sign Signer, server string) (entry *commonv1.Entry, ok bool, err error) {
	return getGrants(ctx, s, tenant, sign, &ownerv1.GetGrantsRequest{Server: server})
}

// GetGrantsAt is [GetGrants] for the stored document of server whose hash is hash, which may be an earlier one than the
// head. The caller holds the answer to that hash, since the service's word is no more than a claim.
func GetGrantsAt(ctx context.Context, s *svc.Service, tenant string, sign Signer, server, hash string) (entry *commonv1.Entry, ok bool, err error) {
	return getGrants(ctx, s, tenant, sign, &ownerv1.GetGrantsRequest{Server: server, Hash: &hash})
}

// getGrants maps not_found to ok false and refuses an answer that holds no document.
func getGrants(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.GetGrantsRequest) (entry *commonv1.Entry, ok bool, err error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.GetGrants, req)
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return nil, false, nil
	case err != nil:
		return nil, false, err
	case resp.GetGrants() == nil:
		return nil, false, fmt.Errorf("coordinator: the answer for the access rules of %q holds none", req.GetServer())
	}
	return resp.GetGrants(), true, nil
}

// PutHostKey sends req, a signed host key document, to the service s as the owner of tenant, under a call token from sign.
// The verdict is the service's word: the caller keeps the document only for a verdict that says the service holds it.
func PutHostKey(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.PutHostKey, req)
}

// GetHostKey returns the host key document that the service s holds for host, and ok false when it holds none. It is the
// service's word, and the caller verifies the document under its own admin keys before it trusts it.
func GetHostKey(ctx context.Context, s *svc.Service, tenant string, sign Signer, host string) (entry *commonv1.Signed, ok bool, err error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.GetHostKey, &ownerv1.GetHostKeyRequest{Host: host})
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	return resp.GetKeyDoc(), true, nil
}

// GetHostReport returns the applied-state report, as the host signed it, that the service s holds for host, and ok false
// when it holds none. The response's received_at is not returned, so that no caller can judge a report's age by it.
func GetHostReport(ctx context.Context, s *svc.Service, tenant string, sign Signer, host string) (report *commonv1.Signed, ok bool, err error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.GetHostReport, &ownerv1.GetHostReportRequest{Host: host})
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	return resp.GetReport(), true, nil
}

// BindHostedCA asks the hosted CA behind the service s for a new key for tenant under the anchor and nonce of req. A hold that
// ends with no result is `unavailable`, which the caller sends again with the same req. The binding is not yet checked: only
// hostedca.Check, under a key that the device's release carries, says that it is the hosted CA's.
func BindHostedCA(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.BindHostedCA, req)
}

// ListLoginReports returns the page of host's reports that req asks for, and ok false when the tenant has not enrolled the
// host. The caller verifies each report under the host's key document, and takes nothing from a report's received_at but the
// order of the page.
func ListLoginReports(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.ListLoginReportsRequest) (page *ownerv1.ListLoginReportsResponse, ok bool, err error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListLoginReports, req)
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	return resp, true, nil
}

func GetCoordinatorKeys(ctx context.Context, s *svc.Service, tenant string, sign Signer) (*ownerv1.GetCoordinatorKeysResponse, error) {
	return call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.GetCoordinatorKeys, &ownerv1.GetCoordinatorKeysRequest{})
}

// ListAuditRows returns the rows and the signed head of the page of the tenant's activity log that req asks for, and ok false
// when the tenant has no row yet. It is the service's word, and the caller verifies the head and chains the rows before it
// trusts either.
func ListAuditRows(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.ListAuditRowsRequest) (page *ownerv1.ListAuditRowsResponse, ok bool, err error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListAuditRows, req)
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	return resp, true, nil
}

// PostRecords uploads entries, owner and agent revocation records, as the owner of tenant. It returns 1 result for each
// entry, which the caller reads for its verdicts.
func PostRecords(ctx context.Context, s *svc.Service, tenant string, sign Signer, entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.PostRecords, &ownerv1.OwnerServicePostRecordsRequest{Entries: entries})
}

// ListRecords returns the page of the service's stored records that follows the cursor after, the first page when it is empty.
// A server that is not empty limits the page to the records of that server, those of scope `tenant` and of its own scope, and
// "" lists the whole tenant's.
func ListRecords(ctx context.Context, s *svc.Service, tenant string, sign Signer, server, after string) (*ownerv1.ListRecordsResponse, error) {
	req := &ownerv1.ListRecordsRequest{}
	if after != "" {
		req.After = &after
	}
	if server != "" {
		req.Server = &server
	}
	return call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListRecords, req)
}

// ListRequests returns a page of the pending requests of tenant, newest first and at most [ownerv1.MaxPage], where after is
// the cursor of the previous page, nil for the first. Their state means nothing: the caller decides on what it verifies in
// each agent's request, read through [ownerv1.OwnerServiceListRequestsResponse.AccessRequests].
func ListRequests(ctx context.Context, s *svc.Service, tenant string, sign Signer, after *string) (*ownerv1.OwnerServiceListRequestsResponse, error) {
	return listRequests(ctx, s, tenant, sign, nil, after)
}

// ListApprovedRequests is [ListRequests] for the requests that the service holds as approved. The state is the service's
// word like the rest, and the caller checks the certificate's signature itself.
func ListApprovedRequests(ctx context.Context, s *svc.Service, tenant string, sign Signer, after *string) (*ownerv1.OwnerServiceListRequestsResponse, error) {
	state := ownerv1.RequestState_REQUEST_STATE_APPROVED
	return listRequests(ctx, s, tenant, sign, &state, after)
}

// listRequests is the 1 place that builds a ListRequests call: a nil state is the service's default listing, and the page is
// always [ownerv1.MaxPage].
func listRequests(ctx context.Context, s *svc.Service, tenant string, sign Signer, state *ownerv1.RequestState, after *string) (*ownerv1.OwnerServiceListRequestsResponse, error) {
	return call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListRequests,
		&ownerv1.OwnerServiceListRequestsRequest{State: state, After: after, Limit: ownerv1.MaxPage})
}

// ListActivity returns the first page of the activity log of tenant, of the kinds given, newest first and at most
// [ownerv1.MaxLimit] events. The events are the service's word, which no signature backs.
func ListActivity(ctx context.Context, s *svc.Service, tenant string, sign Signer, kinds ...ownerv1.ActivityKind) (*ownerv1.ListActivityResponse, error) {
	return call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.ListActivity,
		&ownerv1.ListActivityRequest{Kinds: kinds, Limit: ownerv1.MaxLimit})
}

// GetRequest returns the request id of tenant, and ok false when the service stores none or stores an owner change under
// id. The request is the service's word, and a service that does not implement the procedure gives an error for which
// [Unimplemented] holds.
func GetRequest(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string) (req *ownerv1.AccessRequest, ok bool, err error) {
	listed, err := getListed(ctx, s, tenant, sign, id)
	access := listed.GetAccess()
	return access, access != nil, err
}

// GetOwnerChange is [GetRequest] for an owner change, with ok false when the service stores none or stores an agent's
// request under id. The change is the service's word, its state included, and a caller builds nothing from it but what it
// holds to a verified head.
func GetOwnerChange(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string) (change *ownerv1.OwnerChange, ok bool, err error) {
	listed, err := getListed(ctx, s, tenant, sign, id)
	change = listed.GetOwnerChange()
	return change, change != nil, err
}

// getListed is the request id of tenant of either kind, and nil with no error when the service stores none.
func getListed(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string) (*ownerv1.ListedRequest, error) {
	resp, err := call(ctx, s, tenant, readauth.Header, sign, ownerv1connect.OwnerServiceClient.GetRequest, &ownerv1.OwnerServiceGetRequestRequest{Id: id})
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return nil, nil
	case err != nil:
		return nil, err
	}
	return resp.GetRequest(), nil
}

func ApproveRequest(ctx context.Context, s *svc.Service, tenant string, sign Signer, id string, cert []byte) (*ownerv1.ApproveRequestResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.ApproveRequest, &ownerv1.ApproveRequestRequest{Id: id, Cert: cert})
}

// DenyRequest sends req as the denial of a pending request. A denial carries no document, so the token is all that
// authorises it.
func DenyRequest(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.DenyRequestRequest) (*ownerv1.DenyRequestResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.DenyRequest, req)
}

// RegisterNotifications registers this device for request notifications, under a call token that only a read key of the
// stored head may make.
func RegisterNotifications(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.RegisterNotificationsRequest) (*ownerv1.RegisterNotificationsResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.RegisterNotifications, req)
}

func UnregisterNotifications(ctx context.Context, s *svc.Service, tenant string, sign Signer, req *ownerv1.UnregisterNotificationsRequest) (*ownerv1.UnregisterNotificationsResponse, error) {
	return call(ctx, s, tenant, readauth.CallHeader, sign, ownerv1connect.OwnerServiceClient.UnregisterNotifications, req)
}

func call[Q, R any](ctx context.Context, s *svc.Service, tenant, header string, sign Signer,
	method func(ownerv1connect.OwnerServiceClient, context.Context, *Q) (*R, error), req *Q) (*R, error) {
	return callOn(ctx, s, tenant, header, sign, ownerv1connect.NewOwnerServiceClient, method, req)
}

// callOn is the 1 path of every service's call: sign gets the bytes of req as they go on the wire, and the call is held to
// [readauth.Life] so it ends before its token can expire. An OwnerService error whose body is a `permission_denied` that
// names `Removed` is [Removed] and an `unauthenticated` one is [NotKnown]. One whose code the client filled in from the HTTP
// status is neither, nor is another service's answer.
func callOn[C, Q, R any](ctx context.Context, s *svc.Service, tenant, header string, sign Signer,
	newClient func(*connect.Client) C, method func(C, context.Context, *Q) (*R, error), req *Q) (*R, error) {
	cc, tc, err := newConnectClient(s, tenant, header, sign, dial.OneRequest())
	if err != nil {
		return nil, err
	}
	return send(ctx, cc, tc, newClient, method, req)
}

// send holds the call to [readauth.Life] and passes its error through [quoteRemote]. Its client is made with
// [dial.OneRequest], so the call's connection closes when the call ends (TestACallLeavesNoConnectionOpen).
func send[C, Q, R any](ctx context.Context, cc *connect.Client, tc *tokenClient, newClient func(*connect.Client) C,
	method func(C, context.Context, *Q) (*R, error), req *Q) (*R, error) {
	ctx, cancel := context.WithTimeout(ctx, readauth.Life)
	defer cancel()
	resp, err := method(newClient(cc), ctx, req)
	switch {
	case capRefused(err):
		return resp, capRefusal{quoteRemote(err)}
	case tc.witness.removed.Load() && connect.CodeOf(err) == connect.CodePermissionDenied:
		return resp, removal{quoteRemote(err)}
	case tc.witness.unauthenticated.Load() && connect.CodeOf(err) == connect.CodeUnauthenticated:
		return resp, notKnown{quoteRemote(err)}
	}
	return resp, quoteRemote(err)
}

// NewClient is the Connect client of the service s for tenant, which holds every request and response to the schema's caps and signs the exact bytes of each body,
// with the token in header beside [TenantHeader]. It sends only to s's origin, neither logs nor keeps a token, and wraps [readauth.ErrAudience] for a tenant that
// is not a lower-case UUID.
func NewClient(s *svc.Service, tenant, header string, sign Signer) (*connect.Client, error) {
	cc, _, err := newConnectClient(s, tenant, header, sign)
	return cc, err
}

func newConnectClient(s *svc.Service, tenant, header string, sign Signer, opts ...dial.Option) (*connect.Client, *tokenClient, error) {
	// A nil sign marks a tokenless call, which only [callTokenless] makes, so a call that must carry a token is refused
	// here rather than sent without one.
	if sign == nil {
		return nil, nil, errors.New("coordinator: a call with no way to sign its token")
	}
	aud, err := readauth.Audience(tenant, s)
	if err != nil {
		return nil, nil, fmt.Errorf("coordinator: %w", err)
	}
	hc, err := dial.Client(s, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("coordinator: %w", err)
	}
	tc := &tokenClient{next: hc, tenant: tenant, aud: aud, header: header, sign: sign}
	return wire.NewClient(tc, s.URL()), tc, nil
}

// maxRemoteMessage is how many bytes of an error's message reach the terminal. The 32 of canon.Quote would cut most
// reasons that the owner needs, and without a clip the service chooses the length.
const maxRemoteMessage = 256

// quoteRemote is the 1 owner of what an error from the service puts on the terminal: the code, and the message Go-quoted and
// clipped to [maxRemoteMessage] bytes. It rebuilds every [connect.Error], because one made from a non-200 status line carries
// the service's text unmarked, and keeps its code and whether [wire.Verdict] reads it as the service's.
func quoteRemote(err error) error {
	var e *connect.Error
	if !errors.As(err, &e) {
		return err
	}
	quoted := connect.NewError(e.Code(), "")
	if msg := e.Message(); msg != "" {
		quoted = connect.NewError(e.Code(), canon.QuoteUpTo([]byte(msg), maxRemoteMessage))
	}
	if _, said := wire.Verdict(e); said {
		quoted = quoted.WithRemote()
	}
	return quoted
}

// PublishPolicyCap is the largest request that PublishPolicy takes, in bytes of its JSON encoding.
func PublishPolicyCap() (int, error) {
	return requestCap(ownerv1connect.OwnerServicePublishPolicyProcedure)
}

// BadAnswer reports whether err is this client's refusal of an answer that breaks the schema's caps. The same call gets the
// same error, so a caller that polls stops on it; any other error, such as one made of a proxy's 400, is no such refusal and
// may pass.
func BadAnswer(err error) bool {
	_, ok := errors.AsType[capRefusal](err)
	return ok
}

// capRefusalPrefix starts the message of the interceptor's refusal of an answer, the 1 refusal that [BadAnswer] reports.
// pkg/proto/wire has no sentinel for it, so its message is what tells it apart.
const capRefusalPrefix = "wire: invalid response: "

// capRefused reports whether err is the interceptor's refusal of an answer: an internal error that this client made and no
// service sent, whose message starts with [capRefusalPrefix].
func capRefused(err error) bool {
	var e *connect.Error
	return errors.As(err, &e) && e.Code() == connect.CodeInternal && !e.IsRemote() && strings.HasPrefix(e.Message(), capRefusalPrefix)
}

// capRefusal marks the error of a call whose answer the interceptor refused, so that [BadAnswer] reads it after
// [quoteRemote] has rebuilt it.
type capRefusal struct{ error }

func (e capRefusal) Unwrap() error { return e.error }

func Unauthenticated(err error) bool { return connect.CodeOf(err) == connect.CodeUnauthenticated }

func NotFound(err error) bool { return connect.CodeOf(err) == connect.CodeNotFound }

func Unimplemented(err error) bool { return connect.CodeOf(err) == connect.CodeUnimplemented }

// RefusedToken is err, the service's refusal of the call token that signs what, with what the owner can do about it. kept
// says what stays on this device and how to send it again.
func RefusedToken(what, kept string, err error) error { return refusedToken("call", what, kept, err) }

// RefusedReadToken is [RefusedToken] for a read token, so that the line names the token that the service refused.
func RefusedReadToken(what, kept string, err error) error {
	return refusedToken("read", what, kept, err)
}

func refusedToken(kind, what, kept string, err error) error {
	return fmt.Errorf("the coordination service refused the %s token that signs %s. Check that this device's clock is right and that this device's account token is the one from your account's page. %s: %w", kind, what, kept, err)
}

// tokenClient signs each request it sends. The unary JSON protocol sends the marshalled message as the whole body,
// uncompressed, so the body is the message that the token must cover.
type tokenClient struct {
	next   *http.Client
	tenant string
	aud    string
	header string
	sign   Signer // nil for a call that carries no token and names no tenant ([callTokenless])
	handle string

	// witness reads each OwnerService error answer's body for [callOn], which the Connect client's own error can't tell from a
	// code that it filled in from the HTTP status. Another service's answers are left unread.
	witness errorWitness
}

func (c *tokenClient) Do(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("coordinator: %w", err)
	}
	req = req.Clone(req.Context())
	switch {
	case c.handle != "":
		req.Header.Set(HandleHeader, c.handle)
	case c.sign != nil:
		token, err := c.sign(c.aud, req.URL.Path, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set(c.header, token)
		req.Header.Set(TenantHeader, c.tenant)
	}
	req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	resp, err := c.next.Do(req) //nolint:gosec // G704: next is dial.Client's, which sends to the pinned service only and refuses any other origin
	if err == nil && strings.Contains(req.URL.Path, "/"+ownerv1connect.OwnerServiceName+"/") {
		c.witness.watch(resp)
	}
	return resp, err
}
