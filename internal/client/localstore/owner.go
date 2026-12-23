package localstore

import (
	"bytes"
	"context"
	"encoding/hex"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/kept"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

// owner_ answers the owner's calls. A call that the store does not answer is unimplemented, as on a service that lacks it.
type owner_ struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	s *Store
}

var _ ownerv1connect.OwnerServiceHandler = owner_{}

const (
	stored    = ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED
	duplicate = ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE
	refused   = ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED
)

func notFound() error { return connect.NewError(connect.CodeNotFound, "") }

func refusal(r ownerv1.Refusal) *ownerv1.Refusal { return &r }

func (o owner_) PublishPolicy(ctx context.Context, req *ownerv1.PublishPolicyRequest) (*ownerv1.PublishPolicyResponse, error) {
	draft, err := policydoc.ParseDraft(req.GetPolicy().GetObject())
	if err != nil {
		return &ownerv1.PublishPolicyResponse{Verdict: refused, Refusal: refusal(ownerv1.Refusal_REFUSAL_INVALID), KeylistRefused: true}, nil //nolint:nilerr // a request that does not decode is the verdict REFUSAL_INVALID, as the service answers it, not a failed call
	}
	doc := draft.DraftDoc()
	version, resp := doc.Version, &ownerv1.PublishPolicyResponse{}
	err = o.s.with(ctx, func(d *data) (bool, error) {
		resp.Version = &version
		if held, ok := d.Policies[version]; ok {
			resp.Verdict = duplicate
			if !bytes.Equal(decode[commonv1.Entry](held).GetObject(), req.GetPolicy().GetObject()) {
				resp.Verdict, resp.Refusal, resp.Version, resp.KeylistRefused = refused, refusal(ownerv1.Refusal_REFUSAL_CHAIN), nil, true
			}
			return false, nil
		}
		if d.Policies == nil {
			d.Policies, d.KeyLists = map[uint64][]byte{}, map[string][]byte{}
		}
		d.Policies[version] = encode(req.GetPolicy())
		// A key list is kept once for each key that signed it, as the service keeps it, so that each device finds its own.
		list := req.GetKeylist()
		for _, sig := range list.GetSigs() {
			if pub, err := sshsig.Signer(sig); err == nil {
				d.KeyLists[keyListID(pub)] = encode(&commonv1.Entry{Object: list.GetObject(), Sigs: [][]byte{sig}})
			}
		}
		dropRemovedKeyLists(d.KeyLists, doc)
		resp.Verdict = stored
		return true, nil
	})
	return resp, err
}

func (o owner_) GetPolicy(ctx context.Context, req *ownerv1.GetPolicyRequest) (*ownerv1.GetPolicyResponse, error) {
	e, err := o.s.policy(ctx, req.Version, "")
	if err != nil || e == nil {
		return nil, notFoundOr(err)
	}
	return &ownerv1.GetPolicyResponse{Policy: e}, nil
}

func notFoundOr(err error) error {
	if err != nil {
		return err
	}
	return notFound()
}

// policy is the entry of version, the head when version is nil, and nil when there is none or the head's hash is ifNot.
func (s *Store) policy(ctx context.Context, version *uint64, ifNot string) (*commonv1.Entry, error) {
	var e *commonv1.Entry
	err := s.with(ctx, func(d *data) (bool, error) {
		v := version
		if v == nil {
			if len(d.Policies) == 0 {
				return false, nil
			}
			top := slices.Max(slices.Collect(maps.Keys(d.Policies)))
			v = &top
		}
		if raw, ok := d.Policies[*v]; ok {
			e = decode[commonv1.Entry](raw)
		}
		if e != nil && ifNot != "" && policydoc.Hash(e.GetObject()) == ifNot {
			e = &commonv1.Entry{}
		}
		return false, nil
	})
	return e, err
}

// keyListID is the key under which the store keeps the key list that pub signed: the hex of its [sshsig.SecretID], since the
// ID itself is binary and JSON would replace its bytes that are not UTF-8, so that 2 keys could share 1 entry.
func keyListID(pub ssh.PublicKey) string { return hex.EncodeToString([]byte(sshsig.SecretID(pub))) }

// dropRemovedKeyLists removes the key list of each key that doc no longer holds as an admin key. Only admin keys sign a key
// list, at most 16 of them, and ListKeyLists answers with at most 16 lists, which the client refuses past.
func dropRemovedKeyLists(lists map[string][]byte, doc policydoc.Doc) {
	held := map[string]bool{}
	for _, k := range doc.AdminKeys.All() {
		if pub, err := names.KeyLine(k.Key); err == nil {
			held[keyListID(pub)] = true
		}
	}
	maps.DeleteFunc(lists, func(id string, _ []byte) bool { return !held[id] })
}

func (o owner_) ListKeyLists(ctx context.Context, _ *ownerv1.ListKeyListsRequest) (*ownerv1.ListKeyListsResponse, error) {
	resp := &ownerv1.ListKeyListsResponse{}
	err := o.s.with(ctx, func(d *data) (bool, error) {
		for _, id := range slices.Sorted(maps.Keys(d.KeyLists)) {
			resp.Keylists = append(resp.Keylists, decode[commonv1.Entry](d.KeyLists[id]))
		}
		return false, nil
	})
	return resp, err
}

// PublishGrants holds a document to its server's chain: a held one is a duplicate, and one whose previous is not held, or
// that names one while there is no chain, is refused with Chain. A document after an earlier one than the head drops those
// after it, as a revert does.
func (o owner_) PublishGrants(ctx context.Context, req *ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
	object := req.GetGrants().GetObject()
	draft, err := bundle.ParseDraft(bundle.KindGrants, object)
	g, ok := draft.DraftGrants()
	if err != nil || !ok {
		return &ownerv1.PublishGrantsResponse{Verdict: refused, Refusal: refusal(ownerv1.Refusal_REFUSAL_INVALID)}, nil //nolint:nilerr // a request that does not decode is the verdict REFUSAL_INVALID, as the service answers it, not a failed call
	}
	hash, resp := bundle.RecordID(object), &ownerv1.PublishGrantsResponse{}
	err = o.s.with(ctx, func(d *data) (bool, error) {
		chain := d.Grants[g.Server]
		at := slices.IndexFunc(chain, func(b []byte) bool { return bundle.RecordID(decode[commonv1.Entry](b).GetObject()) == g.Previous })
		switch {
		case slices.ContainsFunc(chain, func(b []byte) bool { return bytes.Equal(decode[commonv1.Entry](b).GetObject(), object) }):
			resp.Verdict, resp.Hash = duplicate, &hash
			return false, nil
		case len(chain) > 0 && at < 0, len(chain) == 0 && g.Previous != "":
			resp.Verdict, resp.Refusal = refused, refusal(ownerv1.Refusal_REFUSAL_CHAIN)
			return false, nil
		}
		if d.Grants == nil {
			d.Grants = map[string][][]byte{}
		}
		d.Grants[g.Server] = append(chain[:at+1], encode(req.GetGrants()))
		resp.Verdict, resp.Hash = stored, &hash
		return true, nil
	})
	return resp, err
}

func (o owner_) GetGrants(ctx context.Context, req *ownerv1.GetGrantsRequest) (*ownerv1.GetGrantsResponse, error) {
	var e *commonv1.Entry
	err := o.s.with(ctx, func(d *data) (bool, error) {
		chain := d.Grants[req.GetServer()]
		for _, b := range chain {
			if req.Hash == nil || bundle.RecordID(decode[commonv1.Entry](b).GetObject()) == req.GetHash() {
				e = decode[commonv1.Entry](b)
			}
		}
		if e != nil && req.IfNot != nil && bundle.RecordID(e.GetObject()) == req.GetIfNot() {
			e = &commonv1.Entry{}
		}
		return false, nil
	})
	if err != nil || e == nil {
		return nil, notFoundOr(err)
	}
	return &ownerv1.GetGrantsResponse{Grants: e}, nil
}

func (o owner_) PutHostKey(ctx context.Context, req *ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) {
	doc, err := hostreport.DecodeKeyDoc(req.GetKeyDoc().GetPayload())
	if err != nil {
		return &ownerv1.PutHostKeyResponse{Verdict: refused, Refusal: refusal(ownerv1.Refusal_REFUSAL_INVALID)}, nil //nolint:nilerr // a request that does not decode is the verdict REFUSAL_INVALID, as the service answers it, not a failed call
	}
	return &ownerv1.PutHostKeyResponse{Verdict: stored}, o.s.with(ctx, func(d *data) (bool, error) {
		if d.HostKeys == nil {
			d.HostKeys = map[string][]byte{}
		}
		d.HostKeys[doc.Host] = encode(req.GetKeyDoc())
		return true, nil
	})
}

func (o owner_) GetHostKey(ctx context.Context, req *ownerv1.GetHostKeyRequest) (*ownerv1.GetHostKeyResponse, error) {
	doc, err := o.s.signed(ctx, func(d *data) []byte { return d.HostKeys[req.GetHost()] })
	if err != nil || doc == nil {
		return nil, notFoundOr(err)
	}
	return &ownerv1.GetHostKeyResponse{KeyDoc: doc}, nil
}

// GetHostReport answers the last report that a push read from the host ([Store.KeepReport]); no host reports here itself.
func (o owner_) GetHostReport(ctx context.Context, req *ownerv1.GetHostReportRequest) (*ownerv1.GetHostReportResponse, error) {
	report, err := o.s.signed(ctx, func(d *data) []byte { return d.Reports[req.GetHost()] })
	if err != nil || report == nil {
		return nil, notFoundOr(err)
	}
	return &ownerv1.GetHostReportResponse{Report: report, ReceivedAt: uint64(o.s.now().UnixMilli())}, nil
}

func (s *Store) signed(ctx context.Context, pick func(d *data) []byte) (*commonv1.Signed, error) {
	var out *commonv1.Signed
	err := s.with(ctx, func(d *data) (bool, error) {
		if raw := pick(d); raw != nil {
			out = decode[commonv1.Signed](raw)
		}
		return false, nil
	})
	return out, err
}

// KeepReport keeps the signed report that a push read from host, which status and host add then read as the service's.
func KeepReport(ctx context.Context, owner, host string, report *commonv1.Signed) error {
	s := &Store{dir: filepath.Join(owner, Dir)}
	return s.with(ctx, func(d *data) (bool, error) {
		if d.Reports == nil {
			d.Reports = map[string][]byte{}
		}
		d.Reports[host] = encode(report)
		return true, nil
	})
}

func (o owner_) PostRecords(ctx context.Context, req *ownerv1.OwnerServicePostRecordsRequest) (*ownerv1.OwnerServicePostRecordsResponse, error) {
	resp := &ownerv1.OwnerServicePostRecordsResponse{}
	err := o.s.with(ctx, func(d *data) (bool, error) {
		for _, e := range req.GetEntries() {
			held := slices.ContainsFunc(d.Records, func(b []byte) bool {
				return bytes.Equal(decode[commonv1.Entry](b).GetObject(), e.GetObject())
			})
			verdict := duplicate
			if !held {
				d.Records, verdict = append(d.Records, encode(e)), stored
			}
			resp.Results = append(resp.Results, &ownerv1.RecordResult{Verdict: verdict})
		}
		return len(req.GetEntries()) > 0, nil
	})
	return resp, err
}

// ListRecords lists every record in ascending ID order in 1 page, or a server's records, those of its own scope and of the
// tenant's. The cursor is the ID that the page starts after.
func (o owner_) ListRecords(ctx context.Context, req *ownerv1.ListRecordsRequest) (*ownerv1.ListRecordsResponse, error) {
	resp := &ownerv1.ListRecordsResponse{}
	err := o.s.with(ctx, func(d *data) (bool, error) {
		resp.Entries, resp.Next = records(d, req.GetAfter(), req.Server)
		return false, nil
	})
	return resp, err
}

func (p Pages) GetRecords(ctx context.Context, after string) ([]*commonv1.Entry, error) {
	var out []*commonv1.Entry
	s := &Store{dir: filepath.Join(string(p), Dir)}
	err := s.with(ctx, func(d *data) (bool, error) {
		out, _ = records(d, after, nil)
		return false, nil
	})
	return out, err
}

// records is the page of records after the ID after, in ascending ID order, with the cursor of the next page or nil at the
// end. A page stops before the record that would take it past [commonv1.MaxRecordBatch] encoded bytes, which is what both
// readers refuse a page over.
func records(d *data, after string, server *string) ([]*commonv1.Entry, *string) {
	var all []*commonv1.Entry
	for _, b := range d.Records {
		e := decode[commonv1.Entry](b)
		if bundle.RecordID(e.GetObject()) > after && (server == nil || kept.ScopeHolds(scopeOf(e), *server)) {
			all = append(all, e)
		}
	}
	slices.SortFunc(all, func(a, b *commonv1.Entry) int {
		return strings.Compare(bundle.RecordID(a.GetObject()), bundle.RecordID(b.GetObject()))
	})
	size := 0
	for n, e := range all {
		if size += commonv1.EncodedLen(e); size > commonv1.MaxRecordBatch && n > 0 {
			next := bundle.RecordID(all[n-1].GetObject())
			return all[:n], &next
		}
	}
	return all, nil
}

// scopeOf is the scope that the record e states, read without verifying it, as the service reads it to file the record.
func scopeOf(e *commonv1.Entry) string {
	if len(e.GetSigs()) == 0 {
		return ""
	}
	ns, err := sshsig.Namespace(e.GetSigs()[0])
	if err != nil {
		return ""
	}
	k, err := bundle.KeptOf(bundle.Stored{ID: bundle.RecordID(e.GetObject()), Namespace: ns, Load: func() ([]byte, error) { return e.GetObject(), nil }})
	if err != nil {
		return ""
	}
	return k.Rev.Scope
}

// GetCoordinatorKeys has no keys to give: with no service there is no sync and no narrowing key.
func (owner_) GetCoordinatorKeys(context.Context, *ownerv1.GetCoordinatorKeysRequest) (*ownerv1.GetCoordinatorKeysResponse, error) {
	return &ownerv1.GetCoordinatorKeysResponse{}, nil
}

// ListRequests lists none, because no agent asks for a login that waits for approval here.
func (owner_) ListRequests(context.Context, *ownerv1.OwnerServiceListRequestsRequest) (*ownerv1.OwnerServiceListRequestsResponse, error) {
	return &ownerv1.OwnerServiceListRequestsResponse{}, nil
}
