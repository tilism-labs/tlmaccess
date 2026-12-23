// Package localstore answers the coordination service's calls for an account that runs with none ([svc.LocalURL]), from 1
// file in the owner state directory. It keeps what the owner's tool and its agents sent and hands it back; it judges nothing
// that a reader does not verify itself, as the clients hold every answer of a real service to their own checks.
package localstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/pkg/proto/agent/v1/agentv1connect"
	"github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tlmaccess/pkg/proto/wire"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
)

// Dir is the directory of the store under the owner state directory, and File its 1 file, which `state export` copies.
const (
	Dir      = "local"
	File     = "store.json"
	lockFile = "store.lock"
	maxBytes = 64 << 20
)

// Pages is the owner state directory whose store's revocation records the judge reads: ascending by ID after the cursor,
// all in 1 page, so the next page is empty.
type Pages string

// Store is the file of 1 owner state directory.
type Store struct {
	dir string
	now func() time.Time
}

// Handler serves OwnerService and AgentService from the store under owner, the owner state directory.
// It runs the wire's own request and response checks, so an answer is held to the caps that a service's would be.
// It refuses an owner state at a service, and over a local state it answers only a call whose token is for that state's
// tenant at [svc.LocalURL], so that an agent or a second owner directory of another account is never answered from this
// one's files. A state with no account yet is a recovery from a backup, whose store is in place before the state names the
// account, and there it answers any token, since the directory holds no other account's files.
func Handler(owner string) (http.Handler, error) {
	st, err := keys.Load(owner)
	if err != nil {
		return nil, err
	}
	var aud string
	switch {
	case st.Tenant == "":
	case !st.Local():
		return nil, ErrNotLocal
	default:
		local, err := st.Account().Service()
		if err != nil {
			return nil, err
		}
		if aud, err = readauth.Audience(st.Tenant, local); err != nil {
			return nil, err
		}
	}
	s := &Store{dir: filepath.Join(owner, Dir), now: time.Now}
	server := wire.NewServer()
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), owner_{s: s})
	agentv1connect.RegisterAgentServiceHandler(server.Connect(), agent_{s: s})
	h, err := wire.Handler(server)
	if err != nil {
		return nil, err
	}
	return withAudience(h, aud), nil
}

// ErrNotLocal is an owner state at a service, whose calls this device never answers from its own files.
var ErrNotLocal = errors.New("localstore: this device's owner state runs with Tilism Access's service, so its own files answer nothing")

// data is the whole store. Each entry is the protobuf encoding of what was sent, so the bytes handed back are the bytes
// that came in.
type data struct {
	Policies map[uint64][]byte   `json:"policies,omitempty"`
	KeyLists map[string][]byte   `json:"keylists,omitempty"`
	Grants   map[string][][]byte `json:"grants,omitempty"`
	HostKeys map[string][]byte   `json:"host_keys,omitempty"`
	Reports  map[string][]byte   `json:"reports,omitempty"`
	Records  [][]byte            `json:"records,omitempty"`
}

// with runs f over the store under its lock and writes it back when f reports a change. Nothing else opens the file.
func (s *Store) with(ctx context.Context, f func(d *data) (changed bool, err error)) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("localstore: %w", err)
	}
	lock, err := localstate.WaitLock(ctx, filepath.Join(s.dir, lockFile), 50*time.Millisecond)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	d, err := Read(filepath.Join(s.dir, File))
	if err != nil {
		return err
	}
	changed, err := f(&d)
	if err != nil || !changed {
		return err
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return fmt.Errorf("localstore: %w", err)
	}
	// A store that Read would refuse is never written, so the change is refused here instead.
	if len(raw) > maxBytes {
		return fmt.Errorf("localstore: the store would be %d bytes, over its cap of %d, so nothing was stored", len(raw), maxBytes)
	}
	return localstate.WriteFile(filepath.Join(s.dir, File), raw)
}

// Read is the store in the file at path, empty when there is none.
func Read(path string) (data, error) {
	raw, err := localstate.ReadFile(path, maxBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return data{}, nil
	case err != nil:
		return data{}, err
	}
	d, err := decodeData(raw)
	if err != nil {
		return data{}, fmt.Errorf("localstore: %s: %w", path, err)
	}
	return d, nil
}

func decodeData(raw []byte) (data, error) {
	var d data
	err := json.Unmarshal(raw, &d)
	return d, err
}

func encode(m proto.Message) []byte {
	b, _ := proto.Marshal(m) // a message that came off the wire always encodes
	return b
}

func decode[M any, P interface {
	*M
	proto.Message
}](b []byte) P {
	m := P(new(M))
	_ = proto.Unmarshal(b, m) // the store holds only what encode wrote
	return m
}
