// Package agentdir owns the agent directory, the only place that the agent set of `tlmaccess` keeps credentials. A directory that is
// a link, belongs to another user, or lets the group or others in is refused before anything in it is read.
package agentdir

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const (
	RecordFile    = "agent.json"
	SealedKeyFile = "agent-key.sealed"
	// SealedCAKeyFile holds the agent CA key of an agent whose owner runs no service ([EnsureCA]).
	SealedCAKeyFile = "agent-ca.sealed"

	recordVersion = 1
	maxRecord     = 64 << 10
)

// ErrNotSetUp is an agent directory that holds no agent key, which a command that only uses the key can't make.
var ErrNotSetUp = errors.New("agentdir: this agent directory has no agent key yet. Run tlmaccess init agent")

// Record is agent.json. Its field set is closed, so that [Load] refuses a file with any other field.
type Record struct {
	Anchor *Anchor `json:"anchor,omitempty"`
	// CAKey is the public half of the agent CA key in [SealedCAKeyFile], set once that file holds it.
	CAKey    string   `json:"ca_key,omitempty"`
	InviteID string   `json:"invite_id,omitempty"`
	Key      string   `json:"key,omitempty"`
	KeyStore string   `json:"key_store,omitempty"`
	Name     string   `json:"name,omitempty"`
	Service  *Service `json:"service,omitempty"`
	Tenant   string   `json:"tenant,omitempty"`
	Version  int      `json:"version"`
}

// Joined reports whether the record holds a join that stood. It says nothing of whether the owner approved, which only [Self] on a
// verified head does.
func (r Record) Joined() bool { return r.InviteID != "" }

// ErrAgentNotSetUp is a record that lacks what a command that talks to the coordination service needs. Its text is the
// whole message, so a command returns it as it is.
var ErrAgentNotSetUp = errors.New("this machine's agent isn't set up yet. Run tlmaccess init agent")

// SetUp reports whether the record holds what `request` and `wait` need: the agent's name, and the tenant and service of its
// join. It is the 1 answer to that question, so no 2 commands disagree.
func (r Record) SetUp() bool { return r.Name != "" && r.Tenant != "" && r.Service != nil }

// CoordinatorService is the coordination service that the record names, made as every account's is ([keys.Account.Service]),
// and [errNoService] for a record that names none.
func (r Record) CoordinatorService() (*svc.Service, error) {
	if r.Service == nil {
		return nil, errNoService
	}
	return keys.Account{Tenant: r.Tenant, URL: r.Service.URL, Pin: r.Service.Pin}.Service()
}

// Check refuses a record that no version of this package writes. The join's 4 fields come together, so that a record is never
// half a join that a later run would take for a whole one.
func (r Record) Check() error {
	if r.CAKey != "" {
		if _, err := names.KeyLine(r.CAKey); err != nil {
			return fmt.Errorf("its CA key: %w", err)
		}
	}
	if r.InviteID == "" && r.Tenant == "" && r.Service == nil && r.Anchor == nil {
		if r.Name != "" {
			return errors.New("it names an agent and holds no join")
		}
		return nil
	}
	// An agent of an account with no service is made by agent add on its owner's device, with no invite.
	local := r.Service != nil && r.Service.URL == svc.LocalURL
	switch {
	case r.InviteID == "" && !local || r.Tenant == "" || r.Service == nil || r.Anchor == nil:
		return errors.New("it holds part of a join")
	case r.InviteID != "" && !names.ValidHex16(r.InviteID):
		return errors.New("its invite is not an invite ID")
	case r.Name != "" && !policydoc.ValidAgentName(r.Name):
		return errors.New("its name is not an agent's name")
	}
	if err := checkAnchor(*r.Anchor); err != nil {
		return err
	}
	if _, err := keys.StoredAccount(r.Tenant, r.Service.URL, r.Service.Pin); err != nil {
		return fmt.Errorf("its account: %w", err)
	}
	return nil
}

// Anchor is the policy that the agent's follower starts from: the version and hash that the join token carried.
type Anchor struct {
	Hash    string `json:"hash"`
	Version uint64 `json:"version"`
}

// Service is the coordination service that the agent calls, as [keys.Account] spells it: the URL and the pin, a leaf pin or
// the CA pin that the join token carried.
type Service struct {
	Pin string `json:"pin"`
	URL string `json:"url"`
}

// Load reads agent.json in dir. A directory or a file that is not there is the empty record, and any other failure is an
// error, so that a record that can't be believed is never read as a directory with no setup.
func Load(dir string) (Record, error) {
	if _, err := checkDir(dir); err != nil {
		return Record{}, err
	}
	raw, err := localstate.ReadFile(filepath.Join(dir, RecordFile), maxRecord)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Record{}, nil
	case err != nil:
		return Record{}, fmt.Errorf("agentdir: %w", err)
	}
	var r Record
	if err := localstate.DecodeJSON(raw, &r); err != nil {
		return Record{}, fmt.Errorf("agentdir: %s is not a record this Tilism Access reads: %w", RecordFile, err)
	}
	if r.Version != recordVersion {
		return Record{}, fmt.Errorf("agentdir: %s has version %d, and this Tilism Access reads version %d. Upgrade Tilism Access if the file is newer", RecordFile, r.Version, recordVersion)
	}
	if err := r.Check(); err != nil {
		return Record{}, fmt.Errorf("agentdir: %s is not a record this Tilism Access reads: %w", RecordFile, err)
	}
	return r, nil
}

// Save writes r to agent.json in dir, atomically, and refuses a record that [Record.Check] refuses. The caller holds the
// agent lock.
func Save(dir string, r Record) error {
	if _, err := checkDir(dir); err != nil {
		return err
	}
	if err := r.Check(); err != nil {
		return fmt.Errorf("agentdir: %s would not be a record this Tilism Access reads: %w", RecordFile, err)
	}
	r.Version = recordVersion
	raw, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("agentdir: %w", err)
	}
	if len(raw) > maxRecord {
		return fmt.Errorf("agentdir: %s would be over %d bytes: %w", RecordFile, maxRecord, localstate.ErrTooLarge)
	}
	return localstate.WriteFile(filepath.Join(dir, RecordFile), append(raw, '\n'))
}

// checkDir says whether the agent directory dir exists, and refuses one that is not private to this user. It uses Lstat,
// so a link to a private directory is a refusal, before anything inside is opened.
func checkDir(dir string) (bool, error) {
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("agentdir: %w", err)
	}
	if why := localstate.PrivateDirFault(fi, os.Geteuid()); why != "" {
		return false, fmt.Errorf("agentdir: the agent directory %s %s. Fix it, or name another with --agent-dir", dir, why)
	}
	return true, nil
}

// Present reports whether dir holds an entry named [SealedKeyFile], whatever it is; whether the entry can be used is
// [Open]'s to say. An error is a place that can't be searched, which status reports as unknown.
func Present(dir string) (bool, error) {
	_, err := os.Lstat(filepath.Join(dir, SealedKeyFile))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, fmt.Errorf("agentdir: %w", err)
}

// Ensure opens the agent key of dir, or makes it when the directory has none. The writes go in an order that a crash resumes
// from: agent.json with the store, then the key file, then agent.json with the key. A directory that has a key never gets a
// second one, so a key file and record that disagree are refused and nothing is replaced.
func Ensure(ctx context.Context, a keys.Admin, dir string) (*keys.AgentKey, error) {
	return open(ctx, a, dir, true)
}

// Open opens the agent key of dir and never makes one: a directory with no key is [ErrNotSetUp]. The caller holds the
// agent lock, because Open finishes the record that a crash left.
func Open(ctx context.Context, a keys.Admin, dir string) (*keys.AgentKey, error) {
	return open(ctx, a, dir, false)
}

func open(ctx context.Context, a keys.Admin, dir string, create bool) (*keys.AgentKey, error) {
	rec, err := Load(dir)
	if err != nil {
		return nil, err
	}
	var recorded ssh.PublicKey
	if rec.Key != "" {
		if recorded, err = names.KeyLine(rec.Key); err != nil {
			return nil, fmt.Errorf("agentdir: the key that %s records: %w", RecordFile, err)
		}
	}
	have, err := Present(dir)
	if err != nil {
		return nil, err
	}
	if err := checkRecord(rec, have, create); err != nil {
		return nil, err
	}
	store, err := a.AgentKeyStore(ctx, rec.KeyStore)
	if err != nil {
		return nil, err
	}
	if rec.KeyStore == "" {
		rec.KeyStore = store.Name()
		if err := Save(dir, rec); err != nil {
			return nil, err
		}
	}
	key, err := a.OpenAgentKey(ctx, filepath.Join(dir, SealedKeyFile), store, create)
	if err != nil {
		return nil, err
	}
	switch {
	case recorded == nil:
		rec.Key = keyLine(key.PublicKey())
		if err := Save(dir, rec); err != nil {
			return nil, err
		}
	case !bytes.Equal(recorded.Marshal(), key.PublicKey().Marshal()):
		return nil, fmt.Errorf("agentdir: %s holds %s, not the key that %s records, %s. Nothing was replaced",
			SealedKeyFile, ssh.FingerprintSHA256(key.PublicKey()), RecordFile, ssh.FingerprintSHA256(recorded))
	}
	return key, nil
}

// checkRecord refuses the states of rec and of the key file that no crash of [Ensure] leaves, and the states that a command
// that makes nothing can't use, before any store is asked.
func checkRecord(rec Record, have, create bool) error {
	switch {
	case rec.Key != "" && rec.KeyStore == "":
		return fmt.Errorf("agentdir: %s records a key and no store that sealed it, so it is not a record that this Tilism Access wrote", RecordFile)
	case rec.KeyStore == "" && have:
		return fmt.Errorf("agentdir: %s is there and %s records no store that sealed it. Restore %s, or move the key away to make a new agent key", SealedKeyFile, RecordFile, RecordFile)
	case rec.Key != "" && !have:
		return fmt.Errorf("agentdir: %s records a key and %s is gone. A second key is never made for a directory that had one. Restore the file, or move this directory away and set the agent up again", RecordFile, SealedKeyFile)
	case !have && !create:
		return ErrNotSetUp
	}
	return nil
}

func keyLine(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}
