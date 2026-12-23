package agentdir

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/pkg/names"
)

// EnsureCA opens the agent CA key of dir, which an agent whose owner runs no service signs its own certificates with, and
// makes it when agent.json records none. The caller holds the agent lock, and [Ensure] has recorded the store.
func EnsureCA(ctx context.Context, a keys.Admin, dir string) (*keys.AgentCAKey, error) {
	rec, err := Load(dir)
	if err != nil {
		return nil, err
	}
	key, err := openCA(ctx, a, dir, rec, rec.CAKey == "")
	if err != nil || rec.CAKey != "" {
		return key, err
	}
	rec.CAKey = keyLine(key.PublicKey())
	return key, Save(dir, rec)
}

// OpenCA opens the agent CA key that agent.json records, and never makes one: a record with none is [ErrNoCAKey].
func OpenCA(ctx context.Context, a keys.Admin, dir string) (*keys.AgentCAKey, error) {
	rec, err := Load(dir)
	if err != nil {
		return nil, err
	}
	if rec.CAKey == "" {
		return nil, ErrNoCAKey
	}
	return openCA(ctx, a, dir, rec, false)
}

// ErrNoCAKey is an agent directory whose agent has no CA key, which is every agent whose owner runs a service.
var ErrNoCAKey = errors.New("agentdir: this agent has no CA key")

func openCA(ctx context.Context, a keys.Admin, dir string, rec Record, create bool) (*keys.AgentCAKey, error) {
	if rec.KeyStore == "" {
		return nil, fmt.Errorf("agentdir: %s records no store, so the agent CA key has none to be sealed by", RecordFile)
	}
	store, err := a.AgentKeyStore(ctx, rec.KeyStore)
	if err != nil {
		return nil, err
	}
	key, err := a.OpenAgentCAKey(ctx, filepath.Join(dir, SealedCAKeyFile), store, create)
	if err != nil {
		return nil, err
	}
	if rec.CAKey == "" {
		return key, nil
	}
	recorded, err := names.KeyLine(rec.CAKey)
	if err != nil || !bytes.Equal(recorded.Marshal(), key.PublicKey().Marshal()) {
		return nil, fmt.Errorf("agentdir: %s holds %s, not the CA key that %s records. Remove the agent and add it again",
			SealedCAKeyFile, ssh.FingerprintSHA256(key.PublicKey()), RecordFile)
	}
	return key, nil
}
