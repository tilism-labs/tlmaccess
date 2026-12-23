package keys

import (
	"context"
	"crypto/rand"
	"os"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/secretstore"
	"github.com/tilism-labs/tlmaccess/pkg/names"
)

// AgentCAKey is the second key of an agent whose owner runs no service. The owner's policy names it as the only key of a
// cert delegation for that agent alone, so it signs the agent's own login certificates. It signs nothing else: the
// signer under it never leaves this package, and its one method signs a certificate.
type AgentCAKey struct {
	signer ssh.Signer
}

func agentCAKeyKind() sealedKind {
	return sealedKind{"agent CA key", plainAgentKeyAdvice, parseKeyOf(names.AgentKey), newEd25519Key}
}

// OpenAgentCAKey opens the sealed agent CA key file at path through store, and makes the file when create is set and it
// is missing. Its refusals are those of [Admin.OpenAgentKey].
func (a Admin) OpenAgentCAKey(ctx context.Context, path string, store secretstore.Store, create bool) (*AgentCAKey, error) {
	defer forgetKept(store)
	s, err := sealedKeySigner(ctx, path, agentCAKeyKind(), os.Geteuid(), store, create)
	if err != nil {
		return nil, err
	}
	return &AgentCAKey{signer: s}, nil
}

func (k *AgentCAKey) PublicKey() ssh.PublicKey { return k.signer.PublicKey() }

// SignCert signs c as its certificate authority. Whether c is a certificate that the policy allows is the caller's
// question, asked before it signs.
func (k *AgentCAKey) SignCert(c *ssh.Certificate) error { return c.SignCert(rand.Reader, k.signer) }
