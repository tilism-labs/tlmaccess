package keys

import (
	"crypto/rand"
	"fmt"

	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// Local reports whether the account of s runs with no service, so that this device answers its own calls.
func (s State) Local() bool { return s.Tenant != "" && s.CoordinatorURL == svc.LocalURL }

// LocalAccount is the account of tenant with no service. It and [StoredAccount] are the only ways to one, since every
// parse of a URL refuses [svc.LocalURL]; init owner --local and a local backup are its callers.
func LocalAccount(tenant string) Account {
	return Account{Tenant: tenant, URL: svc.LocalURL, Pin: svc.LocalPin}
}

// StoredAccount is the account that this device's own owner state or agent.json records: [LocalAccount] for one with no
// service, and [AccountOf] for any other.
func StoredAccount(tenant, url, pin string) (Account, error) {
	if url == svc.LocalURL && pin == svc.LocalPin {
		return LocalAccount(tenant), nil
	}
	return AccountOf(tenant, url, pin)
}

// recordLocalAccount records a new account on no service: a fresh tenant ID, which names it in every document, and the
// reserved local service. It sets NewAccount as an account token does, so that the first publish signs version 1.
func recordLocalAccount(dir string) error {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80 // a version 4 UUID, which is what a tenant ID is
	tenant := fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	return saveAccount(dir, LocalAccount(tenant), func(s *State) error {
		s.NewAccount = true
		return nil
	})
}
