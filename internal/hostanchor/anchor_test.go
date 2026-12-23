package hostanchor

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const (
	testTenant = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"
	testPin    = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func key(t *testing.T, name string) ssh.PublicKey {
	t.Helper()
	seed := sha256.Sum256([]byte("hostanchor test key " + name))
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func good(t *testing.T) Anchor {
	t.Helper()
	coord, err := svc.New("https://coordinator.example.com", testPin, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return Anchor{Tenant: testTenant, Server: "web1", AdminKeys: []ssh.PublicKey{key(t, "a"), key(t, "b")}, Threshold: 2,
		BreakGlass: []ssh.PublicKey{key(t, "c")}, RecoveryKeys: []ssh.PublicKey{key(t, "a")}, Version: 7, Coordinator: coord}
}

func rootAtLeast(t *testing.T, size int) (string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_900_000_000, 0)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: now,
		NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	for i := 0; ; i++ {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		root := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		if len(root) < size {
			tmpl.DNSNames = append(tmpl.DNSNames, fmt.Sprintf("name-%03d.coordinator.example.com", i))
			continue
		}
		pin := svc.CAPin(der).String()
		if _, err := svc.New("https://coordinator.example.com", pin, root, ""); err != nil || len(root) >= size+50 {
			t.Fatalf("the root is %d bytes and svc says %v; want one of %d to %d that svc takes", len(root), err, size, size+49)
		}
		return root, pin
	}
}

func withRoot(t *testing.T, size int) func(string) string {
	return func(s string) string {
		pem, pin := rootAtLeast(t, size)
		quoted, err := json.Marshal(pem)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Replace(s, `"coordinator_pin":"`+testPin+`"`, `"coordinator_ca":`+string(quoted)+`,"coordinator_pin":"`+pin+`"`, 1)
	}
}

func TestAnAnchorReadsBackAsItWasWritten(t *testing.T) {
	a := good(t)
	b, err := Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Tenant != a.Tenant || got.Server != a.Server || got.Threshold != 2 || got.Version != 7 || len(got.AdminKeys) != 2 ||
		got.Coordinator.URL() != a.Coordinator.URL() || got.Coordinator.Pin() != a.Coordinator.Pin() {
		t.Errorf("decoded %+v, want %+v", got, a)
	}
	if !slices.Equal(wireSet(got.BreakGlass), wireSet(a.BreakGlass)) || !slices.Equal(wireSet(got.RecoveryKeys), wireSet(a.RecoveryKeys)) {
		t.Errorf("decoded break-glass keys %d and recovery keys %d, want the %d and %d written", len(got.BreakGlass), len(got.RecoveryKeys), len(a.BreakGlass), len(a.RecoveryKeys))
	}
}

func TestAnAnchorWithNoCoordinatorReadsBackAndOneThatLostItsCoordinatorIsNotWritten(t *testing.T) {
	a := good(t)
	a.Coordinator, a.NoCoordinator = nil, true
	b, err := Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(b); err != nil || !got.NoCoordinator || got.Coordinator != nil {
		t.Errorf("Decode = %+v, %v; want no coordinator", got, err)
	}
	a.NoCoordinator = false
	if _, err := Encode(a); !errors.Is(err, ErrAnchor) {
		t.Errorf("Encode of an anchor with neither = %v, want ErrAnchor", err)
	}
}

func TestDecodeRefusesAnAnchorThatCannotEnrolAHost(t *testing.T) {
	encoded := func(t *testing.T) string {
		b, err := Encode(good(t))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, c := range []struct {
		name   string
		change func(s string) string
	}{
		{"another format version", func(s string) string { return strings.Replace(s, `"v":1`, `"v":2`, 1) }},
		{"a tenant that is not a UUID", func(s string) string { return strings.Replace(s, testTenant, "acme", 1) }},
		{"a threshold above the admin keys", func(s string) string { return strings.Replace(s, `"threshold":2`, `"threshold":3`, 1) }},
		{"an admin key that does not parse", func(s string) string {
			return strings.Replace(strings.Replace(s, "ssh-ed25519 AAAA", "ssh-ed25519 !AAA", 1), `"threshold":2`, `"threshold":1`, 1)
		}},
		{"an admin key line with a comment", func(s string) string {
			return strings.Replace(s, `"],"break_glass":`, ` laptop"],"break_glass":`, 1)
		}},
		{"a break-glass key that does not parse", func(s string) string {
			return strings.Replace(s, `"break_glass":["ssh-ed25519 AAAA`, `"break_glass":["ssh-ed25519 !AAA`, 1)
		}},
		{"a coordinator that is not https", func(s string) string {
			return strings.Replace(s, "https://coordinator.example.com", "http://coordinator.example.com", 1)
		}},
		{"a field that the format does not have", func(s string) string { return strings.Replace(s, `{`, `{"a":1,`, 1) }},
		{"no_coordinator beside a coordinator", func(s string) string {
			return strings.Replace(s, `"recovery_keys"`, `"no_coordinator":true,"recovery_keys"`, 1)
		}},
		{"no coordinator and no no_coordinator", func(s string) string {
			return strings.Replace(s, `"coordinator_pin":"`+testPin+`","coordinator_url":"https://coordinator.example.com",`, "", 1)
		}},
		{"a coordinator root over 8 KiB that its pin names", withRoot(t, MaxCA+1)},
		{"a coordinator root of 8,192 bytes or fewer that is over them as written", withRoot(t, MaxCA-100)},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw := c.change(encoded(t))
			if raw == encoded(t) {
				t.Fatal("the change changed nothing")
			}
			if _, err := Decode([]byte(raw)); !errors.Is(err, ErrAnchor) {
				t.Errorf("Decode = %v, want ErrAnchor", err)
			}
		})
	}
}
