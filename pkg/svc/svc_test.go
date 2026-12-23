package svc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/nonettest"
)

type issued struct {
	pem string
	der []byte
	key *ecdsa.PrivateKey
	crt *x509.Certificate
}

func newCert(t *testing.T, ca bool, usage x509.KeyUsage, parent *issued) *issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "cert.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: ca, KeyUsage: usage,
	}
	signer, signKey := tpl, key
	if parent != nil {
		signer, signKey = parent.crt, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issued{pemOf("CERTIFICATE", der), der, key, crt}
}

func pemOf(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

func certPEM(t *testing.T, ca bool) (string, []byte) {
	t.Helper()
	usage := x509.KeyUsage(0)
	if ca {
		usage = x509.KeyUsageCertSign
	}
	c := newCert(t, ca, usage, nil)
	return c.pem, c.der
}

func hex64(c byte) string { return strings.Repeat(string(c), 64) }

func TestParsePinAcceptsBothFormsAndRefusesOtherSpellings(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		ok       bool
	}{
		{"leaf form", "sha256:" + hex64('a'), true},
		{"CA form", "ca-sha256:" + hex64('0'), true},
		{"upper-case hex", "sha256:" + hex64('A'), false},
		{"63 characters", "sha256:" + hex64('a')[1:], false},
		{"another hash", "sha1:" + hex64('a'), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParsePin(tc.in)
			if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrPinSyntax)) {
				t.Fatalf("ParsePin(%q) = %v, want ok=%v with ErrPinSyntax on refusal", tc.in, err, tc.ok)
			}
			if tc.ok && p.String() != tc.in {
				t.Errorf("String() = %q, want %q", p, tc.in)
			}
		})
	}
}

func TestPinMatchesNamesTheCertificateAndItsKind(t *testing.T) {
	_, der := certPEM(t, true)
	_, other := certPEM(t, true)
	if !LeafPin(der).Matches(der) || !CAPin(der).Matches(der) {
		t.Error("a pin does not match the certificate it was made from")
	}
	if LeafPin(der).Matches(other) {
		t.Error("a pin matched another certificate")
	}
	if LeafPin(der) == CAPin(der) {
		t.Error("the leaf pin and CA pin of one certificate are the same pin")
	}
}

func TestNewCanonicalisesTheOriginAndRefusesAnythingElse(t *testing.T) {
	pin := "sha256:" + hex64('a')
	for _, tc := range []struct{ name, in, want, leak string }{
		{"default port dropped", "https://coord.example.com:443", "https://coord.example.com", ""},
		{"lone slash dropped", "https://coord.example.com/", "https://coord.example.com", ""},
		{"other port kept", "https://coord.example.com:8443", "https://coord.example.com:8443", ""},
		{"IPv6 literal", "https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443", ""},
		{"http", "http://coord.example.com", "", ""},
		{"userinfo", "https://user:hunter2@coord.example.com", "", "hunter2"},
		{"path", "https://coord.example.com/v1", "", ""},
		{"query", "https://coord.example.com?token=s3cret", "", "s3cret"},
		{"fragment", "https://coord.example.com#a", "", ""},
		{"upper-case host", "https://Coord.example.com", "", ""},
		{"trailing dot", "https://coord.example.com.", "", ""},
		{"address in another notation", "https://0300.0.0.1", "", ""},
		{"address in hexadecimal", "https://0x7f000001", "", ""},
		{"IPv4-mapped IPv6 literal", "https://[::ffff:192.0.2.1]", "", ""},
		{"host over 253 bytes", "https://" + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 62), "", ""},
		{"label over 63 bytes", "https://" + strings.Repeat("a", 64) + ".example.com", "", ""},
		{"label with a leading hyphen", "https://-a.example.com", "", ""},
		{"label with a trailing hyphen", "https://a-.example.com", "", ""},
		{"IPv6 zone", "https://[2001:db8::1%25eth0]", "", ""},
		{"port with a leading zero", "https://coord.example.com:0443", "", ""},
		{"port out of range", "https://coord.example.com:65536", "", ""},
		{"port 0", "https://coord.example.com:0", "", ""},
		{"IPv6 literal not in its canonical form", "https://[2001:db8:0::1]", "", ""},
		{"empty port", "https://coord.example.com:", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(tc.in, pin, "", "")
			if tc.want == "" {
				if !errors.Is(err, ErrURL) {
					t.Fatalf("New(%q) = %v, want ErrURL", tc.in, err)
				}
				if tc.leak != "" && strings.Contains(err.Error(), tc.leak) {
					t.Fatalf("the refusal repeats %q from the input: %v", tc.leak, err)
				}
				return
			}
			if err != nil || s.URL() != tc.want {
				t.Fatalf("New(%q) = %v, %v, want %q", tc.in, s, err, tc.want)
			}
		})
	}
}

// Every parse of a URL refuses local.invalid, so no token, flag, anchor or config can name an account with no service, and
// LocalService is the only way to that service.
func TestEveryParseRefusesLocalInvalidAndOnlyLocalServiceMakesIt(t *testing.T) {
	for _, in := range []string{LocalURL, LocalURL + ":443", LocalURL + "/"} {
		if _, err := New(in, LocalPin, "", ""); !errors.Is(err, ErrLocalFromOutside) {
			t.Errorf("New(%q) = %v, want ErrLocalFromOutside", in, err)
		}
		if _, err := FromToken(in, LocalPin); !errors.Is(err, ErrLocalFromOutside) {
			t.Errorf("FromToken(%q) = %v, want ErrLocalFromOutside", in, err)
		}
	}
	if s := LocalService(); !s.Local() || s.URL() != LocalURL || s.Pin().String() != LocalPin {
		t.Errorf("LocalService() = %s %s, want the local service", s.URL(), s.Pin())
	}
}

func TestNewChecksTheRootAgainstThePin(t *testing.T) {
	rootPEM, rootDER := certPEM(t, true)
	otherPEM, _ := certPEM(t, true)
	inter := newCert(t, true, x509.KeyUsageCertSign, newCert(t, true, x509.KeyUsageCertSign, nil))
	noSign := newCert(t, true, 0, nil)
	const u = "https://coord.example.com"
	for _, tc := range []struct {
		name, pin, root string
		want            error
	}{
		{"root named by the pin", CAPin(rootDER).String(), rootPEM, nil},
		{"CA pin without a root", CAPin(rootDER).String(), "", ErrNoCA},
		{"two certificates", CAPin(rootDER).String(), rootPEM + otherPEM, ErrRootInvalid},
		{"block that is not a certificate", CAPin(rootDER).String(), pemOf("PUBLIC KEY", rootDER), ErrRootInvalid},
		{"text that is not PEM", CAPin(rootDER).String(), "not a certificate", ErrRootInvalid},
		{"certificate block that does not parse", CAPin(rootDER).String(), pemOf("CERTIFICATE", []byte("junk")), ErrRootInvalid},
		{"CA with no key usage", CAPin(noSign.der).String(), noSign.pem, ErrRootInvalid},
		{"intermediate CA", CAPin(inter.der).String(), inter.pem, ErrRootInvalid},
		{"root another pin names", CAPin(rootDER).String(), otherPEM, ErrRootMismatch},
		{"root beside a leaf pin", LeafPin(rootDER).String(), rootPEM, ErrRootMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(u, tc.pin, tc.root, "")
			if !errors.Is(err, tc.want) {
				t.Fatalf("New = %v, want %v", err, tc.want)
			}
			if tc.want == nil && (s.Root() == nil || s.ServerName() != "coord.example.com") {
				t.Errorf("root %v, server name %q", s.Root(), s.ServerName())
			}
		})
	}
}

func TestFromTokenReadsALeafPinAsNewDoesAndACAPinWithNoRoot(t *testing.T) {
	_, der := certPEM(t, true)
	leafPin, caPin := LeafPin(der).String(), CAPin(der).String()
	for _, tc := range []struct {
		name, url, pin string
		want           error
		fromHandshake  bool
	}{
		{"leaf pin", "https://coord.example.com:8443", leafPin, nil, false},
		{"CA pin", "https://coord.example.com:8443", caPin, nil, true},
		{"URL that is not an origin", "https://coord.example.com/path", caPin, ErrURL, false},
		{"pin that is not a pin", "https://coord.example.com", "sha256:abc", ErrPinSyntax, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := FromToken(tc.url, tc.pin)
			if !errors.Is(err, tc.want) {
				t.Fatalf("FromToken = %v, want %v", err, tc.want)
			}
			if err != nil {
				return
			}
			if s.RootFromHandshake() != tc.fromHandshake || s.Root() != nil || s.ServerName() != "coord.example.com" {
				t.Errorf("RootFromHandshake %v, root %v, server name %q", s.RootFromHandshake(), s.Root(), s.ServerName())
			}
			if n, err := New(tc.url, tc.pin, "", ""); err == nil && (*n != *s) {
				t.Errorf("FromToken = %+v, New = %+v", *s, *n)
			}
		})
	}
}

func TestNewRefusesAServerNameThatIsNotAHostName(t *testing.T) {
	_, err := New("https://192.0.2.1", "sha256:"+hex64('a'), "", "Coord Example")
	if !errors.Is(err, ErrServerName) {
		t.Fatalf("New = %v, want ErrServerName", err)
	}
}

func selfSigned(t *testing.T, pub, priv any) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClientKeyTakesOnlyAHostSyncKey(t *testing.T) {
	_, p256DER := certPEM(t, true)
	p256, err := x509.ParseCertificate(p256DER)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]*x509.Certificate{"no certificate": nil, "a P-256 key": p256, "an ed25519 key": selfSigned(t, edPub, edPriv)} {
		if _, err := ClientKey(c); !errors.Is(err, ErrClientKey) {
			t.Errorf("ClientKey(%s) = %v, want ErrClientKey", name, err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ClientKey(selfSigned(t, &key.PublicKey, key)); err != nil || !got.Equal(&key.PublicKey) {
		t.Errorf("ClientKey(P-384 certificate) = %v, %v, want the certificate's key", got, err)
	}
}

func TestHasOriginIsTheServiceAndNothingElse(t *testing.T) {
	s, err := New("https://coord.example.com", "sha256:"+hex64('a'), "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		u    *url.URL
		want bool
	}{
		{"the origin with a path and its default port written out", &url.URL{Scheme: "https", Host: "coord.example.com:443", Path: "/x.Service/Y"}, true},
		{"cleartext", &url.URL{Scheme: "http", Host: "coord.example.com"}, false},
		{"another host", &url.URL{Scheme: "https", Host: "other.example.com"}, false},
		{"userinfo", &url.URL{Scheme: "https", Host: "coord.example.com", User: url.User("user")}, false},
		{"no URL", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.HasOrigin(tc.u); got != tc.want {
				t.Errorf("HasOrigin = %v, want %v", got, tc.want)
			}
		})
	}
}

// The package is imported by root-run tlmaccess-apply, whose dependency guard bans every network client package, so a
// pin and a service description must never need one.
func TestImportsNoNetworkClientPackage(t *testing.T) {
	nonettest.NoNetworkClientImports(t, "crypto/x509")
}
