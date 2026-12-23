package svc

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/pkg/names"
)

// Service is the client's description of one coordination service. Its fields are private so that a Service is
// either the zero value, which every consumer refuses, or one that [New] or [FromToken] checked.
type Service struct {
	url           string
	pin           Pin
	root          *x509.Certificate
	serverName    string
	handshakeRoot bool
}

// New checks and builds a Service. rootPEM must be empty for a "sha256:" pin, since a root beside a leaf pin would
// never be used and would hide a mistake, and serverName defaults to the URL's host.
func New(rawURL, pin, rootPEM, serverName string) (*Service, error) {
	s, err := originAndPin(rawURL, pin)
	if err != nil {
		return nil, err
	}
	p := s.pin
	if serverName != "" {
		if !validHost(serverName) {
			return nil, fmt.Errorf("%w: %q", ErrServerName, truncate(serverName))
		}
		s.serverName = serverName
	}
	switch {
	case p.IsCA():
		if rootPEM == "" {
			return nil, fmt.Errorf("%w: pin %s", ErrNoCA, p)
		}
		if s.root, err = parseRoot(p, rootPEM); err != nil {
			return nil, err
		}
	case rootPEM != "":
		return nil, fmt.Errorf("%w: a root certificate was given with the leaf pin %s", ErrRootMismatch, p)
	}
	return s, nil
}

// FromToken builds the Service that a pin without a root describes, and for a "ca-sha256:" pin the dialler verifies the
// root that the server sends at every handshake. It is for join tokens, account tokens, the pin of `tlmaccess-apply join`
// when no pending anchor carries the root, and recovery values, never for what a signed document or a host's sync.json
// carries, so a document that leaves its root out is refused.
func FromToken(rawURL, pin string) (*Service, error) {
	s, err := originAndPin(rawURL, pin)
	if err != nil {
		return nil, err
	}
	s.handshakeRoot = s.pin.IsCA()
	return s, nil
}

// originAndPin is the parse of every URL and pin that New and FromToken take, from a token, a flag, an anchor or a config,
// so it is the 1 place that refuses [LocalURL] ([ErrLocalFromOutside]). [LocalService] is the only way to that service.
func originAndPin(rawURL, pin string) (*Service, error) {
	canon, host, err := canonicalURL(rawURL)
	if err != nil {
		return nil, err
	}
	if canon == LocalURL {
		return nil, ErrLocalFromOutside
	}
	p, err := ParsePin(pin)
	if err != nil {
		return nil, err
	}
	return &Service{url: canon, pin: p, serverName: host}, nil
}

// URL is the canonical origin, such as "https://coordinator.example.com:8443". Two spellings of one address give one
// URL, so it can be compared and signed over as a string.
func (s *Service) URL() string { return s.url }

func (s *Service) Pin() Pin { return s.pin }

// Root is the root certificate a CA pin names, and nil for a leaf pin and for a CA pin from [FromToken], whose root
// the server sends. The caller must not modify it.
func (s *Service) Root() *x509.Certificate { return s.root }

// RootFromHandshake reports whether s has a CA pin and no root, because [FromToken] built it, so that the root is the
// certificate the server sends that hashes to the pin.
func (s *Service) RootFromHandshake() bool { return s.handshakeRoot }

func (s *Service) ServerName() string { return s.serverName }

// HasOrigin reports whether u names this service's origin: https, no userinfo, and a host and port that canonicalise to
// [Service.URL]'s. A written-out default port matches, and an upper-case host does not.
func (s *Service) HasOrigin(u *url.URL) bool {
	if u == nil || u.User != nil || u.Scheme != "https" {
		return false
	}
	canon, _, err := canonicalURL("https://" + u.Host)
	return err == nil && canon == s.url
}

// parseRoot reads exactly one PEM certificate that [CheckRoot] accepts for p.
func parseRoot(p Pin, rootPEM string) (*x509.Certificate, error) {
	blk, rest := pem.Decode([]byte(rootPEM))
	if blk == nil || blk.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("%w: want exactly one PEM certificate", ErrRootInvalid)
	}
	root, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRootInvalid, err)
	}
	if err := CheckRoot(p, root); err != nil {
		return nil, err
	}
	return root, nil
}

// CheckRoot accepts c as the root that p names: a self-signed certificate that may sign certificates and hashes to p.
// An intermediate is refused, since Go treats a pinned certificate as a trust anchor whatever its position. The
// failures are [ErrRootInvalid] and [ErrRootMismatch].
func CheckRoot(p Pin, c *x509.Certificate) error {
	// CheckSignatureFrom refuses an intermediate and a v3 certificate that is not a CA, but accepts a CA with no key
	// usage and a v1 or v2 certificate, so the certSign clause is what refuses those.
	if c.KeyUsage&x509.KeyUsageCertSign == 0 || c.CheckSignatureFrom(c) != nil {
		return fmt.Errorf("%w: not a self-signed CA that may sign certificates", ErrRootInvalid)
	}
	if !p.Matches(c.Raw) {
		return fmt.Errorf("%w: pin %s, root %s", ErrRootMismatch, p, CAPin(c.Raw))
	}
	return nil
}

// CanonicalURL is the one spelling of a service origin, for a field that names an origin with no pin, such as a policy's
// console_url. It refuses what [New] refuses of a URL, and its error never quotes the input.
func CanonicalURL(raw string) (string, error) {
	canon, _, err := canonicalURL(raw)
	return canon, err
}

// canonicalURL returns the one spelling of an origin and its host. A refusal says why and never quotes the input,
// because the input may hold a password in its userinfo or a token in its query, and the error reaches logs.
func canonicalURL(raw string) (canon, host string, err error) {
	bad := func(why string) (string, string, error) {
		return "", "", fmt.Errorf("%w: %s", ErrURL, why)
	}
	if strings.Contains(raw, "#") || strings.Contains(raw, "?") {
		return bad("a query or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return bad("unparseable")
	}
	switch {
	case !strings.HasPrefix(raw, "https://"):
		return bad("the scheme must be lower-case https")
	case strings.HasSuffix(u.Host, ":"):
		return bad("an empty port")
	case u.User != nil:
		return bad("userinfo")
	case u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "":
		return bad("a path")
	}
	host = u.Hostname()
	if !validHost(host) {
		return bad("the host must be a lower-case ASCII name or an IP literal")
	}
	canonHost := host
	if strings.Contains(host, ":") {
		canonHost = "[" + host + "]"
	}
	port := u.Port()
	if port == "" || port == "443" {
		return "https://" + canonHost, host, nil
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return bad("the port must be 1 to 65535 with no leading zeros")
	}
	return "https://" + canonHost + ":" + port, host, nil
}

// validHost accepts an IP literal as netip prints it, or a DNS name of lower-case letters, digits and hyphens. An
// IPv4-mapped IPv6 literal is refused so each address has 1 spelling, and a name whose last label is a
// [names.NumericLabel] is refused since a resolver may read it as an IPv4 address.
func validHost(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == "" && !a.Is4In6() && a.String() == h
	}
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := range len(l) {
			if c := l[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return !names.NumericLabel(labels[len(labels)-1])
}

// ClientKey is the ECDSA key of [names.FetcherKey] in a certificate a host's sync daemon presented. It checks only the
// key type, since the handshake proved the peer holds the key and the caller compares it, and a nil certificate is
// [ErrClientKey].
func ClientKey(c *x509.Certificate) (*ecdsa.PublicKey, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: no certificate", ErrClientKey)
	}
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrClientKey, c.PublicKeyAlgorithm)
	}
	if pub, err := ssh.NewPublicKey(k); err != nil || !names.FetcherKey.Allows(pub) {
		return nil, fmt.Errorf("%w: an ECDSA key on %s", ErrClientKey, k.Curve.Params().Name)
	}
	return k, nil
}

func truncate(s string) string {
	const n = 64
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// LocalURL and LocalPin name the service of an account that runs with none: the owner's device answers its own calls from
// files in its state directory. The .invalid name never resolves, so a call that misses the device's own answer fails
// rather than reaching the network.
const (
	LocalURL = "https://local.invalid"
	LocalPin = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
)

// ErrLocalFromOutside is [LocalURL] in a token, a flag, an anchor or a config, where nothing may put it, so that no input
// from outside can make an account or a server run with no service.
var ErrLocalFromOutside = errors.New("local.invalid names an account that runs with no service, which only tlmaccess init owner --local and its backup make, and whose agents tlmaccess agent add makes on its device, so it is refused here")

// LocalService is the service of an account that runs with none. Only init owner --local, a local backup and this device's
// own stored state reach it, through [keys.LocalAccount]; every parse of a URL refuses it.
func LocalService() *Service {
	p, _ := ParsePin(LocalPin) // a constant in its 1 spelling
	return &Service{url: LocalURL, pin: p, serverName: "local.invalid"}
}

// Local reports whether s is the service of an account that runs with none ([LocalURL]).
func (s *Service) Local() bool { return s != nil && s.url == LocalURL }
