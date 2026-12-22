// Package dial builds the TLS client with which the CLI and tlmaccess-syncd reach a [svc.Service]. A connection is TLS
// 1.3 only with the SecP384r1MLKEM1024 key exchange, accepts only the certificates the Service's pin names and fails
// closed, and offers a [WithClientKey] key only after the pin has passed.
package dial

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// Contract failures, which callers test with errors.Is. A CA-pinned chain that fails verification surfaces the x509
// error, wrapped in a *tls.CertificateVerificationError only when Go verified the chain itself, so callers match the
// x509 type with errors.As.
var (
	// ErrUnset is a nil or zero Service, or a CA-pinned one that has neither a root nor a root from the handshake.
	ErrUnset = errors.New("dial: no service")
	// ErrNoCertificate is a handshake with no peer certificate, or no verified chain.
	ErrNoCertificate = errors.New("dial: service sent no certificate")
	// ErrPinMismatch is a service certificate or chain that is not the one the pin names.
	ErrPinMismatch = errors.New("dial: service does not match the pin")
	// ErrExpired is a pinned leaf certificate, or a root taken from the handshake, or the leaf of its chain, outside
	// its validity period.
	ErrExpired = errors.New("dial: service certificate is outside its validity period")
	// ErrOrigin is a request from [Client] to anything but the service's own https origin.
	ErrOrigin = errors.New("dial: request is not for the service")
	// ErrClientKey is a client key that is not a whole private key of [names.FetcherKey], a host sync key.
	ErrClientKey = errors.New("dial: bad client key")
)

// clientCertSkew is how far before now the client certificate begins, so a service clock a few minutes behind still
// accepts it.
const (
	clientCertLife = 24 * time.Hour
	clientCertSkew = 10 * time.Minute
)

const (
	dialTimeout      = 10 * time.Second
	handshakeTimeout = 10 * time.Second
)

type Option func(*options)

type options struct {
	clientKey  *ecdsa.PrivateKey
	oneRequest bool
}

// WithClientKey presents a self-signed client certificate of key when the service asks for one. A rotated key takes
// effect on the next handshake, because the certificate is made then and never stored.
func WithClientKey(key *ecdsa.PrivateKey) Option { return func(o *options) { o.clientKey = key } }

// OneRequest makes a [Client] for 1 request, whose connection closes when that request ends. Closing idle connections
// after the call does not do it: the transport forgets the request's stream after the caller has read the answer, so a
// close that comes first finds the connection busy and leaves it open for IdleConnTimeout.
func OneRequest() Option { return func(o *options) { o.oneRequest = true } }

// TLSConfig is the one way to get a configuration for s. It returns a new config each call and never one that accepts
// an unpinned certificate.
func TLSConfig(s *svc.Service, opts ...Option) (*tls.Config, error) {
	return tlsConfig(s, nil, opts...)
}

// KeyExchanges are the TLS 1.3 groups the coordinator's servers accept: the 3 hybrids of a classical curve with ML-KEM
// that Go implements and no classical group alone, so recorded traffic stays private against a later quantum computer.
// It returns a new slice on each call, because a [tls.Config] holds the slice it is given.
func KeyExchanges() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
}

// tlsConfig calls onRoot, when not nil, with the root a CA pin from a token verified, from VerifyConnection, before the
// server's CertificateVerify has proven it holds the leaf's key. A caller may use the root only after the dial returned
// a nil error, and must drop it on any error.
func tlsConfig(s *svc.Service, onRoot func(*x509.Certificate), opts ...Option) (*tls.Config, error) {
	if s == nil || s.URL() == "" {
		return nil, ErrUnset
	}
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		ServerName:       s.ServerName(),
		// Connect streams need h2. A long-poll fallback runs on http/1.1.
		NextProtos: []string{"h2", "http/1.1"},
	}
	pin := s.Pin()
	switch {
	case s.RootFromHandshake():
		// The root is not known until the server has sent it, so Go's verification is off and checkHandshakeRoot verifies
		// the chain itself, on every handshake.
		cfg.InsecureSkipVerify = true //nolint:gosec // G402: VerifyConnection checks the chain against the pin
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			root, err := checkHandshakeRoot(pin, s.ServerName(), cs, now(cfg))
			if err == nil && onRoot != nil {
				onRoot(root)
			}
			return err
		}
	case pin.IsCA() && s.Root() != nil:
		pool := x509.NewCertPool()
		pool.AddCert(s.Root())
		cfg.RootCAs = pool
		// Go's verification, against a pool of one root, is the first guard, and this check backs it up on the same
		// property.
		cfg.VerifyConnection = func(cs tls.ConnectionState) error { return checkChains(pin, cs.VerifiedChains) }
	case pin.IsCA():
		// A CA pin with no root that [svc.FromToken] did not build. Adding its nil root to a pool would panic.
		return nil, ErrUnset
	default:
		// A leaf pin has no chain for Go to verify, so the check below is the only guard and must be set: a config that
		// skips verification and has no VerifyConnection accepts anything.
		cfg.InsecureSkipVerify = true //nolint:gosec // G402: VerifyConnection checks the leaf against the pin
		cfg.VerifyConnection = func(cs tls.ConnectionState) error { return checkLeaf(pin, cs, now(cfg)) }
	}
	if o.clientKey != nil {
		if err := checkKey(o.clientKey); err != nil {
			return nil, err
		}
		key := o.clientKey
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c, err := ClientCertificate(key, now(cfg))
			return &c, err
		}
	}
	return cfg, nil
}

func now(cfg *tls.Config) time.Time {
	if cfg.Time != nil {
		return cfg.Time()
	}
	return time.Now()
}

// checkLeaf accepts a handshake whose first certificate, and only it, is the pinned one and is inside its validity
// period. Whatever else the service sends is never read: a hash over every certificate sent, or over any one of them,
// would let a service pass with a chain it chose around the pinned certificate.
func checkLeaf(pin svc.Pin, cs tls.ConnectionState, at time.Time) error {
	if len(cs.PeerCertificates) == 0 {
		return ErrNoCertificate
	}
	leaf := cs.PeerCertificates[0]
	if !pin.Matches(leaf.Raw) {
		return fmt.Errorf("%w: pin %s, service sent %s", ErrPinMismatch, pin, svc.LeafPin(leaf.Raw))
	}
	return checkValidity(leaf, at)
}

// checkValidity refuses a certificate that is not valid at the given time with [ErrExpired], whether it is expired or
// not yet valid.
func checkValidity(c *x509.Certificate, at time.Time) error {
	if at.Before(c.NotBefore) || at.After(c.NotAfter) {
		return fmt.Errorf("%w: valid %s to %s", ErrExpired, c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// checkHandshakeRoot verifies a CA pin that came with no root and returns that root, or nil with every error. The root
// is the first certificate the server sent that hashes to the pin, and only it is a trust anchor, so another
// self-signed certificate in the chain is at most an intermediate.
func checkHandshakeRoot(pin svc.Pin, name string, cs tls.ConnectionState, at time.Time) (*x509.Certificate, error) {
	sent := cs.PeerCertificates
	if len(sent) == 0 {
		return nil, ErrNoCertificate
	}
	i := slices.IndexFunc(sent, func(c *x509.Certificate) bool { return pin.Matches(c.Raw) })
	if i < 0 {
		return nil, fmt.Errorf("%w: pin %s, and no certificate that the service sent is that root (the last it sent hashes to %s)",
			ErrPinMismatch, pin, svc.CAPin(sent[len(sent)-1].Raw))
	}
	root := sent[i]
	if err := svc.CheckRoot(pin, root); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPinMismatch, err)
	}
	// This refuses a root that a policy or a host's anchor could not hold, measured as [rootPEM] written as JSON. The
	// cap is theirs and not the pin's, so this is not a pin mismatch.
	size, err := canon.WrittenLen(rootPEM(root))
	if err != nil {
		return nil, fmt.Errorf("pinned root: %w: %w", svc.ErrRootInvalid, err)
	}
	if size > maxRootWritten {
		return nil, fmt.Errorf("pinned root: %w: %d bytes as written, over the %d that a policy's coordinator_root may hold",
			svc.ErrRootInvalid, size, maxRootWritten)
	}
	// Verify also refuses an expired root, but only as a side effect of how Go's chain builder reports an anchor, so
	// this check decides the outcome and names it ErrExpired.
	if err := checkValidity(root, at); err != nil {
		return nil, fmt.Errorf("pinned root: %w", err)
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	for j, c := range sent {
		if j != i {
			inter.AddCert(c)
		}
	}
	chains, err := sent[0].Verify(x509.VerifyOptions{
		DNSName: name, Roots: roots, Intermediates: inter, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		var invalid x509.CertificateInvalidError
		if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
			return nil, fmt.Errorf("%w: %w", ErrExpired, err)
		}
		return nil, err
	}
	if err := checkChains(pin, chains); err != nil {
		return nil, err
	}
	return root, nil
}

// checkChains accepts a handshake only if a chain was verified, and every chain that was verified ends at the pinned
// root.
func checkChains(pin svc.Pin, chains [][]*x509.Certificate) error {
	if len(chains) == 0 {
		return ErrNoCertificate
	}
	for _, chain := range chains {
		if len(chain) == 0 || !pin.Matches(chain[len(chain)-1].Raw) {
			return fmt.Errorf("%w: a verified chain does not end at %s", ErrPinMismatch, pin)
		}
	}
	return nil
}

// maxRootWritten is the most bytes that a policy's coordinator_root and a host anchor's coordinator_ca may hold as
// written, which is the decoder's string cap.
const maxRootWritten = 8 << 10

// rootPEM is the 1 spelling of a root that a policy carries: 1 CERTIFICATE block, ending in 1 newline.
func rootPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// VerifiedRoot is the root that 1 handshake verified. It has no exported field and only [HandshakeRoot] makes one that
// is not zero, so a root that a caller writes into a signed document can come from nowhere else.
type VerifiedRoot struct{ cert *x509.Certificate }

// PEM is the root in the 1 spelling that a policy's coordinator_root takes, and "" for the zero value.
func (r VerifiedRoot) PEM() string {
	if r.cert == nil {
		return ""
	}
	return rootPEM(r.cert)
}

// HandshakeRoot dials s once, runs the checks that every dial runs, and returns the root they verified, sending nothing
// after the handshake. It returns [ErrUnset] without dialling for a nil Service and for one that has a root or a leaf
// pin. The root is safe to use on another connection only because the pin names its exact bytes.
func HandshakeRoot(ctx context.Context, s *svc.Service) (VerifiedRoot, error) {
	if s == nil || !s.RootFromHandshake() {
		return VerifiedRoot{}, ErrUnset
	}
	// got is set before the server proves its key (see tlsConfig), so it is read only after DialContext returns nil.
	var got *x509.Certificate
	cfg, err := tlsConfig(s, func(c *x509.Certificate) { got = c })
	if err != nil {
		return VerifiedRoot{}, err
	}
	u, err := url.Parse(s.URL())
	if err != nil {
		return VerifiedRoot{}, fmt.Errorf("dial: %w", err)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout+handshakeTimeout)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return VerifiedRoot{}, err
	}
	_ = conn.Close() // nothing was sent, so a failed close loses nothing
	if got == nil {
		return VerifiedRoot{}, ErrNoCertificate
	}
	return VerifiedRoot{cert: got}, nil
}

// ClientCertificate is the self-signed certificate of key that a sync daemon presents, valid for 24 hours from 10
// minutes before at, for client authentication only. It has only a fixed common name, because the service reads the key
// and nothing else.
func ClientCertificate(key *ecdsa.PrivateKey, at time.Time) (tls.Certificate, error) {
	if err := checkKey(key); err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("dial: serial number: %w", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "tlmaccess-sync"},
		NotBefore:    at.Add(-clientCertSkew),
		NotAfter:     at.Add(clientCertLife),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("dial: client certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// checkKey refuses a key that is not of [names.FetcherKey] and one whose public half is not the one its scalar makes,
// which would give a certificate that names a key the holder cannot sign for.
func checkKey(key *ecdsa.PrivateKey) error {
	if key == nil {
		return fmt.Errorf("%w: no key", ErrClientKey)
	}
	if pub, err := ssh.NewPublicKey(&key.PublicKey); err != nil || !names.FetcherKey.Allows(pub) {
		return fmt.Errorf("%w: want a whole private key of %s", ErrClientKey, names.FetcherKey.Wanted())
	}
	priv, err := key.ECDH()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrClientKey, err)
	}
	pub, err := key.PublicKey.ECDH()
	if err != nil || !priv.PublicKey().Equal(pub) {
		return fmt.Errorf("%w: its public half is not the one its private half makes", ErrClientKey)
	}
	return nil
}

// Client is an HTTP client that reaches only s, pinned as TLSConfig describes. A request for any other scheme, host or
// port, or one that carries userinfo, fails with [ErrOrigin] before anything is dialled. It ignores proxy environment
// variables, does not follow redirects, and sets no overall timeout, so callers set one.
func Client(s *svc.Service, opts ...Option) (*http.Client, error) {
	cfg, err := TLSConfig(s, opts...)
	if err != nil {
		return nil, err
	}
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	return &http.Client{
		Transport: &originGuard{service: s, next: &http.Transport{
			TLSClientConfig:     cfg,
			Proxy:               nil,
			ForceAttemptHTTP2:   true,
			DialContext:         (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout: handshakeTimeout,
			IdleConnTimeout:     90 * time.Second,
			DisableKeepAlives:   o.oneRequest,
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

type originGuard struct {
	service *svc.Service
	next    *http.Transport
}

func (g *originGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	if !g.service.HasOrigin(req.URL) {
		if req.Body != nil {
			_ = req.Body.Close() // a RoundTripper closes the body on every path
		}
		return nil, ErrOrigin
	}
	return g.next.RoundTrip(req)
}

func (g *originGuard) CloseIdleConnections() { g.next.CloseIdleConnections() }
