package coordinator

import (
	"bytes"
	"context"
	"errors"
	"net/http"

	"github.com/tilism-labs/tlmaccess/pkg/svc"
	"github.com/tilism-labs/tlmaccess/pkg/svc/dial"
)

// LocalOpener opens this device's own answers for an account that runs with no service ([svc.LocalURL]). It is a hook
// because the store builds on packages that import this one.
type LocalOpener func() (http.Handler, error)

type localKey struct{}

// WithLocal is ctx with open as the answers of a call to the local service. The command line sets it once it knows the
// owner state directory, and a call under a ctx without it fails.
func WithLocal(ctx context.Context, open LocalOpener) context.Context {
	return context.WithValue(ctx, localKey{}, open)
}

var errNoLocal = errors.New("this account runs with no service, and this call has no state directory to answer from")

// httpClient is the 1 choice between the network and this device's own answers: a local service is answered in process
// and never dialled.
func httpClient(s *svc.Service, opts ...dial.Option) (*http.Client, error) {
	if !s.Local() {
		return dial.Client(s, opts...)
	}
	return &http.Client{Transport: inProcess{}}, nil
}

// inProcess hands each request to the handler that its context opens ([WithLocal]) and returns what it wrote, with no socket
// between them.
type inProcess struct{}

func (inProcess) RoundTrip(req *http.Request) (*http.Response, error) {
	open, ok := req.Context().Value(localKey{}).(LocalOpener)
	if !ok || open == nil {
		return nil, errNoLocal
	}
	h, err := open()
	if err != nil {
		return nil, err
	}
	w := &recorder{header: http.Header{}, code: http.StatusOK}
	h.ServeHTTP(w, req)
	return &http.Response{StatusCode: w.code, Status: http.StatusText(w.code), Header: w.header, Proto: "HTTP/1.1",
		ProtoMajor: 1, ProtoMinor: 1, Body: nopCloser{bytes.NewReader(w.body.Bytes())}, ContentLength: int64(w.body.Len()),
		Request: req}, nil
}

type recorder struct {
	header http.Header
	body   bytes.Buffer
	code   int
	wrote  bool
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.body.Write(b)
}

func (r *recorder) WriteHeader(code int) {
	if !r.wrote {
		r.code, r.wrote = code, true
	}
}

type nopCloser struct{ *bytes.Reader }

func (nopCloser) Close() error { return nil }
