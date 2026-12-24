// Package enroltest is a host that an owner's ssh can reach, for the tests of what runs ssh to a host: an SSH server on
// 127.0.0.1 that logs in 1 key, answers the commands that a test chooses, and records every connection.
package enroltest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

const (
	hostKeyCommand = "cat /etc/ssh/ssh_host_ed25519_key.pub"
	krlMarker      = "ssh-keygen -Q -l"
	enrollMarker   = "tlmaccess-apply enroll --again"
	maxStdin       = 1 << 20
)

type Conn struct {
	Offered int
	Command string
	Stdin   []byte
}

type Reply struct {
	Text   string
	Stderr string
	Status uint32
}

// Server is the host. Its ed25519 host key is what it presents, and [Server.Print] chooses what it prints for the key
// command, which is its own key line until a test says otherwise.
type Server struct {
	Port int
	// HostKey is the ssh-ed25519 key that the server presents, to every connection that [Server.PresentAfter] gives no other.
	HostKey ssh.Signer
	other   ssh.Signer

	mu      sync.Mutex
	owner   ssh.PublicKey
	certCA  ssh.PublicKey
	printed []string
	runs    int
	// krlStatus is the exit status of the KRL listing script, 0 until a test says otherwise. The server runs no shell,
	// so the script's own decision is the client's test to hold.
	krlStatus   uint32
	enrollReply Reply
	// scripted is what each other command prints and ends with, in the order that it is run, and the last answer is the one of
	// every run after them.
	scripted   map[string][]Reply
	containing map[string][]Reply
	ran        map[string]int
	hook       func(command string)
	conns      []*Conn
	later      ssh.Signer
	laterFrom  int
}

// PresentAfter has every connection after the next n present key in place of HostKey, as a server that another took the place
// of between 2 reads would.
func (h *Server) PresentAfter(n int, key ssh.Signer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.later, h.laterFrom = key, len(h.conns)+n
}

func (h *Server) Script(command string, replies ...Reply) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.scripted == nil {
		h.scripted = map[string][]Reply{}
	}
	h.scripted[command] = replies
}

// ScriptContaining sets what the host answers for a command that holds marker, when no [Server.Script] names the command
// itself.
func (h *Server) ScriptContaining(marker string, replies ...Reply) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.containing == nil {
		h.containing = map[string][]Reply{}
	}
	h.containing[marker] = replies
}

// AcceptCertificatesFrom has the host also accept a user certificate that ca signed, besides the owner's own key that
// [NewOwner] set.
func (h *Server) AcceptCertificatesFrom(ca ssh.PublicKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.certCA = ca
}

// TakeOnlyCertificatesFrom makes the host accept only a user certificate that ca signed, so the owner's own key that [NewOwner]
// set is refused from now on.
func (h *Server) TakeOnlyCertificatesFrom(ca ssh.PublicKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.owner, h.certCA = nil, ca
}

func (h *Server) AnswerEnroll(text string, status uint32) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.enrollReply = Reply{Text: text, Status: status}
}

// RefuseEnroll has the enroll command fail with status 1 and stderr, as a root step that sudo refuses does.
func (h *Server) RefuseEnroll(stderr string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.enrollReply = Reply{Status: 1, Stderr: stderr}
}

func (h *Server) ListKRLWith(status uint32) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.krlStatus = status
}

// Print sets what the host prints for the key command. With several texts, each run of the command gets the next 1, and the
// runs after the last get the last.
func (h *Server) Print(texts ...string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.printed = texts
}

// OnCommand sets f to run for each command that the host is asked to run, before the host answers it. f may be called at the
// same time for 2 connections.
func (h *Server) OnCommand(f func(command string)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hook = f
}

func (h *Server) Seen() []Conn {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Conn, len(h.conns))
	for i, c := range h.conns {
		out[i] = *c
	}
	return out
}

// NewServer starts the server with a fresh ed25519 host key and stops it with the test. withOther adds an ecdsa host
// key.
func NewServer(t *testing.T, withOther bool) *Server {
	t.Helper()
	h := &Server{HostKey: NewSigner(t)}
	h.printed = []string{KeyLine(h.HostKey.PublicKey())}
	if withOther {
		h.other = NewECDSASigner(t)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("the listener is on %T", ln.Addr())
	}
	h.Port = addr.Port
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { h.serve(c) })
		}
	})
	return h
}

func (h *Server) serve(nc net.Conn) {
	defer func() { _ = nc.Close() }()
	rec := &Conn{}
	h.mu.Lock()
	h.conns = append(h.conns, rec)
	presented := h.HostKey
	if h.later != nil && len(h.conns) > h.laterFrom {
		presented = h.later
	}
	h.mu.Unlock()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			h.mu.Lock()
			owner, ca := h.owner, h.certCA
			h.mu.Unlock()
			if cert, ok := key.(*ssh.Certificate); ok && ca != nil {
				checker := ssh.CertChecker{IsUserAuthority: func(auth ssh.PublicKey) bool { return bytes.Equal(auth.Marshal(), ca.Marshal()) }}
				return checker.Authenticate(conn, cert)
			}
			if owner == nil || !bytes.Equal(key.Marshal(), owner.Marshal()) {
				return nil, errors.New("not the owner's key")
			}
			return nil, nil
		},
		AuthLogCallback: func(_ ssh.ConnMetadata, method string, _ error) {
			if method == "publickey" {
				h.mu.Lock()
				rec.Offered++
				h.mu.Unlock()
			}
		},
	}
	cfg.AddHostKey(presented)
	if h.other != nil {
		cfg.AddHostKey(h.other)
	}
	sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sc.Close() }()
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			return
		}
		go h.session(rec, ch, requests)
	}
}

func (h *Server) session(rec *Conn, ch ssh.Channel, requests <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	for req := range requests {
		var run struct{ Command string }
		if req.Type != "exec" || ssh.Unmarshal(req.Payload, &run) != nil {
			_ = req.Reply(false, nil)
			continue
		}
		h.mu.Lock()
		rec.Command = run.Command
		reply, readsStdin := h.answer(run.Command)
		hook := h.hook
		h.mu.Unlock()
		if hook != nil {
			hook(run.Command)
		}
		_ = req.Reply(true, nil)
		if readsStdin {
			in, _ := io.ReadAll(io.LimitReader(ch, maxStdin))
			h.mu.Lock()
			rec.Stdin = in
			h.mu.Unlock()
		}
		_, _ = ch.Stderr().Write([]byte(reply.Stderr))
		_, _ = ch.Write([]byte(reply.Text))
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{reply.Status}))
		return
	}
}

// answer is what the host does for command, and whether it reads its standard input. The caller holds h.mu.
func (h *Server) answer(command string) (reply Reply, readsStdin bool) {
	switch {
	case command == hostKeyCommand:
		reply.Text = h.printed[min(h.runs, len(h.printed)-1)]
		h.runs++
		return reply, false
	case strings.Contains(command, krlMarker):
		return Reply{Status: h.krlStatus}, false
	case strings.Contains(command, enrollMarker):
		return h.enrollReply, true
	}
	if replies, ok := h.scripted[command]; ok && len(replies) > 0 {
		return h.next(command, replies), true
	}
	for marker, replies := range h.containing {
		if strings.Contains(command, marker) && len(replies) > 0 {
			return h.next(marker, replies), true
		}
	}
	return Reply{}, false
}

// next is the reply of the run of key that comes now, and counts it. The caller holds h.mu.
func (h *Server) next(key string, replies []Reply) Reply {
	if h.ran == nil {
		h.ran = map[string]int{}
	}
	got := replies[min(h.ran[key], len(replies)-1)]
	h.ran[key]++
	return got
}

func NewSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// NewECDSASigner is a new ecdsa P-256 key, a type that tlmaccess does not pin.
func NewECDSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Line is k as 1 key line with no comment and no line end.
func Line(k ssh.PublicKey) string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
}

// KeyLine is the line that ssh-keygen writes for k, with a comment.
func KeyLine(k ssh.PublicKey) string { return Line(k) + " root@host\n" }

// Owner is the owner's side of an ssh to the server: a config that names the server, an identity file that the server
// accepts, and the known_hosts file.
type Owner struct {
	Config     string
	KnownHosts string
}

// NewReportSigner is a new key of the type of a host's own keys ([names.ReportKey]): its report key and its sync key.
func NewReportSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// NewOwner writes the owner's ssh config and identity into a temp directory, and has h log that identity in. The config
// reads ~/.ssh nowhere and offers no agent, so that the only key it can offer is its own file.
func NewOwner(t *testing.T, h *Server, target string, extra ...string) Owner {
	t.Helper()
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(dir, "id")
	Write(t, identity, string(pem.EncodeToMemory(block)))
	known := filepath.Join(dir, "known_hosts")
	Write(t, known, "")
	lines := append([]string{
		"Host " + target, "HostName 127.0.0.1", fmt.Sprintf("Port %d", h.Port), "User owner",
		"IdentityFile " + identity, "IdentitiesOnly yes", "IdentityAgent none",
		"UserKnownHostsFile " + known, "GlobalKnownHostsFile /dev/null", "HashKnownHosts no",
	}, extra...)
	config := filepath.Join(dir, "config")
	Write(t, config, strings.Join(lines, "\n")+"\n")
	h.mu.Lock()
	h.owner = signer.PublicKey()
	h.mu.Unlock()
	return Owner{Config: config, KnownHosts: known}
}

// Write puts text in the file at path, which only its owner may read.
func Write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Snapshot is the text of a file that the test made, or "" for one that it made unreadable.
func Snapshot(path string) string {
	b, _ := os.ReadFile(path) //nolint:gosec // G304: a file that the test made
	return string(b)
}
