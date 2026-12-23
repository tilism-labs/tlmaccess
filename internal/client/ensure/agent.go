package ensure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/agentdir"
	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
	"github.com/tilism-labs/tlmaccess/pkg/agentdoc"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	"github.com/tilism-labs/tlmaccess/pkg/routinecert"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const (
	// AgentBudget is how long the agent's `ensure` may spend on the lock, on following the policy and on the asks together. It is
	// longer than 15 seconds because the coordination service holds a RequestCert for up to 25 seconds while the CA judges.
	AgentBudget = 30 * time.Second

	// certCalls is the first send and 1 more after a call that ended with no result, which the service joins to the job that
	// it keeps. More would only repeat a CA that does not answer inside the budget.
	certCalls      = 2
	certRetryPause = time.Second

	// renewAfterNum and renewAfterDen are the part of a routine certificate's life, 2/3, after which `ensure` asks for a new
	// one, so that a certificate is replaced while it still works.
	renewAfterNum, renewAfterDen = 2, 3
)

const msgAgentNotSetUp = "ensure can't renew the agent's certificate, because this machine's agent isn't set up. Run tlmaccess init agent."

// AgentInput is what [RunAgent] works on. Every field is required but Quiet, Terminal and ByHand, which are false when not set.
type AgentInput struct {
	// Dir is the agent directory, and Host is what ssh was asked to connect to: the alias ROLE.HOST of a routine login, or the
	// host's own name for an approved one.
	Dir, Host string
	// Terminal is whether a person can read the failure: stderr is a terminal, or /dev/tty opens. ByHand is whether stdin is a
	// terminal, so a person ran the command and wants it to try even after a failure, and Quiet keeps the success line back.
	Terminal, ByHand, Quiet bool
	Now                     func() time.Time
	// Err is where every line goes. There is no stdout, so no path of [RunAgent] can write to it.
	Err   io.Writer
	Admin keys.Admin
	// Follow is the head of the owner's policy that the agent follows, verified, and the name that the head gives this agent
	// under key. Its refusals are those of [agentdir.Follow] and [agentdir.Self].
	Follow func(ctx context.Context, key *keys.AgentKey) (head policydoc.Doc, name string, err error)
	// Budget is how long the wait for the lock, the follow and the asks may take together. [AgentBudget] is the value to use.
	Budget time.Duration
	// Exe is the tlmaccess binary that the rewritten ssh config runs as `ensure`, or "" for the running one.
	Exe string
}

// RunAgent is `ensure --agent-dir DIR HOST`, which renews HOST's routine certificate when it is missing or past 2/3 of its life.
// It waits only for the directory's ensure lock, never for the mode lock or the agent lock, because ssh runs it and must not wait
// for a long setup. It rewrites the agent's ssh files from the head before it looks for the alias, and returns [ErrHost] for a bad
// host before it reads anything.
func RunAgent(ctx context.Context, in AgentInput) error {
	host, err := canonicalHost(in.Host)
	if err != nil {
		return err
	}
	r := agentRun{in: in, host: host, shared: Input{State: in.Dir, Terminal: in.Terminal, ByHand: in.ByHand, Quiet: in.Quiet, Now: in.Now, Err: in.Err}}
	return r.run(ctx)
}

type agentRun struct {
	in     AgentInput
	host   string
	shared Input
}

func (r *agentRun) run(ctx context.Context) error {
	rec, err := agentdir.Load(r.in.Dir)
	if err != nil {
		// A directory that can't be trusted gets no file, so there is no record, and the line comes every time.
		return r.cannotRun(plainf("ensure can't read the agent directory: %s", err), false)
	}
	if rec.Name == "" {
		return r.cannotRun(msgAgentNotSetUp, dirExists(r.in.Dir))
	}
	held, err := agentdir.HoldLoginKey(ctx, r.in.Admin, r.in.Dir, false)
	holding := err == nil
	if holding && r.certificateWorks(held) {
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, r.in.Budget)
	defer cancel()
	lock, err := localstate.WaitEnsure(ctx, r.in.Dir, lockPoll)
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return r.cannotRun(fmt.Sprintf("another tlmaccess command held %s for the whole %s that ensure waits, so the agent's certificate was not renewed. Try again when it ends", localstate.EnsureLockFile, r.in.Budget), true)
	case err != nil:
		return r.cannotRun(plainf("ensure could not take %s, so the agent's certificate was not renewed: %s", localstate.EnsureLockFile, err), true)
	}
	defer r.shared.release(lock)
	// The holder starts before the failure record is read, because the record gates only the renewal: a holder that has gone
	// would otherwise fail every login of the agent for as long as the record is fresh.
	if !holding {
		if held, err = agentdir.HoldLoginKey(ctx, r.in.Admin, r.in.Dir, true); err != nil {
			if r.shared.skipsAFreshFailure() {
				return nil
			}
			return r.fail(plainf("ensure can't hold the agent's key for ssh: %s", err))
		}
	}
	// The holder of the lock before this run may have renewed the certificate, so a second ssh that waited finds a working
	// certificate and does not ask again.
	if r.shared.skipsAFreshFailure() || r.certificateWorks(held) {
		return nil
	}
	return r.renew(ctx, rec)
}

// renew follows the owner's policy, rewrites the agent's ssh files from it, and, when HOST is a routine alias of it, gets the
// alias's certificate from the CA. The caller holds the ensure lock.
func (r *agentRun) renew(ctx context.Context, rec agentdir.Record) error {
	key, err := agentdir.Open(ctx, r.in.Admin, r.in.Dir)
	if err != nil {
		return r.fail(plainf("ensure can't open the agent's key: %s", err))
	}
	head, name, err := r.in.Follow(ctx, key)
	if err != nil {
		return r.fail(followMessage(err))
	}
	r.refreshSSHFiles(head, name, key.PublicKey())
	aliases, _ := sshconfig.AgentAliases(head, name)
	alias, ok := findAlias(aliases, r.host)
	if !ok {
		return nil
	}
	if rec.CAKey != "" {
		return r.selfSign(ctx, head, rec, name, alias)
	}
	signed, ask, err := r.keptOrNewAsk(key, name, alias, rec.Tenant)
	if err != nil {
		return r.fail(plainf("ensure can't sign the ask for %s: %s", alias.Name, err))
	}
	service, err := rec.CoordinatorService()
	if err != nil {
		return r.fail(plainf("ensure can't use the coordination service that agent.json names: %s", err))
	}
	raw, err := r.send(ctx, service, rec.Tenant, key, signed)
	if err != nil {
		r.dropRefusedAsk(alias.Name, err)
		return r.fail(r.sendMessage(head, alias.Name, err))
	}
	cert, err := checkedCertificate(head, rec.Tenant, ask, raw, r.in.Now())
	if err != nil {
		return r.fail(plainf("the certificate that the CA gave for %s is not one that your policy allows, so it was not kept: %s", alias.Name, err))
	}
	return r.keep(alias.Name, cert)
}

// selfSign makes the certificate for alias that [routinecert.Build] gives under head, for at most [policy.AgentCertTTL],
// and signs it with the agent's CA key, for an agent whose owner runs no service. Build reads the agent's grants and
// refuses a root-reaching account, as the CA does, and head must name the CA key in this agent's own delegation, or no
// server would take what it signs.
func (r *agentRun) selfSign(ctx context.Context, head policydoc.Doc, rec agentdir.Record, name string, alias sshconfig.Alias) error {
	if d, ok := head.Delegations.Get(name); !ok || d.Keys.Len() != 1 || d.Keys.At(0) != rec.CAKey {
		return r.fail(plainf("your owner's policy doesn't name this agent's CA key, so ensure can't sign a certificate for %s. Make the agent again with tlmaccess agent revoke %s and then tlmaccess agent add %[2]s", alias.Name, name))
	}
	ca, err := agentdir.OpenCA(ctx, r.in.Admin, r.in.Dir)
	if err != nil {
		return r.fail(plainf("ensure can't open the agent's CA key: %s", err))
	}
	id, err := newAskID()
	if err != nil {
		return r.fail(plainf("ensure can't make the certificate for %s: %s", alias.Name, err))
	}
	now := r.in.Now()
	ask := agentdoc.Ask{
		Account: alias.Account, Agent: name, Command: alias.Command, Host: alias.Host, Tenant: rec.Tenant, ID: id,
		TTL: min(alias.TTL, policy.AgentCertTTL), TS: uint64(now.Unix()), //nolint:gosec // G115: Build refuses a clock before 1970
	}
	cert, err := routinecert.Build(head, rec.Tenant, ask, now)
	if err != nil {
		return r.fail(plainf("your owner's policy doesn't allow a certificate for %s: %s", alias.Name, err))
	}
	if err := ca.SignCert(cert); err != nil {
		return r.fail(plainf("ensure can't sign the certificate for %s: %s", alias.Name, err))
	}
	return r.keep(alias.Name, cert)
}

// refreshSSHFiles rewrites the agent's ssh files from head, and the caller holds the ensure lock. The agent lock is taken without
// waiting, and a held one skips the write, because its holder is a setup command that writes the files itself. Taking the ensure
// lock first is safe because the take never waits and no command takes the ensure lock while it holds the agent lock.
func (r *agentRun) refreshSSHFiles(head policydoc.Doc, name string, pub ssh.PublicKey) {
	lock, err := localstate.TryAgent(r.in.Dir)
	switch {
	case errors.Is(err, localstate.ErrBusy):
		return
	case err != nil:
		r.shared.line(plainf("ensure could not take the agent lock, so the agent's ssh files were not refreshed: %s", err))
		return
	}
	defer func() {
		if err := lock.Release(); err != nil {
			r.shared.line(plainf("ensure could not release the agent lock: %s", err))
		}
	}()
	if err := agentdir.WriteSSHFiles(r.in.Dir, r.in.Exe, head, name, pub, r.in.Now()); err != nil {
		r.shared.line(plainf("ensure could not refresh the agent's ssh files, so a login that your owner gave lately may be missing: %s", err))
	}
}

// dropRefusedAsk removes the kept ask of alias when err is the CA's refusal of it, because the coordinator answers a retry of the same
// bytes with the same refusal for 330 seconds. An ask that got no answer is kept, because the same bytes get the certificate that the
// CA already made.
func (r *agentRun) dropRefusedAsk(alias string, err error) {
	if !errors.Is(err, coordinator.ErrCARefused) {
		return
	}
	if err := agentdir.DropAsk(r.in.Dir, alias); err != nil {
		r.shared.line(plainf("the ask for %s that the CA refused could not be removed, so a rerun within 5 minutes sends it again: %s", alias, err))
	}
}

// certificateWorks is whether the routine certificate of HOST is a user certificate of the agent's key that is valid now and
// not yet past 2/3 of its life. It asks only the file, so it costs no network, and holds no name to the head's, which
// [checkedCertificate] did when it was kept.
func (r *agentRun) certificateWorks(held ssh.PublicKey) bool {
	path, err := localstate.RoutineCertFile(r.in.Dir, r.host)
	if err != nil {
		return false
	}
	raw, err := localstate.ReadFile(path, certCap)
	if err != nil {
		return false
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return false
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || held == nil || cert.CertType != ssh.UserCert || !bytes.Equal(cert.Key.Marshal(), held.Marshal()) {
		return false
	}
	now := r.in.Now().Unix()
	if now < 0 || cert.ValidBefore <= cert.ValidAfter {
		return false
	}
	at := uint64(now) // not negative, which is checked above
	renewAt := cert.ValidAfter + (cert.ValidBefore-cert.ValidAfter)/renewAfterDen*renewAfterNum
	return at >= cert.ValidAfter && at < renewAt
}

// keptOrNewAsk is the kept ask for alias while it is still in the clock window, so that a retry sends the same bytes and gets
// the certificate that the CA already made, and otherwise a new one, signed and kept before it is sent.
func (r *agentRun) keptOrNewAsk(key ssh.Signer, name string, alias sshconfig.Alias, tenant string) (agentdir.KeptAsk, agentdoc.Ask, error) {
	now := r.in.Now()
	want := agentdoc.Ask{Account: alias.Account, Agent: name, Command: alias.Command, Host: alias.Host, Tenant: tenant, TTL: alias.TTL}
	if kept, ask, err := agentdir.LoadAsk(r.in.Dir, alias.Name); err == nil && agentdoc.CheckWindow(ask.TS, now) == nil {
		id, ts := ask.ID, ask.TS
		ask.ID, ask.TS = "", 0
		if ask == want {
			want.ID, want.TS = id, ts
			return kept, want, nil
		}
	}
	id, err := newAskID()
	if err != nil {
		return agentdir.KeptAsk{}, agentdoc.Ask{}, err
	}
	want.ID, want.TS = id, uint64(now.Unix()) //nolint:gosec // G115: a clock before 1970 is refused by the CA's window
	raw, err := canon.Encode(&want)
	if err != nil {
		return agentdir.KeptAsk{}, agentdoc.Ask{}, fmt.Errorf("the ask can't be written down: %w", err)
	}
	if _, err := agentdoc.DecodeAsk(raw); err != nil {
		return agentdir.KeptAsk{}, agentdoc.Ask{}, fmt.Errorf("this is not an ask that the CA takes: %w", err)
	}
	sig, err := sshsig.Sign(key, agentdoc.NamespaceAsk, raw)
	if err != nil {
		return agentdir.KeptAsk{}, agentdoc.Ask{}, fmt.Errorf("signing the ask: %w", err)
	}
	signed := agentdir.KeptAsk{Payload: raw, Sig: sig}
	if err := agentdir.KeepAsk(r.in.Dir, alias.Name, signed); err != nil {
		return agentdir.KeptAsk{}, agentdoc.Ask{}, err
	}
	return signed, want, nil
}

// newAskID is 16 random bytes as 32 lower-case hex digits whose first 8 bytes are not all 0, because the certificate's serial is
// those 8 bytes and a KRL can't hold serial 0.
func newAskID() (string, error) {
	var b [16]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return "", fmt.Errorf("no randomness for an ask ID: %w", err)
		}
		if !bytes.Equal(b[:8], make([]byte, 8)) {
			return hex.EncodeToString(b[:]), nil
		}
	}
}

// send sends the signed ask to the service, and once more with the same bytes when the call ended with no result, within the
// run's deadline. It returns the certificate as the CA made it.
func (r *agentRun) send(ctx context.Context, service *svc.Service, tenant string, key *keys.AgentKey, k agentdir.KeptAsk) ([]byte, error) {
	signed := &commonv1.Signed{Payload: k.Payload, Sig: k.Sig}
	var err error
	for call := range certCalls {
		if call > 0 {
			if err = pause(ctx, certRetryPause); err != nil {
				return nil, fmt.Errorf("%w: %w", coordinator.ErrCertPending, err)
			}
		}
		var cert []byte
		if cert, err = coordinator.AgentRequestCert(ctx, service, tenant, key.Call, signed); !errors.Is(err, coordinator.ErrCertPending) {
			return cert, err
		}
	}
	return nil, err
}

func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-t.C:
		return nil
	}
}

// checkedCertificate is the certificate in raw, the CA's answer to ask, when [routinecert.Check] accepts it under head for the
// agent's tenant at now. The CA's judge asks the same question when it answers a retry.
func checkedCertificate(head policydoc.Doc, tenant string, ask agentdoc.Ask, raw []byte, now time.Time) (*ssh.Certificate, error) {
	pub, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("it is not a certificate: %w", err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("it is a key and not a certificate")
	}
	if err := routinecert.Check(head, tenant, ask, cert, now); err != nil {
		return nil, err
	}
	return cert, nil
}

// keep writes cert as the routine certificate of alias, then drops the ask and the record of the last failure, in that order, so
// that a failure between steps leaves a certificate that works.
func (r *agentRun) keep(alias string, cert *ssh.Certificate) error {
	path, err := localstate.RoutineCertFile(r.in.Dir, alias)
	if err != nil {
		return r.fail(plainf("ensure can't keep the certificate for %s: %s", alias, err))
	}
	if err := localstate.WriteFile(path, ssh.MarshalAuthorizedKey(cert)); err != nil {
		return r.fail(plainf("ensure can't keep the certificate for %s: %s", alias, err))
	}
	if err := agentdir.DropAsk(r.in.Dir, alias); err != nil {
		r.shared.line(plainf("the certificate for %s is kept, but its ask could not be removed: %s", alias, err))
	}
	r.shared.clearRecord("the agent's certificate was renewed")
	if !r.in.Quiet {
		r.shared.line(fmt.Sprintf("certificate for %s until %s", alias, publish.When(time.Unix(int64(cert.ValidBefore), 0)))) //nolint:gosec // G115: Check holds the end to the head's expiry
	}
	return nil
}

// cannotRun ends a run that can't go on and holds no lock: with a terminal it is the error, and with none 1 line, and nothing
// within 10 minutes of the last. With record set it leaves a record, which keeps the next 10 minutes of ssh quiet.
func (r *agentRun) cannotRun(msg string, record bool) error {
	if r.in.Terminal {
		if record {
			r.shared.tryRecordHere(msg)
		}
		return errors.New(msg)
	}
	if recordIsFresh(r.in.Dir, r.in.Now()) {
		return nil
	}
	r.shared.line(msg)
	if record {
		r.shared.tryRecordHere(msg)
	}
	return nil
}

func (r *agentRun) fail(msg string) error {
	r.shared.record(msg)
	if r.in.Terminal {
		return errors.New(msg)
	}
	r.shared.line(msg)
	return nil
}

func followMessage(err error) string {
	if msg, ok := standingMessage(err); ok {
		return msg
	}
	return plainf("ensure can't read the verified policy of your owner, so it can't tell what this agent may ask for: %s", err)
}

func standingMessage(err error) (string, bool) {
	switch {
	case errors.Is(err, agentdir.ErrNotInHead), errors.Is(err, coordinator.ErrNotAnAgentYet):
		return "your owner's policy doesn't list this agent's key: it isn't approved yet, or it was revoked. If neither is so, check this machine's clock.", true
	case errors.Is(err, coordinator.ErrAgentPolicyExpired), errors.Is(err, policydoc.ErrExpired):
		return "your owner's policy has expired, so no agent can get a certificate until they publish it again.", true
	}
	return "", false
}

// sendMessage is what a failure of the ask says for the alias. The hosted CA's `Released` is told with its way out when the head
// names the hosted CA, because only the owner's `tlmaccess ca managed` makes it hold the head again.
func (r *agentRun) sendMessage(head policydoc.Doc, alias string, err error) string {
	switch msg, standing := standingMessage(err); {
	case standing:
		return msg
	case errors.Is(err, coordinator.ErrCAReleased) && head.CAHost.Name == names.HostedCAHost:
		return plainf("the hosted CA of Tilism Access refused the certificate for %s, because it does not hold your owner's current policy. Ask your owner to run tlmaccess ca managed.", alias)
	case errors.Is(err, coordinator.ErrCARefused):
		var remote *connect.Error
		if errors.As(err, &remote) {
			return plainf("the routine CA refused the certificate for %s: %s", alias, remote.Message())
		}
		return plainf("the routine CA refused the certificate for %s: %s", alias, err)
	case errors.Is(err, coordinator.ErrCertPending), errors.Is(err, context.DeadlineExceeded):
		return fmt.Sprintf("the CA did not answer in %s, so %s has no certificate yet. The next ssh within 300 seconds sends the same ask again.", r.in.Budget, alias)
	}
	return plainf("ensure could not ask the CA for %s: %s", alias, err)
}

func findAlias(aliases []sshconfig.Alias, name string) (sshconfig.Alias, bool) {
	for _, a := range aliases {
		if a.Name == name {
			return a, true
		}
	}
	return sshconfig.Alias{}, false
}

func dirExists(dir string) bool {
	fi, err := os.Stat(filepath.Clean(dir))
	if err != nil {
		return false
	}
	return fi.IsDir()
}

// plainf is the text of a message that holds a reason that something else wrote, clipped to [reasonCap] and with no control
// character.
func plainf(format string, args ...any) string {
	return names.Plain(fmt.Sprintf(format, args...), 4*reasonCap)
}
