// Package ensure is `tlmaccess ensure HOST`, which ssh runs before it connects, and renews the owner's login certificate when it
// can't log in to HOST. With nobody at a terminal it never waits, never starts the holder and never signs.
package ensure

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/login"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

const (
	// OwnerBudget is how long the owner's `ensure` may spend on the lock and the signing together, with a terminal, since a
	// person must touch a key.
	OwnerBudget = 90 * time.Second

	// RecordFile is the record of the last failure, in the owner state directory: 1 line of the Unix time and the reason.
	RecordFile = "ensure-failed"

	// certCap caps the read of the certificate. A certificate over this cap is not one that tlmaccess signed, and it is renewed.
	certCap = 16 << 10
	// recordCap caps the read of the record, which holds 1 line of at most [reasonCap] bytes and a time.
	recordCap     = 1 << 10
	headRecordCap = 1 << 10
	reasonCap     = 200

	// margin is how long before its end a certificate counts as ended, so that a login that starts now doesn't lose it half way.
	margin = 10 * time.Minute
	// pauseAfterFailure is how long a failure keeps `ensure` from trying again, unless a person runs it by hand.
	pauseAfterFailure = 10 * time.Minute
	lockPoll          = 100 * time.Millisecond
)

var ErrHost = errors.New("ensure takes the host name or the address that ssh was given. Run tlmaccess help ensure for its form")

var errNoRenewer = errors.New("this build can't renew the owner login certificate. Run tlmaccess login")

// Input is what [Run] works on. Every field is required but Quiet, ByHand, Terminal and Renew; a nil Renew is a build that
// can't renew.
type Input struct {
	// State is the owner state directory, and Host is what ssh was asked to connect to. The agent branch ([RunAgent]) shares the
	// lock and the failure record, with the agent directory as State.
	State, Host string
	// Terminal is whether a person can be asked for a touch or a passphrase: stderr is a terminal, or /dev/tty opens. ByHand is
	// whether stdin is a terminal, so a person ran the command and wants it to try even after a failure, and Quiet keeps the
	// success line back.
	Terminal, ByHand, Quiet bool
	Now                     func() time.Time
	// Err is where every line goes. There is no stdout, so no path of [Run] can write to it.
	Err io.Writer
	// Head is the verified head that this device stored, with the hash that state.json records for it. Its error is never
	// read as "not managed".
	Head func(ctx context.Context) (head policydoc.Doc, hash string, err error)
	// LoginKey is the owner's login key as its holder keeps it. With start set it starts the holder when none runs, and
	// without it a key that nobody holds is [keys.ErrLoginKeyNotHeld] and nothing is started.
	LoginKey func(ctx context.Context, s keys.State, start bool) (ssh.PublicKey, error)
	Renew    func(ctx context.Context) (until time.Time, err error)
	// Budget is the deadline of the context that the lock wait and Renew get, with a terminal. It ends an sk key's touch and
	// an SSH_ASKPASS program, but not a passphrase typed at the terminal, which [signer.PromptPassphrase] reads with no
	// context.
	Budget time.Duration
}

// Run returns nil when the certificate works for Host, when Host is not a host of the head, when nobody is at a terminal, and
// when the certificate was renewed or the holder was started. It returns [ErrHost] for a bad host, and any other error for a
// failure that a person at a terminal is told. The head is read and verified only after the cheaper checks find that something
// is needed.
func Run(ctx context.Context, in Input) error {
	host, err := canonicalHost(in.Host)
	if err != nil {
		return err
	}
	in.Head = askedOnce(in.Head)
	switch v, err := in.decide(ctx, host, false, false); {
	case err != nil:
		return in.cannotTell(host, err)
	case v == works:
		return nil
	case !in.Terminal:
		return in.noTerminal(ctx, host, v)
	}
	return in.renewWithTerminal(ctx, host)
}

// canonicalHost is host in the 1 spelling that the policy names it in, or [ErrHost]. [hosts.ValidSSHHost] caps a name at 64
// bytes and refuses a leading hyphen, so no option and no word with a shell character gets further.
func canonicalHost(host string) (string, error) {
	if !hosts.ValidSSHHost(host) {
		return "", ErrHost
	}
	return strings.ToLower(host), nil
}

// verdict is what [Input.decide] finds for the owner's login certificate and a host. The zero value is a renewal, so that a
// verdict that nothing set never skips one.
type verdict int

const (
	needsRenewal verdict = iota
	needsHolder
	// needsHead is a good certificate for the holder's key, built from another head than the one that the owner follows
	// now. The head says whether the logins on the host changed, so it never leaves [Input.decide].
	needsHead
	works
)

// decide is whether the owner's login certificate logs in to host; it asks the certificate file, the holder, the record of the
// head and last the stored head, and stops at the first that decides. A missing, unreadable or other record only ever leads to a
// read of the head, never to a skip. A caller sets start only with a terminal and under the lock.
func (in Input) decide(ctx context.Context, host string, start, locked bool) (verdict, error) {
	v, principals, err := in.checkCertificate(ctx, start)
	if err != nil || v == works {
		return v, err
	}
	head, err := in.readHead(ctx)
	if err != nil {
		return 0, headError{err}
	}
	name, managed := head.hostNamed(host)
	switch {
	case !managed:
		return works, nil
	case v == needsHead:
		return in.comparePrincipals(head, name, principals, locked), nil
	}
	return v, nil
}

// checkCertificate is the part of [Input.decide] that asks no head. It returns the principals of the certificate that it read, and
// a verdict of [works] when nothing is left to ask.
func (in Input) checkCertificate(ctx context.Context, start bool) (v verdict, principals []string, err error) {
	cert, ok := goodCertificate(in.State, in.Now())
	if !ok {
		return needsRenewal, nil, nil
	}
	s, err := keys.Load(in.State)
	if err != nil {
		return 0, nil, fmt.Errorf("the owner state: %w", err)
	}
	held, err := in.LoginKey(ctx, s, start)
	switch {
	case errors.Is(err, keys.ErrLoginKeyNotHeld):
		return needsHolder, cert.ValidPrincipals, nil
	case err != nil:
		return 0, nil, fmt.Errorf("the login key: %w", err)
	case !bytes.Equal(held.Marshal(), cert.Key.Marshal()):
		return needsRenewal, cert.ValidPrincipals, nil
	case s.Head != nil && in.recordIs(*s.Head):
		return works, cert.ValidPrincipals, nil
	}
	return needsHead, cert.ValidPrincipals, nil
}

// comparePrincipals is the verdict for a good certificate whose record names another head: it works when its principals on host
// are the owner's logins on it, compared as sets. Only that host's principals decide, so a policy change on another host costs
// this ssh no touch.
func (in Input) comparePrincipals(head storedHead, name string, principals []string, locked bool) verdict {
	if !login.SameLogins(onHost(principals, name), onHost(head.logins, name)) {
		return needsRenewal
	}
	if login.SameLogins(principals, head.logins) {
		in.writeRecord(head, locked)
	}
	return works
}

func onHost(list []string, name string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(p string) bool { return !strings.HasSuffix(p, "@"+name) })
}

// goodCertificate is the owner's login certificate in state when it is a user certificate with the key ID of the owner's login
// that stays valid for [margin], asking only the file. Whether its key is held and its principals match is not asked, because
// a good certificate must not cost the holder or the head.
func goodCertificate(state string, now time.Time) (*ssh.Certificate, bool) {
	raw, err := localstate.ReadFile(filepath.Join(state, localstate.LoginCertFile), certCap)
	if err != nil {
		return nil, false
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return nil, false
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert || cert.KeyId != policydoc.OwnerLoginKeyID || now.Unix() < 0 {
		return nil, false
	}
	at := uint64(now.Unix()) //nolint:gosec // G115: now.Unix() is not negative, which is checked above
	if cert.ValidAfter > at || at+uint64(margin/time.Second) >= cert.ValidBefore {
		return nil, false
	}
	return cert, true
}

// Reached is the servers that the owner's login certificate in state names while [goodCertificate] holds it good, which a
// session reaches with no new signature. A certificate that is missing or not good reaches none.
func Reached(state string, now time.Time) map[string]bool {
	out := map[string]bool{}
	cert, ok := goodCertificate(state, now)
	if !ok {
		return out
	}
	for _, p := range cert.ValidPrincipals {
		if _, server, found := strings.Cut(p, "@"); found {
			out[server] = true
		}
	}
	return out
}

// recordIs is whether the record of the head is exactly the one that [login.SignAndStore] writes for h. Anything else is not, so
// it only ever leads to a read of the head.
func (in Input) recordIs(h keys.Head) bool {
	raw, err := localstate.ReadFile(filepath.Join(in.State, localstate.LoginHeadFile), headRecordCap)
	return err == nil && bytes.Equal(raw, localstate.LoginHeadRecord(h.Version, h.Hash))
}

// writeRecord records that the certificate holds all of the owner's logins in head, under the caller's lock or one that it
// tries once, because the record only skips a read. A write that fails is said and changes nothing else.
func (in Input) writeRecord(head storedHead, locked bool) {
	if !locked {
		lock, err := localstate.TryEnsure(in.State)
		if err != nil {
			return
		}
		defer in.release(lock)
	}
	if err := localstate.WriteFile(filepath.Join(in.State, localstate.LoginHeadFile), localstate.LoginHeadRecord(head.doc.Version, head.hash)); err != nil {
		in.line("ensure could not write " + localstate.LoginHeadFile + ", so it reads your policy again next time: " + names.Plain(err.Error(), reasonCap))
	}
}

type storedHead struct {
	doc    policydoc.Doc
	hash   string
	logins []string
}

// askedOnce is head that asks at most once, so that the 2 decisions of a run that waits for the lock read and verify the head
// once. A head as old as the wait costs at worst 1 renewal, because Renew reads the stored head again itself.
func askedOnce(head func(context.Context) (policydoc.Doc, string, error)) func(context.Context) (policydoc.Doc, string, error) {
	type answer struct {
		doc  policydoc.Doc
		hash string
		err  error
	}
	var (
		asked bool
		got   answer
	)
	return func(ctx context.Context) (policydoc.Doc, string, error) {
		if !asked {
			got.doc, got.hash, got.err = head(ctx)
			asked = true
		}
		return got.doc, got.hash, got.err
	}
}

type headError struct{ err error }

func (e headError) Error() string { return e.err.Error() }
func (e headError) Unwrap() error { return e.err }

// readHead is the stored head, or an error. A state directory that is not there holds none and is refused here, because taking
// the lock would make the directory.
func (in Input) readHead(ctx context.Context) (storedHead, error) {
	present, err := localstate.OwnerStatePresent(in.State)
	switch {
	case err != nil:
		return storedHead{}, err
	case !present:
		return storedHead{}, errors.New("this device has no owner state")
	}
	doc, hash, err := in.Head(ctx)
	if err != nil {
		return storedHead{}, err
	}
	return storedHead{doc: doc, hash: hash, logins: policydoc.OwnerLogins(doc)}, nil
}

// hostNamed is the name that the head gives the host ssh was asked for, by a key, name or address as its certificate names
// them or by its root login's alias, and whether there is one. A name that a host answers to is that host's even when it is
// also another host's root alias.
func (h storedHead) hostNamed(host string) (string, bool) {
	for e := range h.doc.Hosts.All() {
		if _, patterns := hosts.CertNames(e.Name, e.Value); slices.Contains(patterns, host) {
			return e.Name, true
		}
	}
	for e := range h.doc.Hosts.All() {
		if alias, _, ok := sshconfig.RootAlias(e.Value, e.Name, h.logins); ok && alias == host {
			return e.Name, true
		}
	}
	return "", false
}

// cannotTell is the answer to a check that can't be made. It is a failure and never "works" or "not managed", because that
// reading would leave an owner with a login that fails and no word why.
func (in Input) cannotTell(host string, err error) error {
	msg := in.cannotTellMessage(host, err)
	if in.Terminal {
		return errors.New(msg)
	}
	if recordIsFresh(in.State, in.Now()) {
		return nil
	}
	in.line(msg)
	in.tryRecord(msg)
	return nil
}

func (in Input) cannotTellMessage(host string, err error) string {
	if errors.As(err, &headError{}) {
		return fmt.Sprintf("ensure can't read the verified policy, so it can't tell whether %s is yours: %s. Run tlmaccess publish to fetch it.", host, names.Plain(err.Error(), reasonCap))
	}
	return fmt.Sprintf("ensure can't check your login for %s: %s. Run tlmaccess login.", host, names.Plain(err.Error(), reasonCap))
}

// noTerminal ends a run that needs a renewal or a holder and has nobody to touch a key: it tries the lock once, never waits,
// never starts the holder and never signs. A held lock means that another ensure is at work, so it says nothing. Otherwise it
// asks again under the lock whether the certificate works, then says its 1 line and records that it did.
func (in Input) noTerminal(ctx context.Context, host string, v verdict) error {
	lock, err := localstate.TryEnsure(in.State)
	switch {
	case errors.Is(err, localstate.ErrBusy):
		return nil
	case err != nil:
		in.line("ensure can't take its lock, so it can't renew your owner login certificate: " + names.Plain(err.Error(), reasonCap))
		return nil
	}
	defer in.release(lock)
	if again, _, err := in.checkCertificate(ctx, false); recordIsFresh(in.State, in.Now()) || err == nil && again == works {
		return nil
	}
	// The advice is a command that a person runs by hand, which ignores the record that this line writes. Telling the owner to
	// run ssh again would renew nothing for [pauseAfterFailure], because ssh runs ensure with stdin on /dev/null.
	msg := "your owner login certificate needs renewing, and nobody is here to touch the key. Run tlmaccess ensure " + host + " in a terminal, or run tlmaccess login."
	if v == needsHolder {
		msg = "your login key isn't held on this device, and nobody is here to start it. Run tlmaccess ensure " + host + " in a terminal, or run tlmaccess login."
	}
	in.line(msg)
	in.record(msg)
	return nil
}

// renewWithTerminal waits for the lock within the budget, decides again with the holder allowed to start, and renews when
// still needed. A failure is recorded under the lock and returned.
func (in Input) renewWithTerminal(ctx context.Context, host string) error {
	if in.skipsAFreshFailure() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, in.Budget)
	defer cancel()
	lock, err := localstate.WaitEnsure(ctx, in.State, lockPoll)
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("another tlmaccess command held %s for the whole %s that ensure waits, so your owner login certificate was not renewed. Try again when it ends", localstate.EnsureLockFile, in.Budget)
	} else if err != nil {
		return fmt.Errorf("ensure could not take %s, so your owner login certificate was not renewed: %w", localstate.EnsureLockFile, err)
	}
	defer in.release(lock)
	// The holder of the lock before this run may have signed the certificate, so a second ssh that waited while the first got a
	// touch finds a certificate that works and does not ask for another.
	if in.skipsAFreshFailure() {
		return nil
	}
	switch v, err := in.decide(ctx, host, true, true); {
	case err != nil:
		msg := in.cannotTellMessage(host, err)
		in.record(msg)
		return errors.New(msg)
	case v == works:
		return nil
	}
	renew := in.Renew
	if renew == nil {
		renew = func(context.Context) (time.Time, error) { return time.Time{}, errNoRenewer }
	}
	until, err := renew(ctx)
	if err != nil {
		in.record(err.Error())
		return err
	}
	in.clearRecord("your owner login certificate was renewed")
	if !in.Quiet {
		in.line("signed in until " + publish.When(until))
	}
	return nil
}

// clearRecord removes the record of the last failure, under the lock that the caller holds. A record that can't be
// removed is said, since it would keep the next 10 minutes of ssh from trying.
func (in Input) clearRecord(done string) {
	if err := os.Remove(filepath.Join(in.State, RecordFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		in.line(done + ", but the record of the last failure could not be removed: " + names.Plain(err.Error(), reasonCap))
	}
}

func (in Input) skipsAFreshFailure() bool {
	return !in.ByHand && recordIsFresh(in.State, in.Now())
}

func (in Input) line(msg string) { _, _ = fmt.Fprintf(in.Err, "tlmaccess: %s\n", msg) }

func (in Input) release(l *localstate.EnsureLock) {
	if err := l.Release(); err != nil {
		in.line("ensure could not close " + localstate.EnsureLockFile + ": " + names.Plain(err.Error(), reasonCap))
	}
}

// record writes the failure record for reason, which the caller does under the lock. The record only skips a later try, so a
// write that fails is said and changes nothing else.
func (in Input) record(reason string) {
	line := fmt.Sprintf("%d %s\n", in.Now().Unix(), names.Plain(reason, reasonCap))
	if err := localstate.WriteFile(filepath.Join(in.State, RecordFile), []byte(line)); err != nil {
		in.line("ensure could not write its failure record, so it may say this again: " + names.Plain(err.Error(), reasonCap))
	}
}

// tryRecord is [Input.record] under a lock that it tries once: a held lock means another ensure is at work and will record
// its own failure, and a state directory that is not there is not made for a record.
func (in Input) tryRecord(reason string) {
	if present, err := localstate.OwnerStatePresent(in.State); err != nil || !present {
		return
	}
	in.tryRecordHere(reason)
}

func (in Input) tryRecordHere(reason string) {
	lock, err := localstate.TryEnsure(in.State)
	if err != nil {
		return
	}
	defer in.release(lock)
	in.record(reason)
}

// recordIsFresh is whether a failure was recorded less than [pauseAfterFailure] before now. A record that is missing, over
// its cap, not a number first or dated in the future is not fresh, since a bad record must never stop a renewal.
func recordIsFresh(state string, now time.Time) bool {
	raw, err := localstate.ReadFile(filepath.Join(state, RecordFile), recordCap)
	if err != nil {
		return false
	}
	stamp, _, _ := strings.Cut(string(raw), " ")
	at, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil {
		return false
	}
	age := now.Unix() - at
	return age >= 0 && age < int64(pauseAfterFailure/time.Second)
}
