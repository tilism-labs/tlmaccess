package publish

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/hostanchor"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

const (
	// reportWait is how long host add waits for the host to report that it applied the policy it was sent, and reportPolls
	// is how many times it asks in that time, so that a run costs at most 18 calls.
	reportWait  = 90 * time.Second
	reportPolls = 18
)

// ErrNotBuiltYet is a host that the policy already names and that this device holds a record for with another key than the one
// that the host presents.
var ErrNotBuiltYet = errors.New("publish: host add does not replace the key of a server that the policy already names yet")

// ErrServiceOfKnownHost is a --service on a host that the head already names. The anchor that carries the URL goes only to a
// host that is being enrolled, so a run on a known host cannot send the flag.
var ErrServiceOfKnownHost = errors.New("publish: the host is enrolled already, so --service changes nothing")

// ErrCAOfKnownHost is a --ca on a host that the head already names, which host add no longer enrols: its keys come from
// its latest report.
var ErrCAOfKnownHost = errors.New("publish: the host is enrolled already, so host add does not make it the routine CA")

// ErrHostDropped is a run that took the key of a host with no login, because the stored head named the host, and then followed
// a head that no longer does. Enrolling it again takes the owner's own ssh login, which a host that applied its grants refuses,
// and a rerun of host add cannot take that login for it.
var ErrHostDropped = errors.New("publish: the published policy no longer names the host, so host add must enrol it again, which takes your own ssh login, and a host that has applied its grants refuses that login. Run host add again only once your login works on the server")

// UsageError is a command line that host add refuses before it reads any state or reaches any host.
type UsageError struct{ Err error }

func (e *UsageError) Error() string { return e.Err.Error() }
func (e *UsageError) Unwrap() error { return e.Err }

// LookError is a host add that did what it could and needs the owner to look. The command reports it as exit 3. Its text never
// wraps the lock or the read key's own error, which [cmdtab]'s exit code would read as "nothing was done".
type LookError struct{ Text string }

func (e *LookError) Error() string { return e.Text }

// HostAdd is what `tlmaccess host add` asks. Fingerprint accepts a key that nothing else vouches for, and Keys are the release keys,
// pinned by the binary, that Release is verified against.
type HostAdd struct {
	Name, Target, Fingerprint, Release, Service string
	Keys                                        []ssh.PublicKey
	ProbeConfig                                 enrol.ProbeConfig
	CAChoice
}

// Command is the command line that runs this host add again, with every flag the run was given and no other. It quotes each
// value for a POSIX shell, so the owner who runs what is printed gets the same run.
func (a HostAdd) Command() string {
	words := []string{"tlmaccess", "host", "add", canon.ShellWord(a.Name)}
	for _, flag := range []struct{ name, value string }{{"target", a.Target}, {"fingerprint", a.Fingerprint}, {"release", a.Release}, {"service", a.Service}} {
		if flag.value != "" {
			words = append(words, "--"+flag.name, canon.ShellWord(flag.value))
		}
	}
	return strings.Join(append(words, a.words()...), " ")
}

// checkHostName holds a policy host name to the grammar of one, a [UsageError] otherwise. It is the 1 owner of that rule,
// for host add's NAME and the SERVER of the CA verbs.
func checkHostName(name string) error {
	if !names.ValidLowerHost(name) {
		return &UsageError{fmt.Errorf("%s is not a host name in lower case", canon.Quote([]byte(name)))}
	}
	return nil
}

func (a HostAdd) check() error {
	if err := checkHostName(a.Name); err != nil {
		return err
	}
	if err := a.Check(); err != nil {
		return err
	}
	err := hosts.CheckFingerprint(a.Fingerprint)
	if a.Target != "" && !policydoc.ValidTarget(a.Target) {
		err = fmt.Errorf("%w: --target %s", enrol.ErrBadTarget, canon.Quote([]byte(a.Target)))
	}
	// The origin is checked here too, and not only by [enrol.NewAnchor], so that a typo ends the run before the host is probed.
	if _, urlErr := svc.CanonicalURL(a.Service); a.Service != "" && urlErr != nil {
		err = fmt.Errorf("--service: %w", urlErr)
	}
	if err != nil {
		return &UsageError{err}
	}
	return nil
}

// AddHost is `tlmaccess host add NAME`: it pins the server, installs and enrols it, publishes the policy that names it in 1
// approval, and waits up to 90 seconds for a report that verifies under the host's key document. A server that the head policy
// already names is never installed or enrolled again, unless its add did not finish. No ssh runs under the owner lock.
func (p Publisher) AddHost(ctx context.Context, a HostAdd) error {
	if err := checkLife(p.Life); err != nil {
		return err
	}
	if err := a.check(); err != nil {
		return err
	}
	ad := &addition{p: p, a: a}
	if err := ad.readLocally(); err != nil {
		return err
	}
	// The probe can meet a host key that nothing vouches for, which only a person at a terminal answers, so a run with no
	// terminal is refused before the probe, where a refusal has installed and enrolled nothing.
	if err := p.needTerminal("host add publishes the policy that names the server", a.Command()); err != nil {
		return err
	}
	return ad.enrolOver(ctx, newSSHReach(ad))
}

// reach is how the enrolment core reaches the server that it enrols, and it reports what it observed and decides nothing. The
// core calls readKey first, enrol only for a server that the head lacks, nudge only once the publish that follows enrol is
// out, and close once on every return after a readKey that succeeded. No method runs under the owner lock.
type reach interface {
	// readKey reads the key that the server presents and what the owner's known_hosts says of it. Only a reach that checked
	// the owner's known_hosts returns [hosts.KnownHostsAuthenticated], and with presentedOnly the reach logs in to nothing.
	readKey(ctx context.Context, presentedOnly bool) (hosts.Seen, error)
	// enrol hands the server anchor and returns its enrol answer, both over a channel that pinned authenticates, because the
	// core's check that the answer names pinned proves nothing about an answer that any other party could send.
	enrol(ctx context.Context, pinned ssh.PublicKey, anchor hostanchor.Anchor) (hostanchor.Enrolled, error)
	// nudge asks the server to fetch the published policy now. A nudge that fails is said and is no result.
	nudge(ctx context.Context)
	close() error
}

// enrolOver is the enrolment core, the 1 path from a reached server to an enrolled one: the key read, the anchor made under
// the owner lock, the enrol, the publish, the nudge and the wait for the report. Each step runs only when the ones before it
// did, and the first error is returned with close's error joined to it.
func (ad *addition) enrolOver(ctx context.Context, r reach) error {
	out, err := ad.reachAndEnrol(ctx, r)
	// A run with a push of its own ([Publisher.PushOver]) reads the report with the push that follows the owner's sign-in.
	if err != nil || !ad.enrol || ad.p.PushOver != nil {
		return err
	}
	return ad.awaitReport(ctx, out)
}

func (ad *addition) reachAndEnrol(ctx context.Context, r reach) (Enrolled, error) {
	// A key read with no login is taken only with the owner's --fingerprint, and only for a host that the stored head names.
	ad.presentedOnly = ad.a.Fingerprint != "" && ad.storedHeadNames(ctx)
	seen, err := r.readKey(ctx, ad.presentedOnly)
	if err != nil {
		return Enrolled{}, err
	}
	// The fingerprint is the owner's, so that no reach vouches for the key that it read itself.
	seen.Fingerprint = ad.a.Fingerprint
	ad.seen = seen
	out, err := ad.routeAndEnrol(ctx, r)
	if closeErr := r.close(); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	return out, err
}

func (ad *addition) routeAndEnrol(ctx context.Context, r reach) (Enrolled, error) {
	if err := ad.followAndRoute(ctx); err != nil {
		return Enrolled{}, err
	}
	if !ad.enrol {
		return Enrolled{}, ad.finishKnown(ctx)
	}
	out, err := ad.enrolAndPublish(ctx, r)
	if err == nil {
		ad.nudge(ctx, r)
	}
	return out, err
}

type addition struct {
	p Publisher
	a HostAdd

	paths  localstate.Paths
	target string
	cfg    enrol.ProbeConfig
	seen   hosts.Seen
	pinned hosts.Pin
	typed  string

	// presentedOnly is that the key was read with no login, which only a host that the head names may be added from.
	presentedOnly bool

	enrol, republish, unreported bool
	unfinished                   bool

	anchor  hostanchor.Anchor
	version uint64
	head    string

	delegatePub  ssh.PublicKey
	delegationID string
	noDelegation error

	rootAccount, installUser string

	join           *HostJoin
	breakGlassKeys bool

	headDoc   policydoc.Doc
	ca        *CAMove
	rootLogin string
	pushLogin string
}

func (ad *addition) readState() error {
	paths, s, err := ad.p.Admin.Owner()
	if err != nil {
		return err
	}
	ad.paths = paths
	switch later, err := laterState(s); {
	case err != nil:
		return err
	case !later:
		return ErrNoHead
	}
	return nil
}

// readLocally reads the state and policy.yaml with no lock, because a later step holds each of them again where it
// decides.
func (ad *addition) readLocally() error {
	if err := ad.readState(); err != nil {
		return err
	}
	paths := ad.paths
	data, err := policy.ReadFile(filepath.Join(paths.Owner, policy.FileName))
	if err != nil {
		return fmt.Errorf("reading %s: %w", policy.FileName, err)
	}
	host, named, err := fileHost(data, ad.a.Name)
	if err != nil {
		return err
	}
	ad.target, ad.cfg = ad.a.Target, ad.a.ProbeConfig
	if named {
		entry, err := ad.fileReach(host)
		if err != nil {
			return err
		}
		ad.target, ad.cfg.Port = entry.target, entry.port
	} else {
		if ad.target == "" {
			return &UsageError{fmt.Errorf("policy.yaml names no host %s, so --target USER@HOST says where it is", ad.a.Name)}
		}
		if _, err := policy.AddHost(data, ad.a.Name, ad.target); err != nil {
			return err
		}
	}
	// A hosts.json that does not read stops the run before the host is probed. Step 4 reads it again under the lock.
	_, err = hosts.Load(paths.Owner)
	return err
}

// fileReach is how host, the entry that policy.yaml has for the server, says to reach it. A --target other than the file's
// own target is a [UsageError], and a target in the file that is not a host's target is [enrol.ErrBadTarget], both refused
// now because the publish would refuse them only after the enrol.
func (ad *addition) fileReach(host policydoc.Host) (fileEntry, error) {
	switch given := ad.a.Target; {
	case given != "" && host.Target == "":
		return fileEntry{}, &UsageError{fmt.Errorf("policy.yaml gives host %s no target, so it is reached by its name, and --target says %s", ad.a.Name, canon.Quote([]byte(given)))}
	case given != "" && given != host.Target:
		return fileEntry{}, &UsageError{fmt.Errorf("policy.yaml gives host %s the target %s, and --target says %s", ad.a.Name, canon.Quote([]byte(host.Target)), canon.Quote([]byte(given)))}
	case host.Target != "" && !policydoc.ValidTarget(host.Target):
		return fileEntry{}, fmt.Errorf("%w: the target of host %s in %s is %s", enrol.ErrBadTarget, ad.a.Name, policy.FileName, canon.Quote([]byte(host.Target)))
	}
	return reachOf(host, ad.a.Name), nil
}

func fileHost(data []byte, name string) (policydoc.Host, bool, error) {
	f, err := decodeFile(data)
	if err != nil {
		return policydoc.Host{}, false, err
	}
	host, named := f.Hosts.Get(name)
	return host, named, nil
}

func decodeFile(data []byte) (policy.File, error) {
	f, found := policy.Decode(data)
	if len(found) > 0 {
		return policy.File{}, fmt.Errorf("%s does not read: %s. Run tlmaccess check --offline", policy.FileName, found[0].Message)
	}
	return f, nil
}

type fileEntry struct {
	target string
	port   int
}

// reachOf is how host, the policy's entry for the server called name, says to reach it. A server with no target is reached by
// its name, which is an ssh alias, and no port is the owner's own.
func reachOf(host policydoc.Host, name string) fileEntry {
	// A port past what ssh can connect to stays past it, so that the probe refuses it ([enrol.ErrPort]) and no copy of the
	// limit lives here.
	return fileEntry{target: cmp.Or(host.Target, name), port: int(min(host.Port, math.MaxInt32))}
}

func hostEntry(data []byte, name string) (entry fileEntry, named bool, err error) {
	host, named, err := fileHost(data, name)
	if err != nil || !named {
		return fileEntry{}, false, err
	}
	return reachOf(host, name), true, nil
}

// storedHeadNames reports whether the head that this device last stored names the host, read with no network and no lock. An
// unreadable head is a host that it does not name, so that the probe keeps every login check.
func (ad *addition) storedHeadNames(ctx context.Context) bool {
	head, err := ad.p.StoredHead(ctx, ad.paths)
	if err != nil {
		return false
	}
	_, named := head.Doc().Hosts.Get(ad.a.Name)
	return named
}

func (ad *addition) pinnedBy(pin hosts.Pin) {
	ad.pinned = pin
	// A fingerprint pin after a typed answer means that the answer matched the key, so every command line that the run gives
	// from here on carries it as --fingerprint, and a rerun is not asked again.
	if pin == hosts.PinFingerprint && ad.typed != "" {
		ad.a.Fingerprint = ad.typed
	}
	say(ad.p.Admin.Out, "Host %s presents %s, pinned by %s.\n", ad.a.Name, ssh.FingerprintSHA256(ad.seen.Key), pin)
}

// ask is the question about a key that nothing vouches for, which only a person at a terminal answers, and it does not show
// the fingerprint that the server presented, so that the answer is a check and not a copy. The answer is read 1 byte at a
// time, so that a later question of this run reads the line after it from the same stream.
func (ad *addition) ask() hosts.Ask {
	in := bufio.NewReader(byteReader{ad.p.Admin.In})
	return func() (string, error) {
		say(ad.p.Admin.Err, "Nothing vouches yet for the key that %s presents. On the server, run: %s\n"+
			"Type the SHA256: fingerprint that it prints, or press Enter to skip the check: ", ad.a.Name, hosts.KeyCommand)
		line, err := in.ReadString('\n')
		typed := strings.TrimSpace(line)
		switch {
		case err != nil && !errors.Is(err, io.EOF):
			return "", err
		case err != nil && typed == "":
			return "", errNoFingerprintAnswer
		case strings.EqualFold(typed, "skip"):
			return "", nil
		}
		ad.typed = typed
		return typed, nil
	}
}

// errNoFingerprintAnswer is an input that ended with no answer to [addition.ask]. Only the owner's Enter or "skip" skips the
// check, so an end of input pins nothing.
var errNoFingerprintAnswer = errors.New("the input ended with no answer, so nothing was pinned")

type byteReader struct{ io.Reader }

func (r byteReader) Read(b []byte) (int, error) {
	if len(b) > 1 {
		b = b[:1]
	}
	return r.Reader.Read(b)
}

type followed struct {
	paths    localstate.Paths
	s        *keys.State
	service  *svc.Service
	read     *keys.ReadKey
	head     policydoc.Parsed
	verifier sigdoc.Verifier
	store    hosts.Hosts
}

// followAndRoute follows the head under the owner lock, with no ssh, and sends a host that it names down [addition.known].
// A host that it lacks is pinned by what the probe saw and gets the anchor that its first document is judged by.
func (ad *addition) followAndRoute(ctx context.Context) error {
	return ad.p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		service, err := s.Service()
		if err != nil {
			return err
		}
		switch later, err := laterState(*s); {
		case err != nil:
			return err
		case !later:
			return ErrNoHead
		}
		switch waits, err := localstate.PendingPublishExists(paths.Owner); {
		case err != nil:
			return err
		case waits:
			return ErrPairFirst
		}
		read, err := ad.p.Admin.OpenReadKey(ctx, paths.Owner, *s)
		if err != nil {
			return err
		}
		head, verifier, err := ad.p.FollowHead(ctx, paths, service, s, read.Read)
		if err != nil {
			return err
		}
		store, err := hosts.Load(paths.Owner)
		if err != nil {
			return err
		}
		if head.Doc().RevokesHostKey(ad.seen.Key) {
			return fmt.Errorf("%w: host %s", ErrHostKeyRevoked, canon.Quote([]byte(ad.a.Name)))
		}
		f := followed{paths: paths, s: s, service: service, read: read, head: head, verifier: verifier, store: store}
		ad.head = head.Hash()
		switch _, named := head.Doc().Hosts.Get(ad.a.Name); {
		case named && ad.join != nil:
			return fmt.Errorf("%w: the published policy names %s", ErrNameTaken, canon.Quote([]byte(ad.a.Name)))
		case named:
			return ad.known(ctx, f)
		}
		if ad.presentedOnly {
			// The stored head named the host but the followed head does not, and a host to enrol must have passed the logins that
			// [enrol.ProbePresented] skipped.
			return fmt.Errorf("%w: host %s", ErrHostDropped, canon.Quote([]byte(ad.a.Name)))
		}
		return ad.anchorFor(ctx, f)
	})
}

// anchorFor settles the pin of a host that the head lacks, which a person confirms when nothing vouches for the key, and makes
// the anchor that the host's first document is judged by. A record that pins another key is replaced, and the run says so
// before the approval with the old key's fingerprint, because nothing else would show the owner that it goes.
func (ad *addition) anchorFor(ctx context.Context, f followed) error {
	pinned, err := f.store.Decide(ad.a.Name, ad.seen, ad.ask())
	if err != nil {
		return err
	}
	if ad.a.CA && !pinned.Vouches() {
		return fmt.Errorf("%w, so nothing was installed or enrolled. %s", ErrCAPinUnconfirmed, ad.unconfirmed())
	}
	ad.pinnedBy(pinned)
	ad.headDoc = f.head.Doc()
	if old, held := f.store[ad.a.Name]; held && !old.PinsKey(ad.seen.Key) {
		oldKey, err := names.KeyLine(old.Key)
		if err != nil {
			return fmt.Errorf("the record of host %s: %w", canon.Quote([]byte(ad.a.Name)), err)
		}
		say(ad.p.Admin.Out, "This replaces this device's old record of %s, which pinned %s.\n", ad.a.Name, ssh.FingerprintSHA256(oldKey))
	}
	if ad.version, err = ad.p.EnrolVersion(ctx, f.paths, f.service, f.s, f.read.Read, f.head.Doc(), ad.a.Name); err != nil {
		return err
	}
	if ad.anchor, err = enrol.NewAnchor(f.head.Doc(), f.service, ad.a.Name, ad.version, ad.a.Service); err != nil {
		return err
	}
	ad.enrol = true
	return nil
}

// enrolAndPublish enrols the host over r and then publishes it. A failure of the enrol, or an answer that does not name the
// pinned key ([enrol.ErrHostPubNotPin]), records nothing, and a failure after the enrol is the owner's to run again. A host
// whose add did not finish republishes the head when policy.yaml is its policy, because the publish is what carries the
// host's key document.
func (ad *addition) enrolAndPublish(ctx context.Context, r reach) (Enrolled, error) {
	if err := ad.probeToEnrol(ctx, r); err != nil {
		return Enrolled{}, err
	}
	enrolled, err := r.enrol(ctx, ad.seen.Key, ad.anchor)
	if err != nil {
		return Enrolled{}, err
	}
	// The answer's keys are published under the owner's approval, so the core holds it to the pin whatever the reach checked.
	if err := enrol.CheckHostPub(enrolled, ad.seen.Key); err != nil {
		return Enrolled{}, err
	}
	if ad.rootAccount, err = rootAccountFor(ad.a.Name, enrolled, ad.rerun()); err != nil {
		return Enrolled{}, err
	}
	if ad.join != nil {
		if ad.target, err = ad.join.checkJoined(ad.rootAccount, ad.breakGlassKeys); err != nil {
			return Enrolled{}, err
		}
	}
	if err := ad.chooseCA(enrolled); err != nil {
		return Enrolled{}, err
	}
	ad.installUser = enrolled.InstallUser
	say(ad.p.Admin.Out, "Enrolled %s.\n", ad.a.Name)
	var delegateLine string
	switch pub, why := delegateKey(ad.a.Name, enrolled); {
	case pub != nil:
		ad.delegatePub, delegateLine = pub, keyLine(pub)
	default:
		say(ad.p.Admin.Out, "%s\n", why)
	}
	// A join's code vouches for a new key over a record of another, as a --fingerprint does.
	e := Enrolment{
		Name: ad.a.Name, Head: ad.head, Version: ad.version, ReplacesKey: ad.a.Fingerprint != "" || ad.join != nil,
		Record: hosts.Host{Key: keyLine(ad.seen.Key), ReportKey: keyLine(enrolled.ReportPub), Pin: ad.pinned, EnrolledAt: ad.p.Admin.Now().Unix(), DelegateKey: delegateLine},
		CA:     ad.ca,
	}
	if ad.ca != nil {
		ad.p.sayCAChoice(ad.headDoc, *ad.ca)
	}
	var out Enrolled
	pub := ad.p
	pub.Republish = ad.unfinished
	publish := func(ctx context.Context) (err error) {
		out, err = pub.PublishEnrolment(ctx, e)
		return err
	}
	words := editWords{
		lead: fmt.Sprintf("host %s is installed and enrolled", ad.a.Name), kept: "keeps its entry for the host", change: "The entry",
		afterPair: ". That publish does not send the host's key document, which host add signs in 1 more approval when you run it again once the pair is sent",
	}
	if err := ad.p.withPolicyEdit(ctx, ad.paths, ad.editPolicy, publish, words); err != nil {
		return Enrolled{}, ad.afterEnrol(err)
	}
	say(ad.p.Admin.Out, "Added %s to your policy.\n", ad.a.Name)
	ad.sayDelegation()
	ad.sayRootLogin()
	if ad.ca != nil {
		say(ad.p.Admin.Out, "%s starts your routine CA once it applies this policy.\n", ad.a.Name)
	}
	return out, nil
}

// chooseCA holds the routine CA keys of e, the enrol answer, to the owner's --ca and --no-tpm, and keeps the CA that the
// publish names in ad.ca. The host is enrolled and nothing is published when it refuses, so the refusal says so.
func (ad *addition) chooseCA(e hostanchor.Enrolled) error {
	if !ad.a.CA {
		return nil
	}
	name := ad.a.Name
	ca, err := caOf(ad.headDoc, name, e.CA, ad.a.CAChoice)
	if err != nil {
		return fmt.Errorf("host %s is enrolled and not published: %w", name, err)
	}
	ad.ca = &ca
	return nil
}

// withRootLogin adds the owner's root login on the server to data, the grant that `tlmaccess host setup-root` adds. It rides in
// every publish that adds a server because the grant needs the head's threshold, which every enrolling publish already needs, so
// it never raises what the publish needs.
func (ad *addition) withRootLogin(data []byte) ([]byte, error) {
	next, account, err := addRootLogin(data, ad.a.Name)
	if err != nil {
		return nil, err
	}
	ad.rootLogin = account
	return next, nil
}

// withPushLogin adds the owner's login as the user of the server's target, which every push to a server of an account on no
// service logs in as, unless a grant already gives it. The owner logged in as that user to run host add, so it gives nothing
// new, and without it the first policy shuts the user's own keys out and the server takes no later push.
func (ad *addition) withPushLogin(data []byte) ([]byte, error) {
	host, _, err := fileHost(data, ad.a.Name)
	if err != nil {
		return nil, err
	}
	user, _ := policydoc.TargetUser(host.Target)
	next, added, err := addOwnerLogin(data, user, ad.a.Name)
	if added {
		ad.pushLogin = user
	}
	return next, err
}

// sayRootLogin is the 1 line about the owner's root login, which a run says only after its publish is out. The approval
// signs no login certificate, so the owner's first login is the session that `tlmaccess login` signs, which host add on an
// account with no service runs itself once it is done.
func (ad *addition) sayRootLogin() {
	next := "Run tlmaccess login to sign in."
	if ad.p.PushOver != nil {
		next = "This device signs you in once the server has it."
	}
	say(ad.p.Admin.Out, "%s once it takes this change. %s\n", rootLoginWords(ad.rootLogin, ad.a.Name), next)
	if ad.pushLogin != "" {
		say(ad.p.Admin.Out, "Your policy keeps your login to %s as %s, which this device's pushes to it use.\n", ad.a.Name, ad.pushLogin)
	}
}

// ErrRootBlocked is an enrol answer whose host's sshd lets neither root nor [names.TilismRootAccount] log in with a key, so
// that no document could give the owner a way back to root there.
var ErrRootBlocked = errors.New("publish: the host's sshd lets neither root nor Tilism Access's root account log in with a key")

// rootAccountFor is the root_account of the host's entry: none for a host whose sshd lets root in with a key, and
// [names.TilismRootAccount] for one that lets only that account in. Before anything is published it refuses a host that lets
// neither in ([ErrRootBlocked]) and one whose ssh-keygen can't list a key revocation list ([enrol.ErrNoKRLListing]). The host
// is enrolled by then, because only the installed service can judge the host's sshd, so each refusal names rerun.
func rootAccountFor(name string, e hostanchor.Enrolled, rerun string) (string, error) {
	if !e.KRLListing {
		return "", fmt.Errorf("host %s is enrolled and not published: %w. Update OpenSSH on %s, then run %s", name, enrol.ErrNoKRLListing, name, rerun)
	}
	switch e.RootLogin {
	case hostanchor.RootDirect:
		return "", nil
	case hostanchor.RootAccount:
		return names.TilismRootAccount, nil
	case hostanchor.RootBlocked:
		return "", fmt.Errorf("%w. %s says that %s. Change that on %s so that %s can log in with a key, then run %s. The host service stays installed on %s, and that run uses it",
			ErrRootBlocked, name, quoteRootLoginWhy(e.RootLoginWhy), name, names.TilismRootAccount, rerun, name)
	}
	return "", fmt.Errorf("%w: host %s answered root_login %s", ErrRootBlocked, name, canon.Quote([]byte(e.RootLogin)))
}

// quoteRootLoginWhy is a blocked host's reason, the host's text, as a Go-quoted string for the terminal, clipped at
// [hostanchor.MaxRootLoginWhy]. The clip is a bound and not the usual case, because [hostanchor.ValidRootLoginWhy] already
// refuses a longer reason.
func quoteRootLoginWhy(why string) string {
	return canon.QuoteUpTo([]byte(why), hostanchor.MaxRootLoginWhy)
}

// probeToEnrol holds a host that the run enrols to the checks of [enrol.Probe], which only a key read with no login skipped.
// Such a key is read again with them, and a key that is not the one that was pinned is [hosts.ErrFingerprint].
func (ad *addition) probeToEnrol(ctx context.Context, r reach) error {
	if !ad.presentedOnly {
		return nil
	}
	seen, err := r.readKey(ctx, false)
	if err != nil {
		return err
	}
	if !bytes.Equal(seen.Key.Marshal(), ad.seen.Key.Marshal()) {
		return fmt.Errorf("%w: host %s presents %s to a probe that logs in", hosts.ErrFingerprint, canon.Quote([]byte(ad.a.Name)), ssh.FingerprintSHA256(seen.Key))
	}
	return nil
}

// delegationLife is how long the delegation that host add writes lasts. The owner changes it in policy.yaml.
const delegationLife = 365 * 24 * time.Hour

// delegateKey gives a host a delegate key only when its answer has one and [enrol.TrustedEKIssuer] trusts the issuer of its
// TPM's certificate, and the issuer reaches the sentence only through [canon.Quote]. An answer with no delegate key is not
// read as a host with no TPM, because a rolled-back host with a TPM leaves it out too.
func delegateKey(name string, e hostanchor.Enrolled) (ssh.PublicKey, string) {
	switch {
	case e.DelegatePub == nil:
		return nil, fmt.Sprintf("%s offers no delegate key, so you approve its agents' requests.", name)
	case enrol.TrustedEKIssuer(e.EKIssuer):
		return e.DelegatePub, ""
	case e.EKIssuer == "":
		return nil, fmt.Sprintf("The TPM certificate of %s names no issuer, so Tilism Access does not trust it to keep a delegate key, and you approve its agents' requests.", name)
	}
	return nil, fmt.Sprintf("The TPM certificate of %s is issued by %s, which Tilism Access does not trust to keep a delegate key, so you approve its agents' requests.", name, canon.Quote([]byte(e.EKIssuer)))
}

// editPolicy is the edit of policy.yaml that [Publisher.withPolicyEdit] restores when nothing was published: the server's
// entry with its root account, the owner's root login on it and, for a host with a delegate key, its delegation, in 1 edit so
// that no restore leaves a part of it. A host with a root account is held to [addition.breakGlassAccount] before anything is
// written.
func (ad *addition) editPolicy(old []byte) ([]byte, error) {
	next, err := ad.addHostEntry(old)
	if err == nil && ad.rootAccount != "" {
		next, err = ad.withRootAccount(next)
	}
	if err == nil {
		next, err = ad.withRootLogin(next)
	}
	if err == nil && ad.p.PushOver != nil {
		next, err = ad.withPushLogin(next)
	}
	if err != nil || ad.delegatePub == nil {
		return next, err
	}
	withDelegation, id, err := policy.SetHostDelegation(next, ad.a.Name, keyLine(ad.delegatePub), ad.p.Admin.Now().Add(delegationLife).Unix())
	switch {
	case errors.Is(err, policy.ErrNoDelegationID):
		ad.noDelegation = err
		return next, nil
	case err != nil:
		return nil, err
	}
	ad.delegationID = id
	return withDelegation, nil
}

// withRootAccount is data, policy.yaml with the server's entry, with the host's root account in the entry
// ([policy.SetRootAccount]), refused when the entry fails [addition.breakGlassAccount].
func (ad *addition) withRootAccount(data []byte) ([]byte, error) {
	next, err := policy.SetRootAccount(data, ad.a.Name, ad.rootAccount)
	if err != nil {
		return nil, err
	}
	if err := ad.breakGlassAccount(next); err != nil {
		return nil, err
	}
	return next, nil
}

// ErrBreakGlassAccount is a host that only tlmaccess's root account reaches, whose entry would give the break-glass keys of
// policy.yaml to an account that the host did not vouch for.
var ErrBreakGlassAccount = errors.New("publish: the host has no account that the break-glass keys may go to")

// breakGlassAccount refuses next ([ErrBreakGlassAccount]) when the file has break-glass keys and the user of the host's
// target is not the install user of the host's answer. A host reports an install user only for a local account that a person
// logs in to, so the keys never go to a directory account, a service account or an account that the host lacks.
func (ad *addition) breakGlassAccount(next []byte) error {
	f, found := policy.Decode(next)
	if len(found) > 0 {
		return fmt.Errorf("policy.yaml does not read: %s", found[0].Message)
	}
	if f.BreakGlass.Len() == 0 {
		return nil
	}
	host, _ := f.Hosts.Get(ad.a.Name)
	user := host.OwnerAccount()
	switch {
	case user == "" && ad.join != nil:
		// A join's entry is the one that it confirmed, so an entry with no target means policy.yaml had no break-glass keys
		// when the join read it; they came after, and a new join reads them.
		return fmt.Errorf("%w: only %s reaches root on %s, where the break-glass keys go to the user of its target, and policy.yaml gained break-glass keys after this join read it. Run %s",
			ErrBreakGlassAccount, names.TilismRootAccount, ad.a.Name, ad.rerun())
	case user == "":
		return fmt.Errorf("%w: only %s reaches root on %s, where the break-glass keys go to the user of its target, and policy.yaml gives %s no target. Give it the target USER@HOST in policy.yaml, where USER is your own local account on %s that you run sudo from, then run %s",
			ErrBreakGlassAccount, names.TilismRootAccount, ad.a.Name, ad.a.Name, ad.a.Name, ad.a.Command())
	}
	if ad.installUser == user {
		return nil
	}
	said := "the account that ran the enrol under sudo is not a local account that a person logs in to"
	if ad.installUser != "" {
		said = "the enrol ran under sudo from " + canon.Quote([]byte(ad.installUser))
	}
	return fmt.Errorf("%w: only %s reaches root on %s, where the break-glass keys go to %s, the user of its target, and %s says that %s. Add %s again with a target whose user is your own local account on it that you run sudo from",
		ErrBreakGlassAccount, names.TilismRootAccount, ad.a.Name, canon.Quote([]byte(user)), ad.a.Name, said, ad.a.Name)
}

func (ad *addition) sayDelegation() {
	name, fingerprint := ad.a.Name, ""
	if ad.delegatePub != nil {
		fingerprint = ssh.FingerprintSHA256(ad.delegatePub)
	}
	switch {
	case ad.delegationID != "":
		say(ad.p.Admin.Out, "The delegate key of %s is %s, and the delegation %s names it.\n", name, fingerprint, ad.delegationID)
	case ad.noDelegation != nil:
		say(ad.p.Admin.Out, "The delegate key of %s is %s, and this device recorded it, but no delegation names it: %v. Write one in policy.yaml under another ID, with `host: %s` and that key, and publish it.\n",
			name, fingerprint, ad.noDelegation, name)
	}
}

// addHostEntry is the edit of policy.yaml that names the server, and it refuses a file whose entry is no longer the one that
// was probed, which another editor may have changed while the host was installed and enrolled. A join's entry is exactly the
// one that it confirmed ([policy.AddJoinedHost]): the confirmed addresses, which the host certificate names after the server's
// name ([hosts.CertNames]), and the target of [HostJoin.checkJoined].
func (ad *addition) addHostEntry(old []byte) ([]byte, error) {
	if ad.join != nil {
		return policy.AddJoinedHost(old, ad.a.Name, ad.join.Addrs, ad.target)
	}
	next, err := policy.AddHost(old, ad.a.Name, ad.target)
	if err != nil {
		return nil, err
	}
	entry, named, err := hostEntry(next, ad.a.Name)
	switch {
	case err != nil:
		return nil, err
	case !named || entry.target != ad.target || entry.port != ad.cfg.Port:
		return nil, fmt.Errorf("its entry for host %s is not the one that was probed", ad.a.Name)
	}
	return next, nil
}

// afterEnrol makes a busy lock or a locked read key after the enrol into a [LookError]. The host is enrolled, so exit 75
// and 77, which promise that nothing was done, would be false, and [addition.rerun] is what finishes it.
func (ad *addition) afterEnrol(err error) error {
	return afterRemote(err, "host "+ad.a.Name+" is installed and enrolled", ad.rerun())
}

// rerun is what the owner runs to finish a run that a refusal ended after the server was enrolled: host add's own command
// line, or for a join the join on the server, which replaces its pending join. A join is never run again from this device,
// because the server holds the anchor of its own pending join and nothing else.
func (ad *addition) rerun() string {
	if ad.join != nil {
		return "sudo tlmaccess-apply join on " + ad.a.Name + " again for a new code"
	}
	return ad.a.Command()
}

// afterRemote makes a busy lock or a locked read key, after a change on a host, into a [LookError] that says lead and names
// rerun. Their exit codes (75 and 77) promise that nothing was done, which the change makes false. Every other error is
// returned as it is.
func afterRemote(err error, lead, rerun string) error {
	return afterStep(err, lead, publishFollows, rerun)
}

const publishFollows = "the publish that follows"

// afterStep is [afterRemote] for a step that is not the publish that follows. step is a noun phrase that fits before "met" and
// "needs", such as "dropping the record".
func afterStep(err error, lead, step, rerun string) error {
	var met string
	switch {
	case errors.Is(err, localstate.ErrBusy):
		met = "met another tlmaccess command's lock. Run it again when that command ends"
	case errors.Is(err, keys.ErrReadKeyLocked):
		met = "needs the read key, which is locked. Run tlmaccess key unlock, and then run it again"
	default:
		return err
	}
	return &LookError{fmt.Sprintf("%s, and %s %s: %s. %v", lead, step, met, rerun, err)}
}

// refusedReport is the [LookError] of a host whose report refused the policy that it was sent, with the host's own words of
// why, unquoted.
type refusedReport struct {
	*LookError
	text string
}

func (e refusedReport) Unwrap() error { return e.LookError }

// reportWait is how long the run waits for the host's report: a join's own wait, which --wait-s bounds, and [reportWait]
// otherwise.
func (ad *addition) reportWait() time.Duration {
	if ad.join != nil && ad.join.Wait > 0 {
		return ad.join.Wait
	}
	return reportWait
}

// awaitReport returns nil only for a report that verifies under the host's key document, is for this host, is fresh, and
// names the hash of the grants document that this publish sent it, from a pin that vouches for the key. The report's words
// are the host's, so they are quoted.
func (ad *addition) awaitReport(ctx context.Context, out Enrolled) error {
	name := ad.a.Name
	sent := out.Hashes[name]
	notYet := func(why string) error {
		return &LookError{fmt.Sprintf("version %d of the policy is published, and host %s has not reported applying it: %s. It applies it when its sync next runs", out.Head.Version, name, why)}
	}
	if sent == "" {
		return notYet("the coordination service took no access rules for it")
	}
	_, s, err := ad.p.Admin.Owner()
	if err != nil {
		return notYet(err.Error())
	}
	service, err := s.Service()
	if err != nil {
		return notYet(err.Error())
	}
	read, err := ad.p.Admin.OpenReadKey(ctx, ad.paths.Owner, s)
	if err != nil {
		return notYet(err.Error())
	}
	every := cmp.Or(ad.p.reportWaitOverride, ad.reportWait()) / reportPolls
	last := "no report has been read"
	for range reportPolls {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
		report, _, err := enrol.ReadApplied(ctx, enrol.KeyDocRead{Service: service, Tenant: s.Tenant, Host: name, Read: read.Read,
			Verifier: out.Verifier, Head: out.Head, Kept: out.Kept, Now: ad.p.Admin.Now()})
		verdict, _ := enrol.Judge(report, sent, ad.pinned)
		switch {
		case err != nil:
			last = "the last read was " + canon.Quote([]byte(err.Error()))
		case verdict == enrol.Refused:
			return refusedReport{&LookError{fmt.Sprintf("host %s refused version %d of the policy: %s", name, out.Head.Version, canon.Quote([]byte(report.Rejected.Text)))},
				report.Rejected.Text}
		case verdict == enrol.NotYet:
			last = fmt.Sprintf("its newest report names version %d", report.Version)
		case verdict == enrol.NotConfirmed:
			return &LookError{fmt.Sprintf("host %s has taken your policy, and its key is not confirmed. %s", name, ad.unconfirmed())}
		default:
			say(ad.p.Admin.Out, "%s is enrolled: pin %s %s, and it has taken your policy\n", name, ad.pinned, ssh.FingerprintSHA256(ad.seen.Key))
			return nil
		}
	}
	return notYet(last)
}
