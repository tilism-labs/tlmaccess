//go:build unix

// Package cmd is the verbs of tlmaccess-apply, each answering in versioned JSON. Each verb takes a fixed set of typed flags and no path, command text or bytes to pass through, so the caller
// decides nothing that root then acts on, except verify-release, which only reads its 1 path, and join, whose --code-out it writes only as a new file of root's at mode 0600 in a directory
// that only root can write.
package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/host/netdenial"
	"github.com/tilism-labs/tlmaccess/internal/host/report"
	"github.com/tilism-labs/tlmaccess/internal/host/runner"
	"github.com/tilism-labs/tlmaccess/internal/host/spool"
	"github.com/tilism-labs/tlmaccess/internal/host/state"
	"github.com/tilism-labs/tlmaccess/internal/hostanswer"
	"github.com/tilism-labs/tlmaccess/internal/sigdoc"
	"github.com/tilism-labs/tlmaccess/internal/tpmkey"
)

const (
	Name        = hostanswer.Program
	Description = "Tilism Access: applies owner-signed SSH access to this server (root, no network)"
)

// A refusal and a failure are both exit 1, since the JSON or the message says which. exitHardBound is a run that
// outlived its hard bound and ended itself.
const (
	exitOK        = 0
	exitFail      = 1
	exitUsage     = 2
	exitHardBound = 3
)

const (
	// hardBound is how long a verb that opens the state may run before it exits itself: 1.5 times the longest run that a
	// full store legitimately makes. The run exits itself because cron has no start timeout, and a wedged run there would
	// hold the state lock for good.
	hardBound = 36 * time.Minute
	// RunTimeout is the TimeoutStartSec of the apply unit: the hard bound and 4 minutes, so that systemd's kill reaches
	// only a process that cannot exit itself. [spool.RunStale] is the same age.
	RunTimeout = hardBound + 4*time.Minute
	// receiveWait is how long receive waits for another run that holds the state lock, such as one that sync's path unit
	// started as the push came in. The longest run is 2/3 of hardBound, so a push that waits a quarter of it and then runs
	// still ends inside the bound.
	receiveWait = hardBound / 4
)

const outputVersion uint64 = 1

type Runner interface {
	state.Runner
	Run(c runner.Cmd) error
	Path(name string) (string, error)
	CreateFile(path string, mode os.FileMode) (*os.File, error)
}

// Paths are Etc, /etc/tlmaccess, which holds the report key, and Base, the spool directory /var/lib/tlmaccess
// (/var/db/tlmaccess on FreeBSD).
type Paths struct{ Etc, Base string }

func (p Paths) State() string { return p.Base + "/state" }

// Facts are what the verbs ask of the host's platform. HostPub is the profile's sshd host public key, and Systemd is
// whether systemd starts apply's unit.
type Facts struct {
	HostPub string
	Systemd bool
	Logins  report.Reader
	// Users lists the accounts that the name service lists, and whether it has a source that it can't list.
	Users func(ctx context.Context) (accounts []string, unlisted bool, err error)
	// Enrol judges what the enrol answer says of the host besides its keys, with the account that ran the verb under sudo
	// ([Env.SudoUser]), and is [NewEnrolJudge]'s in production.
	Enrol func(ctx context.Context, sudoUser string) (EnrolFacts, error)
}

// Env is everything a verb reads of the process and the host, so that a test runs a verb without being root.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Root           bool
	// SudoUser is the SUDO_USER that sudo gave the process, and "" for none. A confined verb passes it to its one-shot
	// ([oneShotArgv]), which systemd-run starts with no variable of the caller's.
	SudoUser string
	Paths    Paths
	Layout   func() (spool.Layout, error)
	Run      Runner
	// TPM is the chip that enrol makes the host's delegate key in: [tpmkey.Hardware] in production, so that no input of a
	// verb or the environment picks what is opened.
	TPM tpmkey.Chip
	// CA is the routine CA's root modes on this server ([RunnerCA] in production). Nil is a server that can run no CA.
	CA CAHost
	// Verifier is the dual verifier that re-verifies applied.json on every read, made only by a verb that opens state/.
	Verifier func(ctx context.Context) (v sigdoc.Verifier, done func(), err error)
	Facts    func() (Facts, error)
	// Systemd is whether systemd is PID 1. It does not select a platform, so a verb that never selects one (status,
	// verify-release) is confined on a host whose platform is not admitted too.
	Systemd  func() (bool, error)
	Cgroup   func() ([]byte, error)
	IsSelf   func(path string) (bool, error)
	Probe    func() (netdenial.State, error)
	Exists   func(path string) bool
	Pipeline func(ctx context.Context, store *state.Store, v sigdoc.Verifier) (Pipeline, error)
	Clock    func() time.Time
	// ReleaseKey is the release public key text that this binary embeds, which verify-release checks a release against
	// and nothing else.
	ReleaseKey     string
	Build, Version string
	Pull           PullTimes
	Join           JoinEnv
	// Units is the systemd units that this binary carries, and UnitDir is where systemd reads them, empty on a platform
	// with no systemd, where install-units refuses.
	Units   fs.FS
	UnitDir string
	// Exit is [os.Exit] in production. A verb that opens the state calls it when the run outlives its hard bound, so a
	// verb without it is refused.
	Exit       func(code int)
	HardBound  time.Duration
	UsersBound time.Duration
	// ReceiveWait is how long receive waits for the state lock; 0 means receiveWait.
	ReceiveWait time.Duration
}

type verb struct {
	usage, help string
	root        bool
	// confinement is how the verb runs as root on a host with systemd, and the 1 place that says whether a verb may run
	// unconfined. A verb run without root is never confined.
	confinement confinement
	run         func(ctx context.Context, e Env, args []string) error
}

var verbs = map[string]verb{
	"enroll": {"enroll [--again] < ANCHOR", "Enrol this server from the anchor on standard input and print its host keys, and its delegate key when it has a TPM. Run by tlmaccess host add.", true, confined, enroll},
	"join": {"join --coordinator URL --pin PIN [--expect-account CHECK] [--code-out FILE]", "Join an owner's account from this server: show a code to type in the owner's Tilism Access app, " +
		"and keep the account's answer once its account check matches --expect-account when given, and you confirm it when the join runs on a terminal. " +
		"A join with no terminal needs --expect-account. Run by hand or by the installer.", true, confined, join},
	"status": {"status", "Print this server's newest signed applied report, or without root its liveness and version. Run by Tilism Access or by hand.", false, confined, status},
	"pull":   {"pull", "Ask tlmaccess-syncd to fetch updates now, and wait up to 30 seconds for a run to answer. Run by Tilism Access or by hand.", true, confined, pull},
	"run":    {"run", "Apply what tlmaccess-syncd delivered, and finish or revert what an earlier run left. Run by the units and cron.", true, confined, run},
	"receive": {"receive < PUSH", "Apply the owner's push on standard input, which needs no coordinator, and print what came of each object. " +
		"Run by tlmaccess host push.", true, confined, receive},
	"confirm": {"confirm", "Keep the change that waits for your confirmation, with every document of its window. Run by Tilism Access or by hand.", true, confined,
		confirm},
	"revert": {"revert", "Go back to the last confirmed document now, before the change's deadline. Run by Tilism Access or by hand.", true, confined, revertNow},
	"rollback": {"rollback", "Take Tilism Access out of sshd until this server enrols again, which after a grants document needs the recovery path (#339). " +
		"Run by tlmaccess host remove or by hand.", true, confined, rollback},
	"write-delegate-config": {"write-delegate-config < CONFIG", "Write the owner's checks on what this server's delegate key signs, from standard input, to " +
		"delegate.json. Run by tlmaccess host add.", true, confined, writeDelegateConfig},
	"anchor-policy": {"anchor-policy < ANCHOR", "Store the policy anchor on standard input as the record that this server's policy follower starts from, and print the " +
		"version and hash that it read back. Run by tlmaccess host add.", true, confined, anchorPolicy},
	"new-delegate-key": {"new-delegate-key", "Make this server's next delegate key in its TPM, and print it as enroll does. The keys that no delegation names " +
		"and that do not wait go in the same write, and a key that a later document stops naming goes at the end of a run. Run by Tilism Access when it rotates the key.", true, confined, newDelegateKey},
	"install-units": {"install-units", "Write this binary's systemd units, reload systemd, and start tlmaccess-apply's path, timer and one run. Run by install.sh.", true,
		neverConfined, installUnits},
	"verify-release": {"verify-release DIR", "Check a release directory against the release key in this binary, before an upgrade replaces it. " +
		"Run by whatever starts the upgrade, before anything from the release runs.", true, confinedSharingTmp, verifyRelease},
	"version": {"version", "Print the version and build of tlmaccess-apply. Run by Tilism Access or by hand.", false, neverConfined,
		func(_ context.Context, e Env, _ []string) error {
			return answer(e, &struct {
				Build   string `bundle:"build"`
				V       uint64 `bundle:"v"`
				Version string `bundle:"version"`
			}{e.Build, outputVersion, e.Version})
		}},
}

var errUsage = errors.New("usage")

// takesNoArgument is the verbs that read standard input and take no flag. Main refuses an argument to one before it
// confines the verb, since the confining process reads the input for its child before the child could refuse it.
var takesNoArgument = map[string]bool{"receive": true, "write-delegate-config": true, "anchor-policy": true}

func Main(ctx context.Context, args []string, e Env) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(e.Stderr)
		return exitUsage
	}
	if args[0] == "--version" {
		_, _ = fmt.Fprintln(e.Stdout, Name, e.Version)
		return exitOK
	}
	v, ok := verbs[args[0]]
	if !ok {
		_, _ = fmt.Fprintf(e.Stderr, "%s: unknown command %s\n", Name, canon.Quote([]byte(args[0])))
		return exitUsage
	}
	if v.root && !e.Root {
		_, _ = fmt.Fprintf(e.Stderr, "%s: %s runs only as root: sudo %s %s\n", Name, args[0], Name, args[0])
		return exitFail
	}
	if takesNoArgument[args[0]] && len(args) > 1 {
		return usageRefusal(e, v)
	}
	if v.confinement != neverConfined && e.Root {
		needed, err := confineNeeded(e)
		if err != nil {
			return fail(e, args[0], err)
		}
		if needed {
			return confine(ctx, e, args[0], args[1:], v.confinement)
		}
	}
	switch err := v.run(ctx, e, args[1:]); {
	case errors.Is(err, errUsage):
		return usageRefusal(e, v)
	case err != nil:
		return fail(e, args[0], err)
	}
	return exitOK
}

func usageRefusal(e Env, v verb) int {
	_, _ = fmt.Fprintf(e.Stderr, "Usage: %s %s\n", Name, v.usage)
	return exitUsage
}

func fail(e Env, name string, err error) int {
	_, _ = fmt.Fprintf(e.Stderr, "%s: %s: %v\n", Name, name, err)
	return exitFail
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintf(w, "%s\n\nUsage: %s COMMAND\n\nCommands:\n", Description, Name)
	for _, name := range slices.Sorted(maps.Keys(verbs)) {
		_, _ = fmt.Fprintf(w, "  %-28s %s\n", verbs[name].usage, verbs[name].help)
	}
}

func flags(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return errUsage
	}
	return nil
}

func answer(e Env, v any) error {
	b, err := canon.Encode(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.Stdout, "%s\n", b)
	return err
}

// note writes a line for the person at the terminal; only [noteDanger]'s lines are read by a program.
func note(e Env, format string, a ...any) {
	_, _ = fmt.Fprintf(e.Stderr, "%s%s\n", hostanswer.NotePrefix, strings.TrimSpace(fmt.Sprintf(format, a...)))
}

// noteDanger writes a note that begins [hostanswer.DangerNote], by which `tlmaccess host push` and `tlmaccess local status` find a
// host that is rolled back or not safe.
func noteDanger(e Env, format string, a ...any) { note(e, hostanswer.DangerLead+format, a...) }
