// Package cmdtab is the tlmaccess command table and what reads it: the parser, the help text and the exit codes. The table
// is data, each entry only points at a hand-written handler, and feature packages never import this one.
package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/client/coordinator"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/signer"
)

const Description = "Tilism Access: the owner and agent command line"

type Set uint8

// The command sets. Plumbing is the agent machine's own helpers (ssh, hook, mcp), and Shared is what every machine has
// whatever its mode.
const (
	Owner Set = 1 << iota
	Agent
	Server
	Plumbing
	Shared
)

type Kind uint8

const (
	Bool Kind = iota
	String
	Int
)

type Flag struct {
	Name  string
	Kind  Kind
	Count int
	Value string
	Help  string
	// Repeat lets the flag come more than once, and [Call.Values] then holds every value in the order given. A flag without
	// it or KeepEvery keeps its last value, and [Call.Repeated] says that it came again.
	Repeat bool
	// KeepEvery has [Call.Values] hold every value in the order given, as Repeat does, of a flag that comes at most once but
	// whose every value the handler acts on before it refuses a repeat, such as a file that the run removes.
	KeepEvery bool
}

func (f Flag) arity() int {
	if f.Kind == Bool {
		return 0
	}
	return max(f.Count, 1)
}

type Raw uint8

// RawNone reads everything. RawGrammar reads only the global flags and leaves the rest, in order, to the handler,
// for commands with a grammar of their own such as init. RawPass leaves everything after the command name to the
// handler, for ssh, run, hook and mcp, which pass their arguments to another program.
const (
	RawNone Raw = iota
	RawGrammar
	RawPass
)

// Handler runs a command. A nil error is exit 0, and an *ExitError chooses the code.
type Handler func(ctx context.Context, c *Call) error

type Entry struct {
	Name    string
	Sets    Set
	Summary string
	Args    string
	Flags   []Flag
	Output  string
	Example string
	Hidden  bool
	Raw     Raw
	// InCall lets a call into the app ([signer.InProcess]) run the command, which Dispatch refuses for every other one. A
	// call has no process of its own, so mark a command only when no use of the process on its path is left that is not
	// allowed as not reached.
	InCall  bool
	Handler Handler
}

type Table []Entry

type Call struct {
	Entry    *Entry
	Table    Table
	Modes    Set
	Args     []string
	Raw      []string
	Machine  machine.Machine
	Admin    keys.Admin
	State    string
	AgentDir string
	Quiet    bool
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	flags    map[string][]string
	// repeated names each flag that was given again after its first time. [Call.Values] holds the last of a flag's values,
	// unless the flag is [Flag.Repeat] or [Flag.KeepEvery], so this is the only trace of the others.
	repeated    []string
	controlling func() bool
}

func (c *Call) Has(name string) bool { _, ok := c.flags[name]; return ok }

func (c *Call) Repeated(name string) bool { return slices.Contains(c.repeated, name) }

func (c *Call) Values(name string) []string { return c.flags[name] }

func (c *Call) Int(name string) int {
	if v := c.flags[name]; len(v) > 0 {
		n, _ := strconv.Atoi(v[0])
		return n
	}
	return 0
}

type Env struct {
	Modes Set
	// Machine is what the mode commands work on. Only they read it, so a table that has none of them takes the zero
	// value.
	Machine  machine.Machine
	Admin    keys.Admin
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	Terminal bool
	// ControllingTerminal is whether /dev/tty opens as a terminal. nil means [tty.Controlling], and only a test sets it, so
	// that no test depends on the terminal that runs it.
	ControllingTerminal func() bool
}

// Exit codes, the same for every command. exitCodes lists them with their meanings.
const (
	ExitDone    = 0
	ExitFailed  = 1
	ExitUsage   = 2
	ExitLook    = 3
	ExitWaiting = 4
	ExitDenied  = 5
	ExitExpired = 6
	ExitBusy    = 75
	ExitLocked  = 77
)

type exitInfo struct {
	code    int
	meaning string
}

// exitCodes is the one list of the codes. Dispatch accepts only these from a handler, and `help exit-codes` prints
// them. It is a function so that no caller can change the list.
func exitCodes() []exitInfo {
	return []exitInfo{
		{ExitDone, "done"},
		{ExitFailed, "error"},
		{ExitUsage, "usage error"},
		{ExitLook, "done, but something needs a look (an item refused inside a run that finished, drift, danger)"},
		{ExitWaiting, "still waiting (wait, and request without --wait, and publish of a change that needs more of your admin keys)"},
		{ExitDenied, "denied (your owner denied your request, or you declined an approval in your signing helper and so denied it)"},
		{ExitExpired, "expired"},
		{ExitBusy, "another tlmaccess command holds this machine's lock: try again when it ends"},
		{ExitLocked, "this device's read key is locked, before anything was changed: run tlmaccess key unlock"},
	}
}

// ExitError carries an exit code. A nil Err exits with the code and prints nothing.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

// Refusals of the parser. Each exits 2.
var (
	ErrUnknownCommand = errors.New("unknown command")
	ErrUnknownFlag    = errors.New("unknown flag")
	ErrFlagValue      = errors.New("bad flag value")
)

// Dispatch parses args against the table, runs the command, and returns the exit code. It is the only place a handler's
// error becomes a line on stderr and a code.
func Dispatch(ctx context.Context, t Table, env Env, args []string) int {
	p, err := t.parse(args)
	if err != nil {
		say(env.Stderr, "tlmaccess: %v\n", err)
		if errors.Is(err, ErrUnknownCommand) {
			t.writeHelp(env.Stderr, env.Modes)
		}
		return ExitUsage
	}
	if signer.InProcess(ctx) {
		if err := t.callRefusal(env, p, args); err != nil {
			say(env.Stderr, "tlmaccess: %v\n", err)
			return ExitUsage
		}
	}
	if code, asked := t.answerHelp(env, p); asked {
		return code
	}
	c := p.call
	c.Entry, c.Table, c.Modes, c.Machine, c.Admin = p.entry, t, env.Modes, env.Machine, env.Admin
	c.Stdin, c.Stdout, c.Stderr, c.controlling = env.Stdin, env.Stdout, env.Stderr, env.ControllingTerminal
	ctx = coordinator.WithLocal(ctx, c.localHandler)
	err = c.localRefusal()
	if err == nil {
		err = p.entry.Handler(ctx, &c)
	}
	if err == nil {
		err = c.afterLocal(ctx)
	}
	if msg := strings.TrimSpace(errText(err)); msg != "" {
		reportError(env.Stderr, runtime.GOOS, msg, env.Terminal)
	}
	return exitCode(err)
}

// callRefusal is why a call into the app ([signer.InProcess]) does not run what p holds, or nil when it runs it. A call
// runs only a command marked [Entry.InCall], and refuses a relative --state, --agent-dir, TLMACCESS_STATE or
// TLMACCESS_AGENT_DIR, which would resolve against the app's working directory. Dispatch asks it before any handler or help,
// so nothing of a call resolves a path first.
func (t Table) callRefusal(env Env, p *parsed, args []string) error {
	if p.entry == nil || !p.entry.InCall {
		return t.notInCall(args)
	}
	if name := localstate.Relative(env.Machine.Getenv, p.call.State, p.call.AgentDir); name != "" {
		return fmt.Errorf("a call into the app takes only an absolute path for its state, and %s is relative", name)
	}
	return nil
}

func (t Table) notInCall(what any) error {
	return fmt.Errorf("a call into the app runs only %s, and not %q", t.inCallNames(), what)
}

// handOff runs the command name of c's table with c, and holds it to the InCall mark that Dispatch holds c's own to, so
// that a call runs only what the table marks.
func (c *Call) handOff(ctx context.Context, name string) error {
	e := c.Table.find(name)
	switch {
	case e == nil:
		return fmt.Errorf("cmdtab: no command %s to hand %s to", name, c.Entry.Name)
	case signer.InProcess(ctx) && !e.InCall:
		return &ExitError{ExitUsage, c.Table.notInCall(name)}
	}
	return e.Handler(ctx, c)
}

func (t Table) inCallNames() string {
	var names []string
	for _, e := range t {
		if e.InCall {
			names = append(names, e.Name)
		}
	}
	return strings.Join(names, ", ")
}

func reportError(w io.Writer, goos, msg string, terminal bool) {
	say(w, "tlmaccess: %s\n", msg)
	if hint := LocalNetworkHint(goos, msg, terminal); hint != "" {
		say(w, "%s\n", hint)
	}
}

// answerHelp prints the help a parsed command line asked for, and reports whether it did. A noun with no command
// under it is a usage error, and so is anything but --help after it.
func (t Table) answerHelp(env Env, p *parsed) (code int, asked bool) {
	switch {
	case p.noun != "" && !p.help:
		say(env.Stderr, "tlmaccess: %s needs a command. Run tlmaccess help %s to list them.\n", p.noun, p.noun)
		return ExitUsage, true
	case p.noun != "":
		t.writeNoun(env.Stdout, p.noun)
	case p.entry == nil:
		t.writeHelp(env.Stdout, env.Modes)
	case p.help:
		t.writeEntry(env.Stdout, p.entry)
	default:
		return ExitDone, false
	}
	return ExitDone, true
}

// exitCode is the one place that turns a handler's error into a code. A busy lock is [ExitBusy] and a locked read key is
// [ExitLocked] whatever wraps them, so an adapter's ExitError can't hide them, and both promise that nothing was done.
func exitCode(err error) int {
	if err == nil {
		return ExitDone
	}
	if errors.Is(err, localstate.ErrBusy) {
		return ExitBusy
	}
	if errors.Is(err, keys.ErrReadKeyLocked) {
		return ExitLocked
	}
	var xe *ExitError
	if errors.As(err, &xe) && slices.ContainsFunc(exitCodes(), func(c exitInfo) bool { return c.code == xe.Code }) {
		return xe.Code
	}
	return ExitFailed
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (e *Entry) allFlags() []Flag {
	if e.Output == "" {
		return e.Flags
	}
	return append(slices.Clone(e.Flags), Flag{Name: "json", Kind: Bool, Help: "print the resource's fields as JSON"})
}

func say(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }

func (t Table) find(name string) *Entry {
	for i := range t {
		if t[i].Name == name {
			return &t[i]
		}
	}
	return nil
}
