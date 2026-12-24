package push

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/held"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/ownerssh"
	"github.com/tilism-labs/tlmaccess/internal/client/scan/scantest"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/wire"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

var errNoHead = errors.New("this device has not stored a verified policy yet")

func TestHostPushRefusesBeforeAnySSH(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(w *world)
		args   []string
		want   error
		wantIn string
	}{
		{name: "a server with no pin", setup: func(w *world) { delete(w.pins, "web1") }, args: []string{"web1"}, want: ErrNeedsLook,
			wantIn: "web1: not reached: not pinned on this device"},
		{name: "a target that is not user@host", setup: func(w *world) { w.hosts["web1"] = policydoc.Host{Target: "web1.example", Port: w.hosts["web1"].Port} },
			args: []string{"web1"}, want: ErrNeedsLook, wantIn: "web1: not reached: the target"},
		{name: "a hop list that makes the chain too long", setup: func(w *world) {
			w.hops = `{"version":1,"hops":{"web2":["web1"],"web3":["web2"],"web4":["web3"]}}`
		}, args: []string{"web4"}, want: ErrNeedsLook, wantIn: "web4: not reached: hops.json: "},
		{name: "a stored head that can't be read", setup: func(w *world) { w.headErr = errNoHead }, want: errNoHead, wantIn: "Run tlmaccess login"},
		{name: "a name that the head lacks", args: []string{"web9"}, wantIn: `the stored policy lists no server ["web9"]`},
		{name: "a name that is no server name", args: []string{"-oProxyCommand=touch"}, want: ErrUsage, wantIn: `"-oProxyCommand=touch" is not a server name`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t, "web1", "web2", "web3", "web4")
			w.keepGrants("web1", 1)
			if tt.setup != nil {
				tt.setup(w)
			}
			out, err := w.push(tt.args...)
			if tt.want != nil && !errors.Is(err, tt.want) || err == nil || !strings.Contains(out+err.Error(), tt.wantIn) {
				t.Errorf("host push %q = %v and printed %q, want %v and %q", tt.args, err, out, tt.want, tt.wantIn)
			}
			for name, s := range w.servers {
				if n := s.connections(); n != 0 {
					t.Errorf("%s was connected to %d times, want 0", name, n)
				}
			}
		})
	}
}

func lineKinds(t *testing.T, raw []byte) string {
	t.Helper()
	parsed, err := wire.ParsePush(raw)
	if err != nil || len(parsed.Lines) != 0 {
		t.Fatalf("the host's own reader refuses a push that was sent: %v, %v", err, parsed.Lines)
	}
	var b strings.Builder
	for _, e := range parsed.Items {
		if e.Kind == wire.KindGrants {
			b.WriteByte('G')
		} else {
			b.WriteByte('R')
		}
	}
	return b.String()
}

func sized(t *testing.T, kind wire.Kind, mark byte, size int) []byte {
	t.Helper()
	line := func(triplets, extra int) []byte {
		object := append([]byte{mark, 0, 0}, make([]byte, 3*triplets)...)
		raw, err := wire.Encode(wire.Envelope{Build: strings.Repeat("b", 1+extra), Kind: kind, Object: object})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	spare := size - len(line(0, 0))
	if spare < 0 {
		t.Fatalf("an envelope is at least %d bytes, and %d were asked", len(line(0, 0)), size)
	}
	raw := line(spare/4, spare%4)
	if len(raw) != size {
		t.Fatalf("the line has %d bytes, want %d", len(raw), size)
	}
	return raw
}

func document(t *testing.T, version uint8, size int) held.Document {
	t.Helper()
	d := held.Document{Version: uint64(version), Hash: fmt.Sprintf("sha256:%064x", version), Line: sized(t, wire.KindGrants, version, size)}
	if version > 1 {
		d.Previous = fmt.Sprintf("sha256:%064x", version-1)
	}
	return d
}

func record(t *testing.T, ts uint8) held.Record {
	t.Helper()
	return held.Record{ID: fmt.Sprintf("sha256:%064x", ts), TS: uint64(ts), Line: sized(t, wire.KindRevocation, ts, 300)}
}

func (w *world) deliver(chains map[string]held.Chain) (string, error) {
	w.t.Helper()
	p := w.pusher()
	in, err := w.prepare(p, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	for i, target := range in.targets {
		if c, ok := chains[target.name]; ok {
			in.targets[i].chain = c
		}
	}
	w.out.Reset()
	err = p.deliver(w.t.Context(), in)
	return w.out.String(), err
}

func TestPushPacksWhatOnePushCanHold(t *testing.T) {
	atCap := func(a int) int { return wire.MaxPush - 2 - a }
	records := func(n uint8) []held.Record {
		var out []held.Record
		for i := range n {
			out = append(out, record(t, i+1))
		}
		return out
	}
	tests := []struct {
		name  string
		chain func() held.Chain
		want  []string
	}{
		{"17 records", func() held.Chain { return held.Chain{Records: records(17)} }, []string{strings.Repeat("R", 16), "R"}},
		{"2 documents that fit in a push to its last byte", func() held.Chain {
			return held.Chain{Grants: []held.Document{document(t, 1, 4_400_000), document(t, 2, atCap(4_400_000))}}
		}, []string{"GG"}},
		{"2 documents that pass a push by 1 byte", func() held.Chain {
			return held.Chain{Grants: []held.Document{document(t, 1, 4_400_000), document(t, 2, atCap(4_400_000)+1)}}
		}, []string{"G", "G"}},
		{"2 documents with 1 parent and 1 version", func() held.Chain {
			a, b := document(t, 2, 1000), document(t, 2, 1001)
			return held.Chain{Grants: []held.Document{document(t, 1, 1000), a, b}}
		}, []string{"GG", "G"}},
		{"a record and a document, which the record goes before", func() held.Chain {
			return held.Chain{Grants: []held.Document{document(t, 1, 1000)}, Records: records(1)}
		}, []string{"RG"}},
		{"16 records and a document", func() held.Chain {
			return held.Chain{Grants: []held.Document{document(t, 1, 1000)}, Records: records(16)}
		}, []string{strings.Repeat("R", 16), "G"}},
		{"15 records and 3 documents", func() held.Chain {
			return held.Chain{Grants: []held.Document{document(t, 1, 1000), document(t, 2, 1000), document(t, 3, 1000)}, Records: records(15)}
		}, []string{strings.Repeat("R", 15) + "G", "GG"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t, "web1")
			out, err := w.deliver(map[string]held.Chain{"web1": tt.chain()})
			if !errors.Is(err, ErrNeedsLook) {
				t.Errorf("host push = %v and printed %q, want %v for a server that was sent something", err, out, ErrNeedsLook)
			}
			var got []string
			for _, p := range w.servers["web1"].pushes() {
				if len(p) > wire.MaxPush || p[len(p)-1] != '\n' {
					t.Errorf("a push of %d bytes was sent, which is over %d or does not end in a line end", len(p), wire.MaxPush)
				}
				got = append(got, lineKinds(t, p))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("the host received pushes of %q, want %q", got, tt.want)
			}
		})
	}
}

func TestHostPushReadsTheAnswerUnderItsCap(t *testing.T) {
	const hash = "sha256:b32bd5bdd96db970df9a288b8a0083345613e6cd11300e245a83b8e7ebdec7ff"
	tests := []struct {
		name  string
		reply reply
		want  []string
	}{
		{"an answer over its cap", reply{out: append([]byte(strings.Repeat("a", 65_536)), '\n')}, []string{"web1: failed", "longer than the cap"}},
		{"2 lines", reply{out: []byte(okAnswer + "\n" + okAnswer + "\n")}, []string{"web1: failed", "not exactly 1 line"}},
		{"no line end", reply{out: []byte(okAnswer)}, []string{"web1: failed", "not exactly 1 line"}},
		{"a refused text with a control character", answerOf(1, `{"applied":"","dangers":0,"grants":{"refused":1},"records":{},"refused":["x\u001b[31m"],"unread":0,"v":1}`),
			[]string{"web1: failed", "not a v1 answer"}},
		{"a status 1 with no answer", reply{stderr: "sudo: a password is required\n", status: 1}, []string{"web1: failed", `the host refused the push or never ran it: "sudo: a password is required"`}},
		{"a status 2", reply{status: 2}, []string{"web1: failed", "usage error"}},
		{"a status 3", reply{status: 3}, []string{"web1: failed", "status 3"}},
		{"ssh's own status", reply{stderr: "Connection closed\n", status: 255}, []string{"web1: failed", `"Connection closed"`}},
		{"a refused text is quoted", answerOf(1, `{"applied":"","dangers":0,"grants":{"refused":1},"records":{},"refused":["a \"b\" c"],"unread":0,"v":1}`),
			[]string{"grants 1 refused", `the host refused with "a \"b\" c"`, "web1: sent; its report can't be read"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t, "web1")
			w.servers["web1"].script = []reply{tt.reply}
			out, err := w.deliver(map[string]held.Chain{"web1": {Grants: []held.Document{document(t, 1, 1000)}}})
			if !errors.Is(err, ErrNeedsLook) {
				t.Errorf("host push = %v, want %v", err, ErrNeedsLook)
			}
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("the output is %q, want it to hold %q", out, want)
				}
			}
			if slices.Contains(tt.want, "web1: failed") {
				for _, want := range []string{"the host may have taken the push that was sent", "Run tlmaccess status web1 to read what it runs."} {
					if !strings.Contains(out, want) {
						t.Errorf("the output is %q, want it to hold %q, because the push was sent", out, want)
					}
				}
				if strings.Contains(out, "nothing was sent") || strings.Contains(out, "answered no push") {
					t.Errorf("the output is %q, but the host may have taken the push that was sent", out)
				}
			}
			if strings.ContainsRune(out, 0x1b) {
				t.Errorf("the output holds a control character of the host's text: %q", out)
			}
		})
	}
	t.Run("an answer with the applied document at the top and every tally accepted", func(t *testing.T) {
		w := newWorld(t, "web1")
		w.servers["web1"].script = []reply{answerOf(0, `{"applied":"`+hash+`","dangers":0,"grants":{"accepted":1},"records":{"accepted":1},"refused":[],"unread":0,"v":1}`)}
		chain := held.Chain{Grants: []held.Document{document(t, 1, 1000)}, Records: []held.Record{record(t, 1)}}
		out, err := w.deliver(map[string]held.Chain{"web1": chain})
		lower := strings.ToLower(out)
		if !errors.Is(err, ErrNeedsLook) || strings.Contains(lower, "applied") || strings.Contains(lower, "landed") || strings.Contains(lower, "done") ||
			!strings.Contains(out, "web1: sent; its report can't be read") {
			t.Errorf("host push = %v and printed %q, want %v and a server that is sent and not confirmed, in words that never say it applied", err, out, ErrNeedsLook)
		}
	})
}

func TestHostPushSaysNothingWasSentWhenSSHDoesNotStart(t *testing.T) {
	w := newWorld(t, "web1")
	w.keepGrants("web1", 1)
	t.Setenv("PATH", t.TempDir())
	out, err := w.push("web1")
	if !errors.Is(err, ErrNeedsLook) || !strings.Contains(out, "web1: nothing was sent: ssh failed") {
		t.Errorf("host push = %v and printed %q, want %v and a line that says nothing was sent", err, out, ErrNeedsLook)
	}
	if strings.Contains(out, "may have taken") || strings.Contains(out, "tlmaccess status") {
		t.Errorf("the output is %q, but no push was sent that the host could have taken", out)
	}
}

func TestHostPushSkipsWhatTheAnswerSaysIsApplied(t *testing.T) {
	answer := func(applied string) reply {
		return answerOf(0, `{"applied":"`+applied+`","dangers":0,"grants":{"accepted":1},"records":{},"refused":[],"unread":0,"v":1}`)
	}
	hashOf := func(version uint64) string { return fmt.Sprintf("sha256:%064x", version) }
	tests := []struct {
		name    string
		replies []reply
		want    []byte
	}{
		{"applied at version 2 of 3", []reply{answer(hashOf(2))}, []byte{1, 3}},
		{"an applied that no held document has", []reply{answer(hashOf(9))}, []byte{1, 2, 3}},
		{"an answer that repeats the first document each time", []reply{answer(hashOf(1))}, []byte{1, 2, 3}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t, "web1")
			w.servers["web1"].script = tt.replies
			chain := held.Chain{Grants: []held.Document{document(t, 1, 4_500_000), document(t, 2, 4_500_000), document(t, 3, 4_500_000)}}
			if out, err := w.deliver(map[string]held.Chain{"web1": chain}); !errors.Is(err, ErrNeedsLook) {
				t.Fatalf("host push = %v and printed %q, want %v", err, out, ErrNeedsLook)
			}
			var sent []byte
			for _, p := range w.servers["web1"].pushes() {
				parsed, err := wire.ParsePush(p)
				if err != nil || len(parsed.Items) != 1 {
					t.Fatalf("a push of %d bytes parsed as %d lines (%v), want 1 line", len(p), len(parsed.Items), err)
				}
				sent = append(sent, parsed.Items[0].Object[0])
			}
			if !slices.Equal(sent, tt.want) {
				t.Errorf("the host was sent versions %v, want %v", sent, tt.want)
			}
		})
	}
}

func TestHostPushRunsSSHWithTheOptionsAndEnvironmentOfTheOwnersTool(t *testing.T) {
	saved := scantest.FakeSSH(t, "printf '%s\\n' '"+okAnswer+"'")
	w := newWorld(t, "web1")
	w.grants = []policydoc.Grant{{Who: policydoc.OwnerWho, As: "alice", On: "web1"}}
	p := w.pusher("SSH_ASKPASS=/shell/askpass", "SSH_ASKPASS_REQUIRE=force", "LD_PRELOAD=/shell/preload.so")
	in, err := w.prepare(p, []string{"web1"})
	if err != nil {
		t.Fatal(err)
	}
	in.targets[0].chain = held.Chain{Grants: []held.Document{document(t, 1, 1000)}}
	if err := p.deliver(t.Context(), in); !errors.Is(err, ErrNeedsLook) {
		t.Fatalf("host push = %v, want %v", err, ErrNeedsLook)
	}
	want := append(append([]string{"-F", sshconfig.ConfigPath(w.paths.Owner)}, ownerssh.Options(t.Context(), p.Environ)...), "--", "ops@web1", enrol.ReceiveCommand)
	if got := strings.Split(strings.TrimSuffix(saved("argv"), "\n"), "\n"); !slices.Equal(got, want) {
		t.Errorf("ssh was given %q, want %q", got, want)
	}
	config, err := os.ReadFile(sshconfig.ConfigPath(w.paths.Owner))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(config), "\n    User alice\n") || strings.Contains(string(config), "    User ops\n") {
		t.Errorf("the config that the push wrote does not give web1 the owner's User alice:\n%s", config)
	}
	env := saved("env")
	for _, forbidden := range []string{"SSH_ASKPASS=", "LD_PRELOAD=", "SSH_ASKPASS_REQUIRE=force"} {
		if strings.Contains(env, forbidden) {
			t.Errorf("ssh ran with %s in its environment:\n%s", forbidden, env)
		}
	}
	if !strings.Contains(env, "SSH_ASKPASS_REQUIRE=never") {
		t.Errorf("ssh ran without SSH_ASKPASS_REQUIRE=never in its environment:\n%s", env)
	}
}

func TestHostPushRunsNoSSHUnderTheOwnerLock(t *testing.T) {
	w := newWorld(t, "web1", "web2")
	w.keepGrants("web1", 1)
	w.keepGrants("web2", 1)
	var mu sync.Mutex
	var tries int
	var busy []error
	for _, s := range w.servers {
		s.hook = func() {
			err := w.admin.LockedState(func(localstate.Paths, *keys.State) error { return nil })
			mu.Lock()
			defer mu.Unlock()
			tries++
			if err != nil {
				busy = append(busy, err)
			}
		}
	}
	if out, err := w.push(); !errors.Is(err, ErrNeedsLook) {
		t.Fatalf("host push = %v and printed %q, want %v", err, out, ErrNeedsLook)
	}
	if mu.Lock(); tries != 2 || len(busy) != 0 {
		t.Errorf("the hosts were asked %d times, and the owner lock was held when they were asked: %v", tries, busy)
	}
	mu.Unlock()
}

// A local push names every server that doesn't run the newest grants held for it, and gives the reset only to 1 that answered
// that it runs a document this device doesn't hold and counted 1 that it was sent as stale or refused. A server that runs an
// older held document, answered only deferred, or was sent nothing may still take another push.
func TestALocalPushToAServerWithoutTheOwnerLoginThatPushesUseSaysToResetItAndRunsNoSSH(t *testing.T) {
	w := newWorld(t, "web1", "web2")
	w.grants = []policydoc.Grant{{Who: policydoc.OwnerWho, As: "ops", On: "web2"}}
	w.keepGrants("web1", 1)
	p := w.pusher()
	p.Local = true
	w.out.Reset()
	err := p.Push(t.Context(), []string{"web1"})
	out := w.out.String()
	if !errors.Is(err, ErrNeedsLook) || !strings.Contains(out, "web1: not reached: your policy gives you no login there as ops") || !strings.Contains(out, resetSteps) {
		t.Errorf("host push web1 = %v and printed %q, want %v and the reset", err, out, ErrNeedsLook)
	}
	server, ok := w.servers["web1"]
	if !ok || server == nil {
		t.Fatal("no server web1")
	}
	if n := server.connections(); n != 0 {
		t.Errorf("web1 was connected to %d times, want 0", n)
	}
}

func TestALocalPushNamesTheServersBehindAndResetsOnlyThoseAhead(t *testing.T) {
	w := newWorld(t, "ahead", "current", "older", "deferred", "unread")
	w.grants = []policydoc.Grant{{Who: policydoc.OwnerWho, As: "ops", On: "*"}}
	hashOf := func(version uint64) string { return fmt.Sprintf("sha256:%064x", version) }
	answer := func(code uint32, applied, grants string) []reply {
		return []reply{answerOf(code, `{"applied":"`+applied+`","dangers":0,"grants":`+grants+`,"records":{},"refused":[],"unread":0,"v":1}`)}
	}
	for name, script := range map[string][]reply{
		"ahead":    answer(1, hashOf(9), `{"stale":2}`),
		"current":  answer(0, hashOf(2), `{"accepted":1,"stale":1}`),
		"older":    answer(1, hashOf(1), `{"refused":1,"stale":1}`),
		"deferred": answer(1, hashOf(9), `{"deferred":2}`),
	} {
		server, ok := w.servers[name]
		if !ok || server == nil {
			t.Fatalf("no server %s", name)
		}
		server.script = script
	}
	chain := held.Chain{Grants: []held.Document{document(t, 1, 1000), document(t, 2, 1000)}}
	p := w.pusher()
	p.Local = true
	in, err := w.prepare(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range in.targets {
		in.targets[i].chain = chain
		if in.targets[i].name == "unread" {
			in.targets[i].loadErr = errors.New("the held files can't be read")
		}
	}
	w.out.Reset()
	if err := p.deliver(t.Context(), in); !errors.Is(err, ErrNeedsLook) {
		t.Errorf("host push = %v, want %v", err, ErrNeedsLook)
	}
	out := w.out.String()
	for _, want := range []string{"ahead, deferred, older, unread don't run your current policy", "ahead runs a policy that this device doesn't hold"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output is %q, want it to hold %q", out, want)
		}
	}
	for _, name := range []string{"current", "older", "deferred", "unread"} {
		if strings.Contains(out, name+" runs a policy that this device doesn't hold") || strings.Contains(out, ", "+name+" runs a policy") {
			t.Errorf("the output gives %s the reset: %q", name, out)
		}
	}
}

func TestHostPushCases(t *testing.T) {
	refusedAnswer := answerOf(1, `{"applied":"","dangers":1,"grants":{"refused":1},"records":{},"refused":["REFUSAL_CHAIN"],"unread":0,"v":1}`)
	tests := []struct {
		name   string
		setup  func(w *world)
		args   []string
		want   error
		lines  []string
		pushed map[string]int
	}{
		{name: "no server named, a chain for 1 and a tenant record that both get",
			setup: func(w *world) {
				w.keepGrants("web1", 1, 2)
				w.keepRecord(10)
			},
			want: ErrNeedsLook, pushed: map[string]int{"web1": 1, "web2": 1},
			lines: []string{"web1: sent; its report can't be read: ", "  sent 2 sets of access rules and 1 record. The host's answer says grants 1 accepted; records none.",
				"web2: sent; not confirmed, because this device holds no access rules for it", "  sent 0 sets of access rules and 1 record."}},
		{name: "2 servers named, the order given, and 1 named twice",
			setup: func(w *world) { w.keepGrants("web1", 1); w.keepGrants("web2", 1) }, args: []string{"web2", "web1", "web2"},
			want: ErrNeedsLook, pushed: map[string]int{"web1": 1, "web2": 1}, lines: []string{"web2: sent; ", "  sent 1 set of access rules", "web1: sent; ", "  sent 1 set of access rules"}},
		{name: "a server with nothing held is left alone", setup: func(w *world) { w.keepGrants("web2", 1) },
			want: ErrNeedsLook, pushed: map[string]int{"web1": 0, "web2": 1}, lines: []string{"web1: nothing is held for it", "web2: sent; ", "  sent 1 set of access rules"}},
		{name: "nothing held for any server is no reason to look", want: nil, pushed: map[string]int{"web1": 0, "web2": 0},
			lines: []string{"web1: nothing is held for it", "web2: nothing is held for it"}},
		{name: "the host refuses a document and answers with exit 1", setup: func(w *world) {
			w.keepGrants("web1", 1)
			w.servers["web1"].script = []reply{refusedAnswer}
		}, args: []string{"web1"}, want: ErrNeedsLook, pushed: map[string]int{"web1": 1},
			lines: []string{"grants 1 refused; records none; 1 danger lines.", `  the host refused with "REFUSAL_CHAIN"`}},
		{name: "a server that fails ends its own line, and the next is sent", setup: func(w *world) {
			w.keepGrants("web1", 1)
			w.keepGrants("web2", 1)
			w.servers["web1"].script = []reply{{stderr: "Connection closed by host\n", status: 255}}
		}, want: ErrNeedsLook, pushed: map[string]int{"web1": 1, "web2": 1},
			lines: []string{`web1: failed, and the host may have taken the push that was sent: ssh failed (exit status 255): "Connection closed by host". Run tlmaccess status web1`,
				"web2: sent; ", "  sent 1 set of access rules"}},
		{name: "a held file that does not read is named and the rest is sent", setup: func(w *world) {
			w.keepGrants("web1", 1)
			w.plantHeld("web1", "2.json")
		}, args: []string{"web1"}, want: ErrNeedsLook, pushed: map[string]int{"web1": 1},
			lines: []string{"web1: sent; ", "  sent 1 set of access rules", `  not sent: "`}},
		{name: "a server whose held files were all skipped says so and names them", setup: func(w *world) {
			w.plantHeld("web1", "1.json")
			w.keepGrants("web2", 1)
		}, want: ErrNeedsLook, pushed: map[string]int{"web1": 0, "web2": 1},
			lines: []string{"web1: nothing was sent, because every file held for it was skipped (the reasons are below)", `  not sent: "`,
				"web2: sent; ", "  sent 1 set of access rules"}},
		{name: "a server whose held store can't be listed is sent nothing, and the next is sent", setup: func(w *world) {
			w.keepGrants("web2", 1)
			if err := os.MkdirAll(filepath.Join(w.paths.Owner, "held", "grants"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(w.paths.Owner, "held", "grants", "web1"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: ErrNeedsLook, pushed: map[string]int{"web1": 0, "web2": 1},
			lines: []string{"web1: nothing was sent, because what this device holds for it can't be read: held: ", "web2: sent; ", "  sent 1 set of access rules"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t, "web1", "web2")
			if tt.setup != nil {
				tt.setup(w)
			}
			out, err := w.push(tt.args...)
			if !errors.Is(err, tt.want) && (tt.want != nil || err != nil) {
				t.Errorf("host push = %v and printed %q, want %v", err, out, tt.want)
			}
			rest := out
			for _, line := range tt.lines {
				i := strings.Index(rest, line)
				if i < 0 {
					t.Fatalf("the output is %q, want it to hold %q after the lines before it", out, line)
				}
				rest = rest[i+len(line):]
			}
			for name, want := range tt.pushed {
				if got := len(w.servers[name].pushes()); got != want {
					t.Errorf("%s was sent %d pushes, want %d", name, got, want)
				}
				for _, command := range w.servers[name].ran() {
					if command != enrol.ReceiveCommand {
						t.Errorf("%s was asked to run %q, want %q", name, command, enrol.ReceiveCommand)
					}
				}
			}
		})
	}
}
