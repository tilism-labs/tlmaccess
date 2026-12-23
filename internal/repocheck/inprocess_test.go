package repocheck

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// processUses are the names through which code reaches the process that runs it, by package path. A call into the app runs
// in the app's own process, with an environment and streams of its own, so the code that a call reaches uses none of them.
var processUses = map[string][]string{
	"os": {"Setenv", "Unsetenv", "Clearenv", "Exit", "Getenv", "LookupEnv", "Environ", "ExpandEnv", "UserHomeDir",
		"UserConfigDir", "UserCacheDir", "Getwd", "Chdir", "Args", "Executable", "TempDir", "StartProcess", "Stdin", "Stdout",
		"Stderr"},
	"log": {"Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "Panicln", "Print", "Printf", "Println"},
	"log/slog": {"Debug", "DebugContext", "Info", "InfoContext", "Warn", "WarnContext", "Error", "ErrorContext", "Log",
		"LogAttrs", "Default", "SetDefault"},
	"fmt":           {"Print", "Printf", "Println"},
	"os/user":       {"Current"},
	"os/exec":       {"LookPath", "Command", "CommandContext"},
	"os/signal":     {"Notify", "NotifyContext"},
	"path/filepath": {"Abs"},
	"syscall":       {"Setenv", "Exit", "Getenv", "Environ", "Chdir", "Exec", "ForkExec"},
}

var tempDirUses = []string{"MkdirTemp", "CreateTemp"}

var builtinPrints = []string{"print", "println"}

type processUse struct {
	Rel  string
	Line int
	Func string
	Name string
}

func (u processUse) key() string { return u.Rel + " " + cmp.Or(u.Func, "package scope") + " " + u.Name }

func (u processUse) String() string {
	return fmt.Sprintf("%s:%d: %s in %s", u.Rel, u.Line, u.Name, cmp.Or(u.Func, "package scope"))
}

// processUsesOf finds a package by its import path, so a file that imports os under another name is still caught, and it finds a use that is not a call
// (`f := os.Exit`) as well.
func processUsesOf(rel string, src []byte) ([]processUse, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, 0)
	if err != nil {
		return nil, err
	}
	names, found := importNames(fset, rel, f, func(p string) bool { _, ok := processUses[p]; return ok })
	dirGiven := map[*ast.SelectorExpr]bool{}
	eachNode(f, func(fn string, n ast.Node) {
		if name := useAt(n, names, dirGiven); name != "" {
			found = append(found, processUse{Rel: rel, Line: fset.Position(n.Pos()).Line, Func: fn, Name: name})
		}
	})
	return found, nil
}

func importNames(fset *token.FileSet, rel string, f *ast.File, watched func(path string) bool) (map[string]string, []processUse) {
	names := map[string]string{}
	var dots []processUse
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if !watched(p) {
			continue
		}
		name := path.Base(p)
		if im.Name != nil {
			name = im.Name.Name
		}
		if name == "." {
			dots = append(dots, processUse{Rel: rel, Line: fset.Position(im.Pos()).Line, Name: "dot import of " + p})
		}
		names[name] = p
	}
	return names, dots
}

func eachNode(f *ast.File, visit func(fn string, n ast.Node)) {
	for _, decl := range f.Decls {
		fn := ""
		if d, ok := decl.(*ast.FuncDecl); ok {
			fn = funcName(d)
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			visit(fn, n)
			return true
		})
	}
}

// ast.Inspect visits a call before its function, so a call of a name of tempDirUses with a dir that is not "" puts the
// name in dirGiven before useAt sees it.
func useAt(n ast.Node, names map[string]string, dirGiven map[*ast.SelectorExpr]bool) string {
	switch n := n.(type) {
	case *ast.CallExpr:
		if id, ok := n.Fun.(*ast.Ident); ok && id.Obj == nil && slices.Contains(builtinPrints, id.Name) {
			return "builtin " + id.Name
		}
		if sel, ok := n.Fun.(*ast.SelectorExpr); ok && len(n.Args) > 0 && !isEmptyString(n.Args[0]) {
			dirGiven[sel] = true
		}
	case *ast.CompositeLit:
		if p, name := qualified(n.Type, names); p == "os/exec" && name == "Cmd" {
			return "os/exec.Cmd literal"
		}
	case *ast.SelectorExpr:
		switch p, name := qualified(n, names); {
		case p == "os" && slices.Contains(tempDirUses, name) && !dirGiven[n]:
			return "os." + name + " with no dir"
		case slices.Contains(processUses[p], name):
			return p + "." + name
		}
	}
	return ""
}

func qualified(x ast.Expr, names map[string]string) (pkg, name string) {
	sel, ok := x.(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", ""
	}
	return names[id.Name], sel.Sel.Name
}

func isEmptyString(x ast.Expr) bool {
	lit, ok := x.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	v, err := strconv.Unquote(lit.Value)
	return err == nil && v == ""
}

func funcName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	t := d.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if idx, ok := t.(*ast.IndexExpr); ok {
		t = idx.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + d.Name.Name
	}
	return d.Name.Name
}

func TestTheProcessUseRuleCatchesWhatItNames(t *testing.T) {
	rows := []struct {
		name string
		src  string
		want []string
	}{
		{"os.Setenv", `package p; import "os"; func f() { os.Setenv("A", "1") }`, []string{"x.go:1: os.Setenv in f"}},
		{"os under another name", `package p; import o "os"; func f() { o.Exit(1) }`, []string{"x.go:1: os.Exit in f"}},
		{"a method value at package scope", `package p; import "os"; var f = os.Exit`, []string{"x.go:1: os.Exit in package scope"}},
		{"a method", `package p; import "os"; type T struct{}; func (*T) m() { _ = os.Getenv("A") }`, []string{"x.go:1: os.Getenv in T.m"}},
		{"a dot import of os", `package p; import . "os"; func f() { _ = Getenv("A") }`, []string{"x.go:1: dot import of os in package scope"}},
		{"os.MkdirTemp with an empty dir", `package p; import "os"; func f() { _, _ = os.MkdirTemp("", "x") }`, []string{"x.go:1: os.MkdirTemp with no dir in f"}},
		{"os.CreateTemp with a dir", `package p; import "os"; func f(d string) { _, _ = os.CreateTemp(d, "x") }`, nil},
		{"an exec.Cmd literal", `package p; import "os/exec"; var c = &exec.Cmd{Path: "/bin/x"}`, []string{"x.go:1: os/exec.Cmd literal in package scope"}},
		{"the builtin println", `package p; func f() { println("x") }`, []string{"x.go:1: builtin println in f"}},
		{"a println that the file declares", `package p; func println(string) {}; func f() { println("x") }`, nil},
		{"fmt.Fprintf to a writer it was given", `package p; import ("fmt"; "io"); func f(w io.Writer) { fmt.Fprintf(w, "x") }`, nil},
		{"an Exit of another package", `package p; import "flag"; func f() { flag.Exit() }`, nil},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			uses, err := processUsesOf("x.go", []byte(r.src))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, u := range uses {
				got = append(got, u.String())
			}
			if !slices.Equal(got, r.want) {
				t.Errorf("got %q, want %q", got, r.want)
			}
		})
	}
}

const (
	notReached    = "not reached: no command that a call runs, which cmdtab marks InCall, reaches it"
	execTransport = "the exec transport, never used in a call"
	cliEntry      = "the command line's own entry (main or TilismRun), which a call does not enter"
)

// Every loc of these reasons is a file and the function in it that refuses, never a line, which any edit above it would
// move.
func refusedAt(loc string) string { return "refused under InProcess at " + loc }

func refusedInEveryMode(loc string) string { return "refused in every mode at " + loc }

func appCheckAt(loc string) string {
	return "the app's check in place of ssh-keygen under InProcess at " + loc
}

var callUsesAllowed = allowUses(map[string][]string{
	cliEntry: {
		"cmd/tlmaccess/archive.go TilismRun os.Getenv", "cmd/tlmaccess/archive.go TilismRun os.Stdin",
		"cmd/tlmaccess/archive.go TilismRun os.Stdout", "cmd/tlmaccess/archive.go TilismRun os.Stderr",
		"cmd/tlmaccess/main.go main os.Exit", "cmd/tlmaccess/main.go main os.Args", "cmd/tlmaccess/main.go main os.Getenv",
		"cmd/tlmaccess/main.go main os.Stdin",
		"cmd/tlmaccess/main.go main os.Stdout", "cmd/tlmaccess/main.go main os.Stderr",
	},
	notReached: {
		"internal/client/cmdtab/cacmds.go caUninstallHandler os.Environ",
		"internal/client/cmdtab/cacmds.go ownerSessionPublisher os.Executable",
		"internal/client/cmdtab/hostcmds.go hostAddOf os.Environ",
		"internal/client/cmdtab/hostremovecmd.go hostRemoveHandler os.Environ",
		"internal/client/cmdtab/logincmd.go loginHandler os.Executable",
		"internal/client/cmdtab/consolecmd.go consoleOver os/signal.NotifyContext",
		"internal/client/cmdtab/hostcmds.go hostAddHandler os.Executable",
		"internal/client/cmdtab/pushcmd.go hostPushHandler os.Executable",
		"internal/client/cmdtab/requestcmds.go keepApproval os.Executable",
		"internal/client/cmdtab/scancmds.go scanHandler os.Environ",
		"internal/client/cmdtab/scancmds.go inventoryHandler os.Environ",
		"internal/client/enrol/install.go checkScratch os.TempDir",
		"internal/client/enrol/install.go checkScratch path/filepath.Abs",
		"internal/client/keys/loginkey.go Admin.startLoginAgent os.Executable",
		"internal/client/local/local.go launch os/exec.CommandContext",
		"internal/client/ownerssh/ownerssh.go execute os/exec.CommandContext",
		"internal/daemon/daemon.go OpenVerifier os/exec.LookPath",
		"internal/daemon/daemon.go OpenVerifier path/filepath.Abs",
	},
	// init runs in a call only as `init owner --begin` or `--finish` with --json, `init --join-signin --begin` or `--finish`
	// with --json, or `init --device-token-file FILE ... --json`, which parseInit holds it to before any setup runs. Only
	// init's other forms reach these, and the commands that a call does not run.
	refusedAt("internal/client/machine/init.go callFormRefusal") + ", init's forms in a call": {
		"cmd/tlmaccess/main.go passwdHome os/user.Current",
		"internal/client/agentdir/sshfiles.go WriteSSHFiles os.Executable",
		"internal/client/keys/keygen.go Admin.runKeygen os/exec.CommandContext", "internal/client/keys/keygen.go Admin.runKeygen os.Environ",
		"internal/client/keys/setup.go Admin.execConfig os/exec.LookPath", "internal/client/keys/setup.go Admin.execConfig path/filepath.Abs",
		"internal/client/keys/recoverysetup.go Admin.appRecoveryKeys path/filepath.Abs",
		"internal/client/keys/recoverkey.go Admin.AppRecoveryKey path/filepath.Abs",
		"internal/ownerwarn/ownerwarn.go CanWrite os.UserHomeDir", "internal/ownerwarn/ownerwarn.go canWrite path/filepath.Abs",
	},
	refusedAt("internal/client/cmdtab/signincmds.go Call.signinInTerminal") + " and " + refusedAt("internal/client/machine/init.go callFormRefusal") + ", and " + notReached: {
		"internal/client/loopback/browser.go OpenBrowser os/exec.CommandContext",
	},
	appCheckAt("internal/client/publish/later.go Publisher.verifier") + ", or not reached through daemon.OpenVerifier": {
		"pkg/sshsig/openssh.go keygen.check os/exec.CommandContext",
	},
	refusedInEveryMode("internal/client/keys/readkey.go Admin.readKeyStore") + ", for a state with a read key and no store": {
		"internal/client/secretstore/systemdcreds.go systemdCreds.present os/exec.LookPath",
	},
	execTransport: {"internal/signer/transport.go execTransport.run os/exec.CommandContext"},
	refusedAt("internal/client/cmdtab/cmdtab.go Table.callRefusal") + ", after the skip of Stored under InProcess in cmd/tlmaccess/main.go run": {
		"internal/client/localstate/paths.go Resolve path/filepath.Abs",
	},
	appCheckAt("internal/client/publish/later.go Publisher.verifier"): {
		"internal/client/publish/later.go Publisher.verifier os/exec.LookPath",
		"internal/client/publish/later.go Publisher.verifier path/filepath.Abs",
	},
	refusedAt("internal/client/readagent/start.go StartAt"): {"internal/client/readagent/start.go launch os/exec.CommandContext"},
	refusedAt("internal/client/cmdtab/localafter.go Call.afterLocal"): {
		"internal/client/cmdtab/localafter.go Call.afterLocal os.Executable", "internal/client/cmdtab/localafter.go Call.pusher os.Environ",
	},
	refusedAt("internal/client/secretstore/systemdcreds.go systemdCreds.run"): {
		"internal/client/secretstore/systemdcreds.go systemdCreds.run os/exec.CommandContext",
		"internal/client/secretstore/systemdcreds.go systemdCreds.run os.Environ",
	},
	refusedAt("internal/signer/file.go ReadPassphrase") + ", or through machine.ReadSecret " + refusedAt("internal/client/machine/init.go callFormRefusal"): {
		"internal/signer/file.go PromptPassphrase os.Stdin", "internal/signer/file.go PromptPassphrase os.Stderr",
	},
	refusedAt("internal/signer/file.go ReadPassphrase"): {
		"internal/signer/file.go runAskpass os/exec.CommandContext", "internal/signer/file.go runAskpass os.Environ",
		"internal/client/keys/passphrasestore.go Admin.startReadAgent os.Executable",
	},
	refusedAt("internal/signer/signer.go LoadAsking"): {
		"internal/signer/file.go askPassphrase os.Stdin", "internal/signer/file.go askPassphrase os.Getenv",
		"internal/signer/sk.go skSigner.runAdd os/exec.CommandContext", "internal/signer/sk.go skSigner.runAdd os.Stdin",
		"internal/signer/sk.go skSigner.runAdd os.Environ", "internal/signer/sk.go skSigner.runAdd os.Getenv",
		"internal/signer/sk.go skSigner.runAdd os.Stderr",
		"internal/signer/sk.go skSigner.Sign os/exec.CommandContext", "internal/signer/sk.go skSigner.Sign os.Environ",
		"internal/signer/sk.go skSigner.Sign os.Stderr", "internal/signer/sk.go skSigner.Sign os.MkdirTemp with no dir",
	},
})

func allowUses(reasons map[string][]string) map[string]string {
	allowed := map[string]string{}
	for reason, keys := range reasons {
		for _, k := range keys {
			if _, ok := allowed[k]; ok {
				panic("repocheck: callUsesAllowed holds " + k + " twice")
			}
			allowed[k] = reason
		}
	}
	return allowed
}

// callScope is the code that a call into the app may run: every non-test Go file of each package that cmd/tlmaccess
// imports, and of cmd/tlmaccess itself. Files of every platform are read, whatever the host.
func callScope(t *testing.T) []string {
	t.Helper()
	dirs := moduleDirs(t, "./cmd/tlmaccess")
	var files []string
	for _, rel := range repoFiles(t) {
		if strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go") && slices.Contains(dirs, path.Dir(rel)) {
			files = append(files, rel)
		}
	}
	return files
}

func TestEveryProcessUseThatCmdTilismImportsIsOnTheCallAllowlist(t *testing.T) {
	tree := openTree(t)
	files := callScope(t)
	if len(files) < 300 {
		t.Fatalf("the scope is %d files, so the go list of cmd/tlmaccess's imports has gone stale", len(files))
	}
	unused := map[string]bool{}
	for k := range callUsesAllowed {
		unused[k] = true
	}
	for _, rel := range files {
		src, err := tree.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		uses, err := processUsesOf(rel, src)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		for _, u := range uses {
			if _, ok := callUsesAllowed[u.key()]; ok {
				delete(unused, u.key())
				continue
			}
			t.Errorf("%s: cmd/tlmaccess's TilismCall can reach this code, and a call runs in the app's process, so it never uses the environment, the directories or executable of the process, its standard streams, loggers or signals, or the PATH, starts a program, or ends the process. Take what it needs from getenv and the streams it is given, or refuse it under signer.InProcess and add %q to callUsesAllowed with the reason", u, u.key())
		}
	}
	for _, k := range slices.Sorted(maps.Keys(unused)) {
		t.Errorf("callUsesAllowed holds %q, which the code no longer has, so remove it", k)
	}
}
