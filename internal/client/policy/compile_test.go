package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/sshsigtest"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

func keyN(t *testing.T, n int) string {
	t.Helper()
	seed := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess policy test key "), uint32(n))) //nolint:gosec // n is a small test number
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func p384N(n int) string {
	s := sshsigtest.P384(fmt.Sprint("tlmaccess policy test key ", n))
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func p256Line(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func ents[V any](t *testing.T, pairs ...policydoc.Entry[V]) policydoc.Entries[V] {
	t.Helper()
	e, err := policydoc.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

const (
	buildAgentKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINY6O3agneXvVUDFvK48Phw+bTMoBmoVxadjTLf+FJ20 build-agent"
	ciKey         = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA2ClcBUxnnwKvqguPLKTgf62M9mJXZzDlLpUWBXfj3K ci-delegate"
	emergencyKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKTKf3zU18lcpP/0UXnWpjgZW7l0u1W4FgXkauRN0WR4 emergency-1"
)

func readExample(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

const (
	tenantA = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"
	tenantB = "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c"
)

func headSources(t *testing.T) Sources {
	return Sources{
		Tenant: tenantA, Version: 3, Previous: "sha256:" + strings.Repeat("ab", 32), Expires: 2_000_000_000,
		AdminKeys: policydoc.NewList(
			policydoc.AdminKey{Key: keyN(t, 1), Label: "laptop", Kind: "se"},
			policydoc.AdminKey{Key: keyN(t, 2), Label: "phone", Kind: "software"},
		),
		AdminThreshold:    2,
		ReadKeys:          policydoc.NewList(policydoc.ReadKey{Key: p384N(3), Device: "phone"}),
		RoutineCA:         keyN(t, 4),
		RoutineCAOperator: names.OperatorCustomer,
		CAHost:            policydoc.CAHost{Name: "ca.example.test", RelayKey: keyN(t, 5)},
		NarrowingKey:      keyN(t, 6),
		SyncKeys:          policydoc.NewList(p384N(7)),
		Services:          policydoc.Services{CoordinatorURL: "https://coord.example.test", CoordinatorPin: "sha256:" + strings.Repeat("0a", 32)},
	}
}

// Each fixture's document is written out by hand, because golden bytes from the compile itself would only agree with it.
func TestCompileHoldsEachFieldToItsSourceOfRecord(t *testing.T) {
	s := headSources(t)
	withSources := func(d policydoc.Doc) policydoc.Doc {
		d.Tenant, d.Version, d.Previous, d.Expires = s.Tenant, s.Version, s.Previous, s.Expires
		d.AdminKeys, d.AdminThreshold, d.ReadKeys = s.AdminKeys, s.AdminThreshold, s.ReadKeys
		d.RoutineCA, d.RoutineCAOperator, d.CAHost = s.RoutineCA, s.RoutineCAOperator, s.CAHost
		d.NarrowingKey, d.SyncKeys, d.Services = s.NarrowingKey, s.SyncKeys, s.Services
		return d
	}
	tests := []struct {
		name string
		file string
		want policydoc.Doc
	}{
		{"a file with no servers holds nothing of its own", "hosts: {}\n", withSources(policydoc.Doc{})},
		{"the worked example", readExample(t), withSources(policydoc.Doc{
			Hosts: ents(t,
				policydoc.Entry[policydoc.Host]{Name: "db1", Value: policydoc.Host{Target: "ops@db1.example.test", Sudo: true, Port: 2222, Tags: policydoc.NewList("db"), RootAccount: "rescue"}},
				policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{Target: "ops@web1.example.test", Sudo: true, Tags: policydoc.NewList("web")}},
			),
			Agents: ents(t, policydoc.Entry[policydoc.Agent]{Name: "build-agent", Value: policydoc.Agent{Key: buildAgentKey, From: "192.0.2.0/24"}}),
			Roles: ents(t,
				policydoc.Entry[policydoc.Role]{Name: "dba", Value: policydoc.Role{Account: "dba", SudoAs: ents(t, policydoc.Entry[policydoc.List[string]]{Name: "postgres", Value: policydoc.NewList("/usr/bin/pg_dump --schema-only")})}},
				policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy", Groups: policydoc.NewList("www-data"), Sudo: policydoc.NewList("/usr/bin/systemctl reload nginx")}},
			),
			Grants: policydoc.NewList(
				policydoc.Grant{Who: "owner", As: "ops", On: "*"},
				policydoc.Grant{Who: "build-agent", As: "deploy", On: "tag:web", TTL: 3600},
				policydoc.Grant{Who: "build-agent", As: "dba", On: "db1", TTL: 1800},
				policydoc.Grant{Who: "build-agent", As: "rescue", On: "db1", Approval: "required", Max: 1800},
				policydoc.Grant{Who: "build-agent", As: "root", On: "tag:web", Envelope: true, TTL: 900, Commands: policydoc.NewList("/usr/bin/id -un")},
			),
			Delegations: ents(t, policydoc.Entry[policydoc.Delegation]{Name: "ci", Value: policydoc.Delegation{
				Keys: policydoc.NewList(ciKey), Quorum: 1, Expires: 1803859200,
				Scope: policydoc.Scope{Hosts: policydoc.NewList("tag:web"), Kinds: policydoc.NewList("cert"), Accounts: policydoc.NewList("deploy"), Commands: policydoc.NewList("/usr/local/bin/deploy"), MaxTTL: 3600},
			}}),
			BreakGlass:       policydoc.NewList(emergencyKey),
			RoutineSyncHours: 24,
		})},
		{"the fields that the example leaves out", "hosts:\n  web1:\n    names: [web.example.test]\n    addrs: [192.0.2.7]\n    strict: true\n    roles:\n      deploy: {account: deploy, groups: [adm]}\n" +
			"agents:\n  a: {key: " + buildAgentKey + "}\nroles:\n  deploy: {account: deploy}\n" +
			"grants:\n  - {who: a, as: deploy, on: web1, command: /usr/local/bin/deploy}\n" +
			"delegations:\n  ci:\n    keys: [" + ciKey + "]\n    quorum: 1\n    expires: 2027-03-01T00:00:00Z\n    scope: {hosts: [web1], kinds: [cert], agents: [a]}\n", withSources(policydoc.Doc{
			Hosts: ents(t, policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{
				Names: policydoc.NewList("web.example.test"), Addrs: policydoc.NewList("192.0.2.7"), Strict: true,
				Roles: ents(t, policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy", Groups: policydoc.NewList("adm")}}),
			}}),
			Agents: ents(t, policydoc.Entry[policydoc.Agent]{Name: "a", Value: policydoc.Agent{Key: buildAgentKey}}),
			Roles:  ents(t, policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy"}}),
			Grants: policydoc.NewList(policydoc.Grant{Who: "a", As: "deploy", On: "web1", Command: "/usr/local/bin/deploy"}),
			Delegations: ents(t, policydoc.Entry[policydoc.Delegation]{Name: "ci", Value: policydoc.Delegation{
				Keys: policydoc.NewList(ciKey), Quorum: 1, Expires: 1803859200,
				Scope: policydoc.Scope{Hosts: policydoc.NewList("web1"), Kinds: policydoc.NewList("cert"), Agents: policydoc.NewList("a")},
			}}),
		})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, found := Decode([]byte(tt.file))
			if len(found) > 0 {
				t.Fatalf("decode: %v", strs(found))
			}
			_, got, err := Compile(f, s)
			if err != nil {
				t.Fatal(err)
			}
			want, err := policydoc.Encode(&tt.want)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("compiled:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestCheckReportsTheRefusalsOfTheCompileAtTheLineOfTheirField(t *testing.T) {
	manyNames := make([]string, 17)
	for i := range manyNames {
		manyNames[i] = fmt.Sprintf("alias%d.example.test", i)
	}
	agentKey := keyN(t, 20)
	tests := []struct {
		name   string
		file   string
		mod    func(*Sources)
		line   int
		reason string
	}{
		{"a host name outside its grammar", "hosts:\n  WEB_1:\n    target: ops@web1.example.test\n", nil, 2, "Name"},
		{"a key that is in the file and in the sources", "hosts: {}\nagents:\n  a: {key: " + keyN(t, 1) + "}\n", nil, 3, "Key"},
		{"a routine grant that names no role", "hosts:\n  web1: {}\nagents:\n  a: {key: " + agentKey + "}\ngrants:\n  - {who: a, as: nobody, on: web1}\n", nil, 6, "Invalid"},
		{"a new grant that gives the same access as another, at the first of the 2", sameAccessYAML(agentKey), nil, 8, "Invalid"},
		// operator reaches root on FreeBSD only, so a host of an unknown family is judged by every family's groups.
		{"a role in a group that reaches root on some OS family", "hosts:\n  web1: {}\nroles:\n  r: {account: deploy, groups: [operator]}\n", nil, 4, "RootGroup"},
		{"a list over its cap", "hosts:\n  web1: {names: [" + strings.Join(manyNames, ", ") + "]}\n", nil, 2, "Limit"},
		{"a field of the file that holds a name of the document", "hosts: {}\nroutine_sync_hours: 24\n", func(s *Sources) { s.SyncKeys = policydoc.List[string]{} }, 2, "Invalid"},
		{"a field that the file leaves out", "hosts:\n  web1: {}\nagents:\n  a: {key: " + agentKey + "}\ngrants:\n  - {who: a, as: root, on: web1, envelope: true}\n", nil, 6, "Invalid"},
		{"a field that the file spells differently from the document", "hosts:\n  web1: {}\nagents:\n  a: {key: " + agentKey + "}\nroles:\n  r: {account: deploy}\ngrants:\n  - who: a\n    as: r\n    on: web1\n    ttl: 5s\n", nil, 11, "Invalid"},
		{"a field that has another source of record", "hosts: {}\n", func(s *Sources) { s.AdminThreshold = 0 }, 1, "Invalid"},
		{"a delegation whose host is not in lower case", "hosts: {web1: {}}\ndelegations:\n" + hostDelegationYAML("web1", keyN(t, 21), "WEB1", "web1"), inTenant, 8, "Name"},
		{"a delegation whose host is not a host of the file", "hosts: {web1: {}}\ndelegations:\n" + hostDelegationYAML("s9", keyN(t, 21), "s9", "s9"), inTenant, 8, "Invalid"},
		{"a delegation of a host with 2 keys", "hosts: {web1: {}}\ndelegations:\n" + hostDelegationYAML("web1", keyN(t, 21)+", "+keyN(t, 22), "web1", "web1"), inTenant, 4, "Invalid"},
		{"2 delegations of 1 host", "hosts: {web1: {}}\ndelegations:\n" + hostDelegationYAML("a", keyN(t, 21), "web1", "web1") + hostDelegationYAML("b", keyN(t, 22), "web1", "web1"), inTenant, 14, "Invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := headSources(t)
			if tt.mod != nil {
				tt.mod(&s)
			}
			found := Check([]byte(tt.file), s, nil, Dismissals{})
			if len(found) != 1 || found[0].Line != tt.line || !strings.HasSuffix(found[0].Message, " ("+tt.reason+")") {
				t.Errorf("findings = %v, want 1 at line %d ending (%s)", strs(found), tt.line, tt.reason)
			}
		})
	}
}

func sameAccessYAML(agentKey string) string {
	return "hosts:\n  web1: {}\nagents:\n  a: {key: " + agentKey + "}\nroles:\n  r: {account: deploy}\ngrants:\n  - {who: a, as: r, on: web1}\n  - {who: a, as: r, on: web1, ttl: 1h}\n"
}

func TestCheckKeepsAPairOfGrantsThatTheHeadHolds(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*Sources)
	}{
		{"a head that holds the pair", func(s *Sources) {
			s.HeadGrants = policydoc.NewList(
				policydoc.Grant{Who: "a", As: "r", On: "web1"},
				policydoc.Grant{Who: "a", As: "r", On: "web1", TTL: policydoc.DefaultTTL},
			)
		}},
		{"the offline check's sources, which know no head", func(s *Sources) {
			offline, err := OwnerSources(keys.State{})
			if err != nil {
				t.Fatal(err)
			}
			s.HeadUnknown = offline.HeadUnknown
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := headSources(t)
			tc.mod(&s)
			if found := Check([]byte(sameAccessYAML(keyN(t, 20))), s, nil, Dismissals{}); len(found) != 0 {
				t.Errorf("findings = %v, want none", strs(found))
			}
		})
	}
}

func TestFileOfGivesBackEachFieldThatTheFileSetsOnADoc(t *testing.T) {
	f, doc := compileFile(t, readExample(t), nil)
	back := fileOf(doc)
	for i := range reflect.TypeFor[File]().NumField() {
		field := reflect.TypeFor[File]().Field(i)
		want, got := reflect.ValueOf(f).Field(i), reflect.ValueOf(back).Field(i)
		// The example is a managed account's, and only an account with no service has agent CA keys, which
		// TestAnAgentsCAKeyComesBackFromItsDelegation covers.
		if field.Name == "AgentCAKeys" {
			continue
		}
		if field.IsExported() && (want.IsZero() || !reflect.DeepEqual(want.Interface(), got.Interface())) {
			t.Errorf("fileOf gives back %v for %s, want the example's %v", got, field.Name, want)
		}
	}
}
