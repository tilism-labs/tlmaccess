package policy

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/pkg/names"
)

const (
	botKey   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINY6O3agneXvVUDFvK48Phw+bTMoBmoVxadjTLf+FJ20"
	otherKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA2ClcBUxnnwKvqguPLKTgf62M9mJXZzDlLpUWBXfj3K"
)

func TestRemoveAgentTakesOutTheAgentAndItsGrantsOnly(t *testing.T) {
	tests := []struct {
		name       string
		file       string
		wantAgents []string
		wantGrants int
		wantErr    error
	}{
		{"an agent among others", "# my servers\nhosts: {web1: {}}\nroles:\n  deploy: {account: deploy}\nagents:\n  bot: {key: " + botKey + "}\n  other: {key: " + otherKey + "}\ngrants:\n  - {who: bot, as: deploy, on: web1}\n  - {who: other, as: deploy, on: web1}\n  - {who: owner, as: deploy, on: web1}\n",
			[]string{"other"}, 2, nil},
		{"the last agent, which empties 2 sections", "hosts: {web1: {}}\nroles:\n  deploy: {account: deploy}\nagents:\n  bot: {key: " + botKey + "}\ngrants:\n  - {who: bot, as: deploy, on: web1}\n",
			nil, 0, nil},
		{"an agent that the file has not", "hosts: {web1: {}}\nagents:\n  other: {key: " + otherKey + "}\n", nil, 0, ErrNoSuchAgent},
		{"a file with no agents", "hosts: {web1: {}}\n", nil, 0, ErrNoSuchAgent},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RemoveAgent([]byte(tc.file), "bot")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("RemoveAgent = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			f, found := Decode(got)
			if len(found) != 0 {
				t.Fatalf("the result does not read as a policy file: %v\n%s", found, got)
			}
			var agents []string
			for a := range f.Agents.All() {
				agents = append(agents, a.Name)
			}
			if !slices.Equal(agents, tc.wantAgents) || f.Grants.Len() != tc.wantGrants {
				t.Errorf("the result holds the agents %v and %d grants, want %v and %d\n%s", agents, f.Grants.Len(), tc.wantAgents, tc.wantGrants, got)
			}
			if strings.Contains(tc.file, "# my servers") && !strings.Contains(string(got), "# my servers") {
				t.Errorf("the comment was dropped:\n%s", got)
			}
		})
	}
}

func TestRemoveHostTakesOutTheServerItsGrantsAndItsDelegationOnly(t *testing.T) {
	const hostDelegation = "delegations:\n  web1-host:\n    keys: [" + botKey + "]\n    quorum: 1\n    expires: 2031-01-01T00:00:00Z\n    scope: {hosts: [web1], kinds: [cert]}\n    host: web1\n"
	const sharedDelegation = "  ci:\n    keys: [" + otherKey + "]\n    quorum: 1\n    expires: 2031-01-01T00:00:00Z\n    scope: {hosts: [%s], kinds: [cert], accounts: [deploy]}\n"
	roles := "roles:\n  deploy: {account: deploy}\n"
	tests := []struct {
		name        string
		file        string
		wantHosts   []string
		wantGrants  int
		wantDelegs  int
		wantErr     error
		wantInError []string
	}{
		{name: "a server among others, with its grants and its own delegation", wantHosts: []string{"db1"}, wantGrants: 1, wantDelegs: 0,
			file: "# my servers\nhosts: {web1: {tags: [web]}, db1: {}}\n" + roles + "grants:\n  - {who: owner, as: deploy, on: web1}\n  - {who: owner, as: deploy, on: db1}\n" + hostDelegation},
		{name: "the last server, which leaves hosts as an empty mapping", wantHosts: nil, wantGrants: 0, wantDelegs: 0,
			file: "hosts: {web1: {}}\n" + roles + "grants:\n  - {who: owner, as: deploy, on: web1}\n"},
		{name: "a tag that another server carries too", wantHosts: []string{"db1"}, wantGrants: 1, wantDelegs: 0,
			file: "hosts: {web1: {tags: [web]}, db1: {tags: [web]}}\n" + roles + "grants:\n  - {who: owner, as: deploy, on: \"tag:web\"}\n"},
		{name: "a server that the file has not", file: "hosts: {db1: {}}\n", wantErr: ErrNoSuchHost},
		{name: "a delegation of another that lists the server in its scope", wantErr: ErrHostNamed, wantInError: []string{`the delegation "ci" lists it in scope.hosts`},
			file: "hosts: {web1: {}, db1: {}}\n" + roles + "delegations:\n" + strings.Replace(sharedDelegation, "%s", "web1", 1)},
		{name: "a tag that only the server carries, which a grant names", wantErr: ErrHostNamed, wantInError: []string{"a grant is on tag:web, which only it carries"},
			file: "hosts: {web1: {tags: [web]}, db1: {}}\n" + roles + "grants:\n  - {who: owner, as: deploy, on: \"tag:web\"}\n"},
		{name: "a tag that only the server carries, which a delegation's scope names", wantErr: ErrHostNamed, wantInError: []string{`the delegation "ci" lists tag:web in scope.hosts`},
			file: "hosts: {web1: {tags: [web]}, db1: {}}\n" + roles + "delegations:\n" + strings.Replace(sharedDelegation, "%s", `"tag:web"`, 1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RemoveHost([]byte(tc.file), "web1")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("RemoveHost = %v, want %v", err, tc.wantErr)
			}
			for _, place := range tc.wantInError {
				if !strings.Contains(err.Error(), place) {
					t.Errorf("the error %q does not name %q", err, place)
				}
			}
			if tc.wantErr != nil {
				return
			}
			f, found := Decode(got)
			if len(found) != 0 {
				t.Fatalf("the result does not read as a policy file: %v\n%s", found, got)
			}
			var hosts []string
			for h := range f.Hosts.All() {
				hosts = append(hosts, h.Name)
			}
			if !slices.Equal(hosts, tc.wantHosts) || f.Grants.Len() != tc.wantGrants || f.Delegations.Len() != tc.wantDelegs {
				t.Errorf("the result holds the hosts %v, %d grants and %d delegations, want %v, %d and %d\n%s", hosts, f.Grants.Len(), f.Delegations.Len(), tc.wantHosts, tc.wantGrants, tc.wantDelegs, got)
			}
			if strings.Contains(tc.file, "# my servers") && !strings.Contains(string(got), "# my servers") {
				t.Errorf("the comment was dropped:\n%s", got)
			}
		})
	}
}

func TestAddHostAddsTheServerOnceAndLeavesTheRestOfTheFile(t *testing.T) {
	tests := []struct {
		name       string
		file       string
		wantTarget string
		wantHosts  []string
		wantErr    error
		unchanged  bool
	}{
		{"a file with no servers", "hosts: {}\n", "root@web2.example.com", []string{"web2"}, nil, false},
		{"a server among others, with a comment", "# my servers\nhosts:\n  web1: {target: root@web1.example.com}\nroles:\n  deploy: {account: deploy}\n", "root@web2.example.com", []string{"web1", "web2"}, nil, false},
		{"a server that the file names, with another target", "hosts:\n  web2: {target: deploy@elsewhere.example.com}\n", "deploy@elsewhere.example.com", []string{"web2"}, nil, true},
		{"a file with no hosts section", "roles:\n  deploy: {account: deploy}\n", "", nil, ErrNoHosts, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AddHost([]byte(tc.file), "web2", "root@web2.example.com")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AddHost = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if tc.unchanged && string(got) != tc.file {
				t.Errorf("a file that names the server was changed:\n%s", got)
			}
			f, found := Decode(got)
			if len(found) != 0 {
				t.Fatalf("the result does not read as a policy file: %v\n%s", found, got)
			}
			var hosts []string
			for h := range f.Hosts.All() {
				hosts = append(hosts, h.Name)
			}
			web2, _ := f.Hosts.Get("web2")
			if !slices.Equal(hosts, tc.wantHosts) || web2.Target != tc.wantTarget {
				t.Errorf("the result holds the servers %v and web2's target %q, want %v and %q\n%s", hosts, web2.Target, tc.wantHosts, tc.wantTarget, got)
			}
			if strings.Contains(tc.file, "# my servers") && !strings.Contains(string(got), "# my servers") {
				t.Errorf("the comment was dropped:\n%s", got)
			}
		})
	}
}

func TestAddJoinedHostWritesExactlyTheConfirmedEntry(t *testing.T) {
	for _, tc := range []struct {
		name, file, target string
		addrs              []string
		wantErr            error
	}{
		{name: "addresses and a target", file: "# my servers\nhosts:\n  web1: {target: root@web1.example.com}\n", addrs: []string{"10.0.0.12", "2001:db8::12"}, target: "alice@10.0.0.12"},
		{name: "addresses and no target", file: "hosts: {}\n", addrs: []string{"10.0.0.12"}},
		{name: "a server that the file names", file: "hosts:\n  db2: {addrs: [10.0.0.12]}\n", addrs: []string{"10.0.0.12"}, wantErr: ErrHostExists},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AddJoinedHost([]byte(tc.file), "db2", tc.addrs, tc.target)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AddJoinedHost = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			f, found := Decode(got)
			db2, named := f.Hosts.Get("db2")
			var addrs []string
			for _, a := range db2.Addrs.All() {
				addrs = append(addrs, a)
			}
			if len(found) != 0 || !named || !slices.Equal(addrs, tc.addrs) || db2.Target != tc.target || db2.Names.Len()+db2.Tags.Len() != 0 {
				t.Fatalf("db2 is not the confirmed entry: %v\n%s", found, got)
			}
			if _, kept := f.Hosts.Get("web1"); strings.Contains(tc.file, "web1") && !kept {
				t.Errorf("the other server was dropped:\n%s", got)
			}
			if strings.Contains(tc.file, "# my servers") && !strings.Contains(string(got), "# my servers") {
				t.Errorf("the comment was dropped:\n%s", got)
			}
		})
	}
}

func TestSetRootAccountWritesTheAccountOnlyWhereTheFileNamesNoOther(t *testing.T) {
	for _, tc := range []struct {
		name      string
		file      string
		wantErr   error
		unchanged bool
	}{
		{name: "an entry that host add wrote", file: "# my servers\nhosts:\n  web2: {target: deploy@web2.example.com}\n"},
		{name: "an entry with the account already", file: "hosts:\n  web2: {target: deploy@web2.example.com, root_account: tlmaccess-root}\n", unchanged: true},
		{name: "an entry with another root account", file: "hosts:\n  web2: {target: deploy@web2.example.com, root_account: admin}\n", wantErr: ErrOtherRootAccount},
		{name: "a file with no entry for the host", file: "hosts:\n  web1: {}\n", wantErr: ErrNoSuchHost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SetRootAccount([]byte(tc.file), "web2", "tlmaccess-root")
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil) != (err == nil) {
				t.Fatalf("SetRootAccount = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			f, found := Decode(got)
			web2, _ := f.Hosts.Get("web2")
			if len(found) != 0 || web2.RootAccount != "tlmaccess-root" || web2.Target != "deploy@web2.example.com" || tc.unchanged && string(got) != tc.file ||
				strings.Contains(tc.file, "# my servers") && !strings.Contains(string(got), "# my servers") {
				t.Errorf("SetRootAccount wrote\n%s\nwant web2 with its target and the root account tlmaccess-root, the comment kept, and no change for unchanged %v", got, tc.unchanged)
			}
		})
	}
}

func TestAddAgentRefusesANameItMustNotTake(t *testing.T) {
	const file = "hosts: {web1: {}}\nagents:\n  bot: {key: " + botKey + "}\n"
	tests := []struct {
		name     string
		file     string
		agent    string
		key      string
		wantErr  error
		wantText string
	}{
		{"an agent that the file has", file, "bot", otherKey, ErrAgentExists, "already has"},
		{"a name that no agent may have", file, "Bad", otherKey, ErrAgentName, "not a name"},
		{"no key", file, "other", "", names.ErrKey, "the key of the agent"},
		{"an empty agents mapping", "hosts: {web1: {}}\nagents: {}\n", "bot", botKey, nil, "agents can't be {}"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AddAgent([]byte(tc.file), tc.agent, tc.key, "")
			if err == nil || got != nil || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) || !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("AddAgent = %q, %v, want no bytes and an error that says %q and wraps %v", got, err, tc.wantText, tc.wantErr)
			}
		})
	}
}

func TestAddAgentWritesOnlyWhatReadsBack(t *testing.T) {
	const hosts = "hosts: {web1: {}}\nroles:\n  deploy: {account: deploy}\n"
	tests := []struct {
		name       string
		file       string
		wantAgents []string
		wantText   string
	}{
		{"a file with a comment and no agents section", "# my servers\n" + hosts, []string{"bot"}, "# my servers"},
		{"a flow mapping that has an agent", hosts + "agents: {other: {key: " + otherKey + "}}\n", []string{"bot", "other"}, ""},
		{"a block with another agent and a comment", hosts + "agents:\n  # the CI robot\n  other: {key: " + otherKey + "}\n", []string{"bot", "other"}, "# the CI robot"},
		{"grants written ahead for the agent", hosts + "grants:\n  - {who: bot, as: deploy, on: web1}\n", []string{"bot"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before, found := Decode([]byte(tc.file))
			if len(found) != 0 {
				t.Fatalf("the row's own file does not read: %v", found)
			}
			got, err := AddAgent([]byte(tc.file), "bot", botKey, "")
			if err != nil {
				t.Fatalf("AddAgent: %v", err)
			}
			after, found := Decode(got)
			if len(found) != 0 {
				t.Fatalf("the result does not read as a policy file: %v\n%s", found, got)
			}
			var agents []string
			for a := range after.Agents.All() {
				agents = append(agents, a.Name)
			}
			bot, _ := after.Agents.Get("bot")
			if !slices.Equal(agents, tc.wantAgents) || bot.Key != botKey || bot.From != "" {
				t.Errorf("the result holds the agents %v and bot is %+v, want %v and bot with the key alone\n%s", agents, bot, tc.wantAgents, got)
			}
			if !reflect.DeepEqual(before.Hosts, after.Hosts) || !reflect.DeepEqual(before.Roles, after.Roles) || !reflect.DeepEqual(before.Grants, after.Grants) {
				t.Errorf("a section other than agents changed:\n%s", got)
			}
			if !strings.Contains(string(got), tc.wantText) {
				t.Errorf("the comment %q was dropped:\n%s", tc.wantText, got)
			}
		})
	}
	for name, out := range map[string]string{
		"no agent":                 hosts,
		"another key":              hosts + "agents: {bot: {key: " + otherKey + "}}\n",
		"a field besides the key":  hosts + "agents: {bot: {key: " + botKey + ", from: 192.0.2.0/24}}\n",
		"an agent more than meant": hosts + "agents: {bot: {key: " + botKey + "}, other: {key: " + otherKey + "}}\n",
		"a file that is no policy": hosts + "agents: [bot]\n",
	} {
		t.Run("a result with "+name+" is refused", func(t *testing.T) {
			if err := agentReadsBack([]byte(out), 1, "bot", botKey, ""); err == nil {
				t.Errorf("agentReadsBack accepted\n%s", out)
			}
		})
	}
}

func TestAgentNamedAnswersFromTheAgentsMapping(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		want    bool
		wantErr string
	}{
		{name: "an agent that the file has", file: "hosts: {}\nagents:\n  bot: {key: " + botKey + "}\n", want: true},
		{name: "an entry that says nothing", file: "hosts: {}\nagents: {bot: {}}\n", want: true},
		{name: "only another agent, whose key line and comment name this one", file: "hosts: {}\nagents:\n  # bot\n  other: {key: " + otherKey + " bot}\n"},
		{name: "a host and a role of that name", file: "hosts: {bot: {}}\nroles:\n  bot: {account: deploy}\n"},
		{name: "no agents section", file: "hosts: {}\n"},
		{name: "a file that does not read", file: "hosts: [\n", wantErr: "does not read"},
		{name: "a file that parses and has a finding, which AddAgent refuses", file: "hosts: {}\nagents: {}\n", wantErr: "agents can't be {}"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AgentNamed([]byte(tc.file), "bot")
			if got != tc.want || (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("AgentNamed = %v, %v, want %v and an error that says %q", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestAddRoutineGrantsWritesNoGrantThatTheFileGivesAlready(t *testing.T) {
	file := "hosts: {web1: {}}\nroles: {r: {account: deploy}}\ngrants:\n  - {who: a, as: r, on: web1, ttl: 1h}\n"
	for _, tc := range []struct {
		name, file string
		ttl        uint64
		unchanged  bool
		wantErr    string
	}{
		{"an untimed give over a 1h line", file, 0, true, ""},
		{"a give of 30 minutes over a 1h line", file, 1800, false, ""},
		{"a file whose grant does not decode", strings.Replace(file, "ttl:", "tll:", 1), 0, false, "does not read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AddRoutineGrants([]byte(tc.file), "a", "r", []string{"web1"}, tc.ttl)
			if tc.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("AddRoutineGrants = %v, want an error saying %q", err, tc.wantErr)
				}
				return
			}
			if unchanged := string(got) == tc.file; unchanged != tc.unchanged {
				t.Errorf("the file is unchanged: %t, want %t\n%s", unchanged, tc.unchanged, got)
			}
		})
	}
}

func TestAddOwnerGrantWritesOneGrantForOneServerAndLeavesTheRestOfTheFile(t *testing.T) {
	tests := []struct {
		name          string
		file          string
		account, host string
		wantGrants    []string
		wantErr       error
		unchanged     bool
	}{
		{"a file with no grants", "hosts: {db1: {root_account: rescue}}\n", "rescue", "db1", []string{"owner rescue db1"}, nil, false},
		{"grants that the owner has, with a comment", "# my servers\nhosts: {db1: {root_account: rescue}, web1: {}}\ngrants:\n  - {who: owner, as: deploy, on: web1}\n", "rescue", "db1",
			[]string{"owner deploy web1", "owner rescue db1"}, nil, false},
		{"an empty flow list", "hosts: {db1: {root_account: rescue}}\ngrants: []\n", "rescue", "db1", []string{"owner rescue db1"}, nil, false},
		{"a grants key with no value", "hosts: {db1: {root_account: rescue}}\ngrants:\n", "rescue", "db1", []string{"owner rescue db1"}, nil, false},
		{"the grant that the file holds already", "hosts: {db1: {root_account: rescue}}\ngrants:\n  - {on: db1, as: rescue, who: owner}\n", "rescue", "db1", []string{"owner rescue db1"}, nil, true},
		{"a grant of the same login that covers more", "hosts: {db1: {root_account: rescue}}\ngrants:\n  - {who: owner, as: rescue, on: \"*\"}\n", "rescue", "db1",
			[]string{"owner rescue *", "owner rescue db1"}, nil, false},
		{"grants that is no list", "hosts: {db1: {}}\ngrants: {who: owner}\n", "root", "db1", nil, errBadOwnerGrant, false},
		{"an account that is not a name", "hosts: {db1: {}}\n", "res cue", "db1", nil, errBadOwnerGrant, false},
		{"a tag in place of a server", "hosts: {db1: {}}\n", "root", "tag:db", nil, errBadOwnerGrant, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AddOwnerGrant([]byte(tc.file), tc.account, tc.host)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AddOwnerGrant = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if tc.unchanged && string(got) != tc.file {
				t.Errorf("a file that holds the grant was changed:\n%s", got)
			}
			f, found := Decode(got)
			if len(found) != 0 {
				t.Fatalf("the result does not read as a policy file: %v\n%s", found, got)
			}
			var grants []string
			for _, g := range f.Grants.All() {
				grants = append(grants, g.Who+" "+g.As+" "+g.On)
			}
			if !slices.Equal(grants, tc.wantGrants) {
				t.Errorf("the result holds the grants %q, want %q\n%s", grants, tc.wantGrants, got)
			}
			if strings.Contains(tc.file, "# my servers") && !strings.Contains(string(got), "# my servers") {
				t.Errorf("the comment was dropped:\n%s", got)
			}
		})
	}
}

func TestAddBreakGlassAddsTheKeyOnceAndKeepsTheFile(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		want    []string
		wantErr error
	}{
		{name: "a file with no list", file: "# my servers\nhosts: {}\n", want: []string{botKey}},
		{name: "a file with a list", file: "hosts: {}\nbreak_glass: [\"" + otherKey + "\"]\n", want: []string{otherKey, botKey}},
		{name: "a key that the list holds already", file: "hosts: {}\nbreak_glass: [\"" + botKey + " old laptop\"]\n", wantErr: ErrBreakGlassListed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AddBreakGlass([]byte(tc.file), botKey)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AddBreakGlass = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			f, found := Decode(got)
			if len(found) != 0 {
				t.Fatalf("the result does not read as a policy file: %v\n%s", found, got)
			}
			if lines := breakGlassLines(f); !slices.Equal(lines, tc.want) {
				t.Errorf("the result lists %q, want %q\n%s", lines, tc.want, got)
			}
			if strings.Contains(tc.file, "# my servers") && !strings.Contains(string(got), "# my servers") {
				t.Errorf("the comment was dropped:\n%s", got)
			}
		})
	}
}
