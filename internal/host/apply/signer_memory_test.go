package apply

import (
	"fmt"
	"path"
	"runtime"
	"runtime/debug"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/host/render"
	"github.com/tilism-labs/tlmaccess/internal/host/spool/wire"
	"github.com/tilism-labs/tlmaccess/internal/raceflag"
	"github.com/tilism-labs/tlmaccess/internal/testtier"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc/policydoctest"
)

const (
	signerBound     = 41 << 20
	signerRaceBound = 62 << 20
)

// The build fails when a signer bound passes its policy pass bound, because a uint constant can't be negative.
const (
	_ uint = policyPassBound - signerBound
	_ uint = policyPassRaceBound - signerRaceBound
)

func largestDelegatedHead(t *testing.T, admins []string, key, agent string) (policydoc.Doc, string) {
	t.Helper()
	d := policydoctest.Largest(t, admins)
	d.Tenant, d.Expires = tenant, headExpires
	rename := func(name string) string {
		if name == "h0000" {
			return server
		}
		return name
	}
	var hosts []canon.Entry[policydoc.Host]
	for e := range d.Hosts.All() {
		e.Name = rename(e.Name)
		hosts = append(hosts, e)
	}
	d.Hosts = entriesOf(t, hosts...)
	dels := []canon.Entry[policydoc.Delegation]{{Name: delegationID, Value: hostDelegation(key)}}
	for e := range d.Delegations.All() {
		if e.Name == "d00" {
			continue
		}
		on := mapList(e.Value.Scope.Hosts, rename)
		slices.Sort(on)
		accounts := mapList(e.Value.Scope.Accounts, func(a string) string { return a })
		accounts[len(accounts)-1] = deploy
		slices.Sort(accounts)
		e.Value.Expires = delegateExpires
		e.Value.Scope.Hosts, e.Value.Scope.Accounts = policydoc.NewList(on...), policydoc.NewList(accounts...)
		if e.Name == "d01" {
			e.Value.Scope.Commands = policydoc.NewList[string]()
		}
		dels = append(dels, e)
	}
	d.Delegations = entriesOf(t, dels...)
	var agents []canon.Entry[policydoc.Agent]
	for e := range d.Agents.All() {
		if e.Name == "a000" {
			e.Value.Key = agent
		}
		agents = append(agents, e)
	}
	d.Agents = entriesOf(t, agents...)
	return d, "a000"
}

func TestTheSignerStaysWithinApplysMemoryLimit(t *testing.T) {
	testtier.Heavy(t)
	bound := uint64(signerBound)
	if raceflag.On {
		bound = signerRaceBound
	}
	admins := make([]ssh.Signer, 16)
	for i := range admins {
		admins[i] = signer(t, fmt.Sprintf("policy admin %02d", i))
	}
	for _, c := range []struct {
		name    string
		command func(keys int) int
		over    bool
		verdict string
	}{
		{"a keys file just under the cap", atCap, false, ": signed, serial "},
		{"a keys file over the cap", overCap, true, ": refused revoked: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDelegatedWith(t, admins, c.command, largestDelegatedHead)
			keys, _, err := d.gens().LiveFile(path.Join(render.KeysDir, deploy), 4*render.MaxKeysFile)
			must(t, err)
			t.Logf("deploy's keys file is %d bytes (%.2f MiB), of the %d that check 10 reads", len(keys), float64(len(keys))/mib, render.MaxKeysFile)
			if over := len(keys) > render.MaxKeysFile; over != c.over || (!over && len(keys) < render.MaxKeysFile*15/16) {
				t.Fatalf("deploy's keys file is %d bytes; want over render.MaxKeysFile: %t, and otherwise at least 15/16 of it", len(keys), c.over)
			}
			d.unlogged = true
			for i := range wire.RequestFiles {
				d.request(nthID(i))
			}

			defer debug.SetMemoryLimit(debug.SetMemoryLimit(applyMemoryLimit(t)))
			runtime.GC()
			var before runtime.MemStats
			runtime.ReadMemStats(&before)
			sampler := startHeapPeak()
			_, rep, err := d.walk(d.b)
			peak, net, inUse := sampler.end()
			var after runtime.MemStats
			runtime.ReadMemStats(&after)

			must(t, err)
			if n := linesWith(rep.Signings, c.verdict); n != wire.RequestFiles || len(rep.Dangers) != 0 {
				t.Fatalf("%d of %d requests have a line with %q, and the run has dangers %q; want every one and none", n, wire.RequestFiles, c.verdict, rep.Dangers)
			}
			grew, netGrew := max(peak, before.HeapAlloc)-before.HeapAlloc, max(net, before.HeapAlloc)-before.HeapAlloc
			t.Logf("baseline %.1f MiB, peak live %.1f MiB (grew %.1f; net of what the run allocated during the collections, %.1f), peak in use %.1f MiB, allocated %.1f MiB over the run",
				float64(before.HeapAlloc)/mib, float64(peak)/mib, float64(grew)/mib, float64(netGrew)/mib, float64(inUse)/mib, float64(after.TotalAlloc-before.TotalAlloc)/mib)
			// The bound is on the net figure. The signer allocates 0.7 to 1.8 GiB a run, and the gross figure counts as live
			// whatever it allocates while a sample's collection marks, which follows the scheduler: a -race run on a CI
			// runner gave the case just under the cap 62.3 MiB gross and 30.1 net, where a workstation gives at most 44 gross.
			// Anything held across 2 samples, 5 ms apart, is in the second's net figure, and that held heap is what meets
			// apply's GOMEMLIMIT.
			if netGrew > bound {
				t.Errorf("the signer grew the live heap by %.1f MiB net, over %d MiB", float64(netGrew)/mib, bound/mib)
			}
		})
	}
}
