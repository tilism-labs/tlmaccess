package publish

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/kept"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/machine"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/client/recovery"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/internal/signer/signertest"
	"github.com/tilism-labs/tlmaccess/internal/testtier"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

func (a *appRecovery) dropsWait(t *testing.T) recoverAppDoc {
	t.Helper()
	a.stdout.Reset()
	if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run = %v, want the wait at the drops", err)
	}
	var doc recoverAppDoc
	if err := json.Unmarshal(a.stdout.Bytes(), &doc); err != nil {
		t.Fatalf("the run printed %q: %v", a.stdout, err)
	}
	if doc.Drops == nil || !slices.Equal(doc.WaitingFor, []string{appRecoverWaitDrops}) {
		t.Fatalf("the run printed %q, want the document of the drops wait", a.stdout)
	}
	return doc
}

func (a *appRecovery) recordedDrops(t *testing.T) (*keys.RecordedDrops, policydoc.Doc) {
	t.Helper()
	s := a.state(t)
	if s.Recovery == nil || s.Recovery.Drops == nil {
		t.Fatalf("the state records no drops: %+v", s.Recovery)
	}
	_, next, err := keys.RecoveryPolicy(a.paths.Owner, s.Recovery.Drops.Version, s.Recovery.Drops.Hash)
	if err != nil {
		t.Fatal(err)
	}
	return s.Recovery.Drops, next
}

func (a *appRecovery) sigsOf(t *testing.T, d *keys.RecordedDrops) [][][]byte {
	t.Helper()
	var out [][][]byte
	for _, c := range []struct {
		hash string
		kind keys.EntryKind
	}{{d.Hash, keys.PolicyEntry}, {d.KeyList, keys.KeyListEntry}} {
		e, err := keys.RecoveryEntry(a.paths.Owner, c.hash, c.kind)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e.GetSigs())
	}
	for _, id := range d.Records {
		e, err := keys.RecoveryEntry(a.paths.Owner, id, keys.RecordEntry)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e.GetSigs())
	}
	return out
}

func (a *appRecovery) nothingSigned(t *testing.T) {
	t.Helper()
	d, _ := a.recordedDrops(t)
	for i, sigs := range a.sigsOf(t, d) {
		if d.Signed || len(sigs) != 0 {
			t.Errorf("the document %d of the drops holds %d signatures and the drops are signed: %v, want none of either", i, len(sigs), d.Signed)
		}
	}
	if len(a.old.co.posted) != 0 || len(a.old.co.requests) != 1 {
		t.Errorf("the service took %d records and %d policies, want no record and the account's first policy alone", len(a.old.co.posted), len(a.old.co.requests))
	}
}

func TestTheDropsAddNoKeyWhateverPolicyYamlAndTheStateStage(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac)
	a.lost = nil
	a.stdout.Reset()
	if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run with no --lost = %v, want the wait for the choice", err)
	}
	file := filepath.Join(a.paths.Owner, policyFile)
	data, err := os.ReadFile(file) //nolint:gosec // G304: a file of the test world
	if err != nil {
		t.Fatal(err)
	}
	if data, err = policy.AddAgent(data, "rogue", newKeyLine(t), ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0o600); err != nil { //nolint:gosec // G703: a file of the test world
		t.Fatal(err)
	}
	a.lost = []string{"phone"}
	a.dropsWait(t)
	head := a.head(t)
	_, next := a.recordedDrops(t)
	withoutPhone := func(d policydoc.Doc) []string {
		withoutAdmin(&d, "phone")
		return adminLabels(d)
	}
	if got, want := adminLabels(next), withoutPhone(head); !slices.Equal(got, want) {
		t.Errorf("the drops hold the admin keys %v, want the head's %v without the phone", got, want)
	}
	if got, want := next.Agents.Len(), head.Agents.Len(); got != want {
		t.Errorf("the drops hold %d agents, want the head's %d and not the one in policy.yaml", got, want)
	}
	for _, r := range readKeysSlice(next) {
		if r.Device == "phone" || r.Device == a.label || r.Key == lineOf(signertest.OtherPublicKey()) {
			t.Errorf("the drops hold the read key of %s, want the head's read keys without the phone's and none of this device's", r.Device)
		}
	}
}

func TestAPolicyThatAddsAReadKeyIsNotTheDrops(t *testing.T) {
	t.Parallel()
	next := policydoc.Doc{ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: p384LineOf(t), Device: "stranger"})}
	if err := addsNoKey(policydoc.Doc{}, next); err == nil || !strings.Contains(err.Error(), `read key of the device "stranger"`) {
		t.Errorf("addsNoKey = %v, want the refusal of the read key of the device stranger", err)
	}
}

// The yes signs both into a pool of this device's own posts that has room for 1 of them, and says once, before it signs, that
// the pool is full.
func TestTwoLostDevicesGiveOnePolicyAndOneRecordEach(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withAnotherMac(t))
	a.lost = []string{"mac", "phone"}
	doc := a.dropsWait(t)
	d, next := a.recordedDrops(t)
	if len(d.Records) != 2 || !slices.Equal(doc.Drops.Records, d.Records) || doc.Drops.Policy != d.Hash {
		t.Errorf("the drops are the policy %s with the records %v, and the document lists %+v, want 1 policy and 2 records", d.Hash, d.Records, doc.Drops)
	}
	for _, label := range []string{"mac", "phone"} {
		want := "This removes the key " + canon.Quote([]byte(label)) + " from your account."
		if !slices.Contains(doc.Drops.Lines, want) {
			t.Errorf("the lines are %q, want %q among them", doc.Drops.Lines, want)
		}
	}
	if got, want := labelsOf(next), []string{"backup-1", "backup-2"}; !slices.Equal(got, want) {
		t.Errorf("the drops hold the admin keys %v, want %v", got, want)
	}
	set, err := kept.Load(a.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	post := func(i int) kept.Record {
		obj := fmt.Appendf(nil, "this device's post %d", i)
		return kept.Record{ID: bundle.RecordID(obj), Scope: names.ScopeTenant, Posted: true, Namespace: bundle.NamespaceRevokeOwner, Object: obj}
	}
	fillUntilFull(set, post)
	set.Drop(post(0).ID)
	if err := kept.Save(a.paths.Owner, set); err != nil {
		t.Fatal(err)
	}
	a.confirm = doc.Drops.Policy
	a.old.co.downPublish.Store(true)
	a.out.Reset()
	if err := a.run(t); !errors.Is(err, errAppRecoverLostHeld) {
		t.Fatalf("the yes = %v, want the stop for the drops that did not land", err)
	}
	if n := strings.Count(a.out.String(), "The revocations that this device posted fill the room that it keeps them in"); n != 1 {
		t.Errorf("the yes said\n%s\nwith %d lines of a full pool of this device's posts, want 1", a.out, n)
	}
}

// TestARecoverysDropsLeaveEveryServerThatTheyKeepUnvouched checks that a device that recovers keeps no host key document of
// the account, so the drops re-sign none and name every server of their policy in `not_revouched`.
func TestARecoverysDropsLeaveEveryServerThatTheyKeepUnvouched(t *testing.T) {
	t.Parallel()
	a := appRecoveryOf(t, newHostRecovery(t, "web1", "db1").recoveryWorld)
	doc := a.dropsWait(t)
	_, next := a.recordedDrops(t)
	want := slices.Sorted(slices.Values(hostNames(next)))
	if len(want) == 0 || len(doc.Drops.Revouched) != 0 || !slices.Equal(doc.Drops.NotRevouched, want) {
		t.Errorf("the drops re-vouch %+v and leave out %q, want none re-vouched and %q, which is not empty, left out", doc.Drops.Revouched, doc.Drops.NotRevouched, want)
	}
}

func keyIsRecovery(label string) func(*policydoc.Doc) {
	return func(d *policydoc.Doc) {
		admin := adminKeys(*d)
		for i := range admin {
			if admin[i].Label == label {
				admin[i].Kind = policydoc.KindRecovery
			}
		}
		d.AdminKeys = policydoc.NewList(admin...)
	}
}

func withARecoveryKey(line string) func(*policydoc.Doc) {
	return func(d *policydoc.Doc) {
		d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: line, Label: "backup-3", Kind: policydoc.KindRecovery})...)
	}
}

func TestTheDropsCutEachDroppedAdminAndBreakGlassKeyAloneAndNoRecoveryKey(t *testing.T) {
	t.Parallel()
	glass, recoveryKey := newKeyLine(t), newKeyLine(t)
	tests := []struct {
		name      string
		edits     []func(*policydoc.Doc)
		phoneCut  bool
		cut, kept string
	}{
		{"a break-glass key", []func(*policydoc.Doc){withoutTheMac, func(d *policydoc.Doc) { d.BreakGlass = policydoc.NewList(glass) }}, true, glass, ""},
		{"a recovery key", []func(*policydoc.Doc){withoutTheMac, keyIsRecovery("phone"), withARecoveryKey(recoveryKey)}, false, "", recoveryKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAppRecovery(t, tc.edits...)
			doc := a.dropsWait(t)
			if stays := slices.ContainsFunc(doc.Drops.Lines, func(l string) bool { return strings.Contains(l, "stays, because it is a recovery key of the head") }); stays != (tc.kept != "") {
				t.Errorf("the lines %q say that a recovery key stays = %v, want %v", doc.Drops.Lines, stays, tc.kept != "")
			}
			d, next := a.recordedDrops(t)
			var want []string
			if tc.phoneCut {
				want = append(want, adminKeyLine(t, a.head(t), "phone"))
			}
			if tc.cut != "" {
				want = append(want, tc.cut)
			}
			var got []string
			for _, id := range d.Records {
				e, err := keys.RecoveryEntry(a.paths.Owner, id, keys.RecordEntry)
				if err != nil {
					t.Fatal(err)
				}
				draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, e.GetObject())
				if err != nil {
					t.Fatal(err)
				}
				rev, _ := draft.DraftRevocation()
				if rev.Tenant != tenant || rev.Role != "owner" || rev.Scope != "tenant" || rev.Add.Len() != 1 || rev.Retire.Len() != 0 {
					t.Errorf("a cut is %+v, want an owner record of the tenant's scope with 1 key and no retire", rev)
					continue
				}
				got = append(got, rev.Add.At(0).Key)
			}
			held := slices.Concat(adminLines(next), breakGlassLines(next))
			if !slices.Equal(got, want) || slices.Contains(held, tc.cut) || (tc.kept != "" && !slices.Contains(held, tc.kept)) {
				t.Errorf("the cuts revoke %d keys and the drops hold the cut key = %v and the kept key = %v, want %d cuts, 1 each in the head's order, without the cut key and with the kept one",
					len(got), slices.Contains(held, tc.cut), slices.Contains(held, tc.kept), len(want))
			}
		})
	}
}

func TestTheDropsRecordTheLostDevicesAgentsApartFromTheCutOfItsKey(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac, withTheAgent(t, "bot"))
	doc := a.dropsWait(t)
	d, _ := a.recordedDrops(t)
	head := a.head(t)
	bot, _ := head.Agents.Get("bot")
	phone := adminKeyLine(t, head, "phone")
	var got [][]string
	for _, id := range d.Records {
		e, err := keys.RecoveryEntry(a.paths.Owner, id, keys.RecordEntry)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, recordAdds(t, e.GetObject()))
	}
	want := [][]string{{bot.Key}, {phone}}
	if !slices.EqualFunc(got, want, slices.Equal) || !slices.Equal(doc.Drops.Records, d.Records) {
		t.Errorf("the drops record %d records, which the document lists as %v, naming %d keys in all, want the agent's record and then the phone's cut", len(got), doc.Drops.Records, len(slices.Concat(got...)))
	}
}

type dropRow struct {
	what       string
	of         func(policydoc.Doc) []string
	gone, kept []string
}

func (c dropRow) breaks(got []string) bool {
	return slices.ContainsFunc(c.gone, func(g string) bool { return slices.Contains(got, g) }) ||
		slices.ContainsFunc(c.kept, func(k string) bool { return !slices.Contains(got, k) })
}

var botRows = []dropRow{
	{"agents", agentNamesOf, []string{"bot"}, []string{"keeper"}},
	{"grants", grantsWhoOf, []string{"bot"}, nil},
	{"scope entries", scopeEntriesOf, []string{"both/bot", "only/bot"}, []string{"both/keeper"}},
	{"delegations", delegationNamesOf, []string{"only"}, []string{"any", "both"}},
}

const delegationDropPrefix = "It also drops the delegation "

var onlyDelegationLine = delegationDropPrefix + canon.Quote([]byte("only")) + " and its keys"

func delegationDropLines(lines []string) []string {
	return slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return !strings.HasPrefix(l, delegationDropPrefix) })
}

// botPolicy makes 2 edits of a policy: withKeeper adds the owner's agent keeper, and withBot, the phone's, adds the
// agent bot with a role, a grant and 3 delegations, both, only and any.
func botPolicy(t *testing.T) (withKeeper, withBot func(*policydoc.Doc)) {
	keeper := policydoc.Entry[policydoc.Agent]{Name: "keeper", Value: policydoc.Agent{Key: newKeyLine(t)}}
	bot := policydoc.Entry[policydoc.Agent]{Name: "bot", Value: policydoc.Agent{Key: newKeyLine(t)}}
	delegation := func(expires int64, name string, agents ...string) policydoc.Entry[policydoc.Delegation] {
		return policydoc.Entry[policydoc.Delegation]{Name: name, Value: policydoc.Delegation{Keys: policydoc.NewList(newKeyLine(t)), Quorum: 1, Expires: expires,
			Scope: policydoc.Scope{Hosts: policydoc.NewList("*"), Kinds: policydoc.NewList("cert"), Agents: policydoc.NewList(agents...)}}}
	}
	withKeeper = func(d *policydoc.Doc) { d.Agents = entries(t, keeper) }
	withBot = func(d *policydoc.Doc) {
		d.Agents = entries(t, keeper, bot)
		d.Roles = entries(t, policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy"}})
		d.Grants = policydoc.NewList(policydoc.Grant{Who: "bot", As: "deploy", On: "*"})
		d.Delegations = entries(t, delegation(d.Expires, "both", "bot", "keeper"), delegation(d.Expires, "only", "bot"), delegation(d.Expires, "any"))
	}
	return withKeeper, withBot
}

func TestTheDropsOfALostPhoneDropItsAgentWithItsGrantScopeEntriesAndDelegation(t *testing.T) {
	t.Parallel()
	withKeeper, withBot := botPolicy(t)
	r := newRecovery(t)
	r.old.nextPolicy(t, withKeeper, true)
	r.old.phonePublishes(t, func(d *policydoc.Doc) {
		withoutTheMac(d)
		withBot(d)
	})
	a := appRecoveryOf(t, r)
	a.lost = []string{"phone"}
	doc := a.dropsWait(t)
	_, next := a.recordedDrops(t)
	if got := delegationDropLines(doc.Drops.Lines); len(got) != 1 || !strings.HasPrefix(got[0], onlyDelegationLine) {
		t.Errorf("the app's lines drop the delegations %q, want the delegation only alone", got)
	}
	for _, c := range botRows {
		if got := c.of(next); c.breaks(got) {
			t.Errorf("the drops hold the %s %v, want them without %v and with %v", c.what, got, c.gone, c.kept)
		}
	}
}

func TestTheDropsOfTwoLostDevicesDropWhatTheTerminalsRecoveryDrops(t *testing.T) {
	testtier.Heavy(t)
	t.Parallel()
	laptop, laptopRead, slate, glass := newKeyLine(t), newKeyLine(t), newKeyLine(t), newKeyLine(t)
	withKeeper, withBot := botPolicy(t)
	world := func(laptopFirst bool) *recoveryWorld {
		r := newRecovery(t)
		r.old.nextPolicy(t, withKeeper, true)
		r.old.phonePublishes(t, func(d *policydoc.Doc) {
			withoutTheMac(d)
			admin := append(adminKeys(*d), policydoc.AdminKey{Key: slate, Label: "slate", Kind: "software"})
			if l := (policydoc.AdminKey{Key: laptop, Label: "laptop", Kind: "software"}); laptopFirst {
				admin = append([]policydoc.AdminKey{l}, admin...)
			} else {
				admin = append(admin, l)
			}
			d.AdminKeys = policydoc.NewList(admin...)
			d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), policydoc.ReadKey{Key: laptopRead, Device: "laptop"})...)
			d.BreakGlass = policydoc.NewList(glass)
			withBot(d)
		})
		return r
	}
	a := appRecoveryOf(t, world(false))
	a.lost = []string{"laptop", "phone"}
	doc := a.dropsWait(t)
	_, next := a.recordedDrops(t)
	head := a.head(t)
	if got := delegationDropLines(doc.Drops.Lines); len(got) != 1 || !strings.HasPrefix(got[0], onlyDelegationLine) {
		t.Errorf("the app's lines drop the delegations %q, want the delegation only alone", got)
	}
	rows := slices.Concat([]dropRow{
		{"admin keys", labelsOf, []string{"laptop", "phone", "slate"}, nil},
		{"read keys", readDevicesOf, []string{"laptop", "phone"}, nil},
		{"break-glass keys", breakGlassLines, []string{glass}, nil},
	}, botRows)
	for _, laptopFirst := range []bool{false, true} {
		terminal := world(laptopFirst)
		terminal.answer(slices.Repeat([]string{"y"}, 9)...)
		if err := terminal.recoverNow(t); err != nil {
			t.Fatalf("the terminal's recovery with the laptop first = %v: %v", laptopFirst, err)
		}
		if got := delegationDropLines(strings.Split(terminal.out.String(), "\n")); len(got) != 1 || !strings.HasPrefix(got[0], onlyDelegationLine) {
			t.Errorf("with the laptop first = %v, the terminal's confirmation drops the delegations %q, want the delegation only alone", laptopFirst, got)
		}
		for _, c := range rows {
			got := c.of(next)
			want := slices.DeleteFunc(c.of(terminal.head(t)), func(held string) bool { return !slices.Contains(c.of(head), held) })
			if !slices.Equal(got, want) || c.breaks(got) {
				t.Errorf("with the laptop first = %v, the drops hold the %s %v and the terminal's recovery %v, want the same ones without %v and with %v", laptopFirst, c.what, got, want, c.gone, c.kept)
			}
		}
	}
}

func grantsWhoOf(doc policydoc.Doc) []string {
	var out []string
	for _, g := range doc.Grants.All() {
		out = append(out, g.Who)
	}
	slices.Sort(out)
	return out
}

func scopeEntriesOf(doc policydoc.Doc) []string {
	var out []string
	for d := range doc.Delegations.All() {
		for _, a := range d.Value.Scope.Agents.All() {
			out = append(out, d.Name+"/"+a)
		}
	}
	slices.Sort(out)
	return out
}

func delegationNamesOf(doc policydoc.Doc) []string {
	var out []string
	for d := range doc.Delegations.All() {
		out = append(out, d.Name)
	}
	slices.Sort(out)
	return out
}

func agentNamesOf(doc policydoc.Doc) []string {
	var out []string
	for a := range doc.Agents.All() {
		out = append(out, a.Name)
	}
	slices.Sort(out)
	return out
}

func readDevicesOf(doc policydoc.Doc) []string {
	var out []string
	for _, r := range readKeysSlice(doc) {
		out = append(out, r.Device)
	}
	slices.Sort(out)
	return out
}

func withTheAgent(t *testing.T, name string) func(*policydoc.Doc) {
	agents, err := policydoc.NewEntries(policydoc.Entry[policydoc.Agent]{Name: name, Value: policydoc.Agent{Key: newKeyLine(t)}})
	if err != nil {
		t.Fatal(err)
	}
	return func(d *policydoc.Doc) { d.Agents = agents }
}

func (a *appRecovery) fileHoldsAgent(t *testing.T, name string) bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(a.paths.Owner, policyFile))
	if err != nil {
		t.Fatal(err)
	}
	has, err := policy.AgentNamed(data, name)
	if err != nil {
		t.Fatal(err)
	}
	return has
}

func TestTheReviewOfALostDeviceNeverDropsThisDevicesReadKey(t *testing.T) {
	t.Parallel()
	own := lineOf(signertest.OtherPublicKey())
	a := newAppRecovery(t, withoutTheMac, func(d *policydoc.Doc) {
		d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), policydoc.ReadKey{Key: own, Device: "backup-2"})...)
	})
	a.dropsWait(t)
	_, next := a.recordedDrops(t)
	if !slices.ContainsFunc(readKeysSlice(next), func(r policydoc.ReadKey) bool { return r.Key == own }) {
		t.Errorf("the drops hold the read keys %v, want this device's own among them", readKeysSlice(next))
	}
}

func TestTheYesSignsExactlyTheRecordedBytesWithTheRecoveryKeyAndPostsNothing(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac)
	doc := a.dropsWait(t)
	d, _ := a.recordedDrops(t)
	policyBefore, err := keys.RecoveryEntry(a.paths.Owner, d.Hash, keys.PolicyEntry)
	if err != nil {
		t.Fatal(err)
	}
	recordBefore, err := keys.RecoveryEntry(a.paths.Owner, d.Records[0], keys.RecordEntry)
	if err != nil {
		t.Fatal(err)
	}
	a.confirm = doc.Drops.Policy
	a.old.co.downPublish.Store(true)
	asked := a.old.countAsks(t)
	if err := a.run(t); !errors.Is(err, errAppRecoverLostHeld) {
		t.Fatalf("the run with the hash = %v, want the stop for the drops that did not land", err)
	}
	if got := asked(); got != 4 {
		t.Errorf("the run asked the recovery key's passphrase %d times, want 4: its check, its read tokens, the record and the policy", got)
	}
	signed, _ := a.recordedDrops(t)
	if !signed.Signed || signed.Hash != d.Hash || !slices.Equal(signed.Records, d.Records) || !slices.Equal(a.state(t).KeptIDs(), d.Records) {
		t.Errorf("the record holds %+v and the kept IDs %v, want the drops %+v signed and their records kept", signed, a.state(t).KeptIDs(), d)
	}
	for _, c := range []struct {
		name      string
		hash      string
		kind      keys.EntryKind
		before    *commonv1.Entry
		namespace string
	}{{"the policy", d.Hash, keys.PolicyEntry, policyBefore, policydoc.Namespace}, {"the record", d.Records[0], keys.RecordEntry, recordBefore, bundle.NamespaceRevokeOwner}} {
		after, err := keys.RecoveryEntry(a.paths.Owner, c.hash, c.kind)
		if err != nil {
			t.Fatal(err)
		}
		if string(after.GetObject()) != string(c.before.GetObject()) || len(after.GetSigs()) != 1 {
			t.Errorf("%s holds %d signatures over %d bytes, want 1 over the %d bytes that were recorded", c.name, len(after.GetSigs()), len(after.GetObject()), len(c.before.GetObject()))
			continue
		}
		if _, err := sshsig.Verify([]ssh.PublicKey{a.old.backupPub}, c.namespace, after.GetObject(), after.GetSigs()[0]); err != nil {
			t.Errorf("the signature over %s does not verify under the recovery key: %v", c.name, err)
		}
	}
	if len(a.old.co.posted) != 0 || len(a.old.co.requests) != 1 {
		t.Errorf("the service took %d records and %d policies, want no record and the account's first policy alone", len(a.old.co.posted), len(a.old.co.requests))
	}
}

func TestTheYesTakesTheAgentThatTheDropsDropOutOfPolicyYaml(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac, withTheAgent(t, "bot"))
	doc := a.dropsWait(t)
	if !slices.ContainsFunc(doc.Drops.Lines, func(l string) bool { return strings.Contains(l, `key of the agent "bot"`) }) {
		t.Errorf("the lines are %q, want the drop of the agent bot among them", doc.Drops.Lines)
	}
	_, next := a.recordedDrops(t)
	if next.Agents.Len() != 0 {
		t.Errorf("the drops hold %d agents, want none", next.Agents.Len())
	}
	if !a.fileHoldsAgent(t, "bot") {
		t.Fatal("policy.yaml lacks the agent before the yes, want the head's own file")
	}
	a.confirm = doc.Drops.Policy
	if err := a.run(t); !errors.Is(err, errAppRecoverNoRecoveryCall) {
		t.Fatalf("the yes = %v, want the stop that follows the signed drops", err)
	}
	if a.fileHoldsAgent(t, "bot") {
		t.Error("policy.yaml still holds the agent after the yes, want it taken out with the drops")
	}
}

func TestARerunOfSignedDropsTakesTheAgentOutThatAFailedPolicyYamlEditLeft(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac, withTheAgent(t, "bot"))
	a.confirm = a.dropsWait(t).Drops.Policy
	file := filepath.Join(a.paths.Owner, policyFile)
	data, err := os.ReadFile(file) //nolint:gosec // G304: a file of the test world
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := a.run(t); err == nil || !errors.Is(err, machine.ErrSetupWaiting) || errors.Is(err, errAppRecoverNotBuilt) ||
		!strings.Contains(err.Error(), "policy.yaml") {
		t.Fatalf("the yes = %v, want the publish wait for the failure to edit policy.yaml", err)
	}
	if signed, _ := a.recordedDrops(t); !signed.Signed {
		t.Fatal("the drops are not signed after the failed edit, want the signatures saved before it")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0o600); err != nil { //nolint:gosec // G703: a file of the test world
		t.Fatal(err)
	}
	if err := a.run(t); !errors.Is(err, errAppRecoverNoRecoveryCall) {
		t.Fatalf("the rerun = %v, want the stop that follows the signed drops", err)
	}
	if a.fileHoldsAgent(t, "bot") {
		t.Error("policy.yaml still holds the agent after the rerun, want it taken out with the drops")
	}
}

func TestAYesThatIsNotTheRecordedDropsOnTheirHeadSignsNothingAndBuildsOrPrintsAgain(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		life  time.Duration
		after func(t *testing.T, a *appRecovery)
		same  bool
	}{
		{name: "the head moved", after: func(t *testing.T, a *appRecovery) { a.old.phonePublishes(t, expiresUp) }},
		{name: "the drops expired", life: 24 * time.Hour, after: func(_ *testing.T, a *appRecovery) {
			a.admin.Now = func() time.Time { return time.Now().Add(25 * time.Hour) }
			a.old.co.now = a.admin.Now
		}},
		{name: "another hash than the recorded", same: true, after: func(_ *testing.T, a *appRecovery) {
			a.confirm = "sha256:" + strings.Repeat("0", 64)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAppRecovery(t, withoutTheMac)
			a.life = tc.life
			shown := a.dropsWait(t).Drops.Policy
			a.confirm = shown
			tc.after(t, a)
			asked := a.old.countAsks(t)
			got := a.dropsWait(t).Drops.Policy
			if (got == shown) != tc.same {
				t.Errorf("the run printed the drops %s after being shown %s, want the same ones: %v", got, shown, tc.same)
			}
			if n := asked(); n != 2 {
				t.Errorf("the run asked the recovery key's passphrase %d times, want 2, because it signed nothing", n)
			}
			a.nothingSigned(t)
		})
	}
}

func withAServer(t *testing.T, narrowing, sync string) func(*policydoc.Doc) {
	hosts := entries(t, policydoc.Entry[policydoc.Host]{Name: "web1"})
	return func(d *policydoc.Doc) {
		d.Hosts, d.NarrowingKey, d.SyncKeys = hosts, narrowing, policydoc.NewList(sync)
	}
}

func (a *appRecovery) signedButUnpublished(t *testing.T) {
	t.Helper()
	a.confirm = a.dropsWait(t).Drops.Policy
	a.old.co.downPublish.Store(true)
	a.stdout.Reset()
	err := a.run(t)
	a.old.co.downPublish.Store(false)
	a.confirm = ""
	if !errors.Is(err, machine.ErrSetupWaiting) || !errors.Is(err, errAppRecoverLostHeld) {
		t.Fatalf("the yes = %v, want the publish wait for a head that still holds the phone", err)
	}
}

func (a *appRecovery) postedIDs() []string {
	var ids []string
	for _, e := range a.old.co.posted {
		ids = append(ids, bundle.RecordID(e.GetObject()))
	}
	return ids
}

func TestTheYesPostsTheRecordsBeforeThePolicyAndTheCutsAfterItsGrants(t *testing.T) {
	t.Parallel()
	narrowing, sync := keyLineOf(t), p384LineOf(t)
	a := newAppRecovery(t, withoutTheMac, withTheAgent(t, "bot"), withAServer(t, narrowing, sync))
	co := a.old.co
	co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	a.confirm = a.dropsWait(t).Drops.Policy
	var seen []string
	answer := func(entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		seen = append(seen, fmt.Sprintf("%d policies and %d grants documents", len(co.requests), len(co.grants)))
		resp := &ownerv1.OwnerServicePostRecordsResponse{}
		for range entries {
			resp.Results = append(resp.Results, &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED})
		}
		return resp, nil
	}
	co.answerRecords.Store(&answer)
	if err := a.run(t); !errors.Is(err, errAppRecoverNoRecoveryCall) {
		t.Fatalf("the yes = %v, want the stop after the drops landed", err)
	}
	d, _ := a.recordedDrops(t)
	want := []string{"1 policies and 0 grants documents", "2 policies and 1 grants documents"}
	if !slices.Equal(seen, want) || !slices.Equal(a.postedIDs(), d.Records) || d.Cuts != 1 {
		t.Errorf("the records %v, of which %d are cuts, were posted as %v after %q, want the agent's record after the first policy alone and the cut after the drops and their grants document", d.Records, d.Cuts, a.postedIDs(), seen)
	}
	if kept, err := localstate.PendingPublishExists(a.paths.Owner); err != nil || kept {
		t.Errorf("the owner directory holds a kept-change file: %v (%v), want none, because the record holds the drops", kept, err)
	}
}

func TestDropsThatDidNotLandWaitAtPublishAndARerunPostsTheSameRecordsAgain(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac, withTheAgent(t, "bot"))
	a.signedButUnpublished(t)
	var doc recoverAppDoc
	if err := json.Unmarshal(a.stdout.Bytes(), &doc); err != nil {
		t.Fatalf("the run printed %q: %v", a.stdout, err)
	}
	if told := a.out.String(); !doc.Posted || !slices.Equal(doc.WaitingFor, []string{appRecoverWaitPublish}) || doc.Stop == nil || *doc.Stop != stopLostHeld ||
		!strings.Contains(told, "tlmaccess: "+errAppRecoverLostHeld.Error()) || !strings.Contains(told, dropsNotSent) {
		t.Errorf("the run printed %q and told %q, want the publish wait, posted, with the stop lost-held and its line with the coordinator's answer on stderr", a.stdout, told)
	}
	d, _ := a.recordedDrops(t)
	others, cuts := d.Split()
	asked := a.old.countAsks(t)
	if err := a.run(t); !errors.Is(err, errAppRecoverNoRecoveryCall) {
		t.Fatalf("the rerun = %v, want the stop after the drops landed", err)
	}
	if n := asked(); n != 3 || !slices.Equal(a.postedIDs(), slices.Concat(others, others, cuts)) {
		t.Errorf("the rerun asked the passphrase %d times and the service took %v, want 3 and the records %v, then %v again and the cut %v", n, a.postedIDs(), others, others, cuts)
	}
}

func TestEveryDocumentWhileAnIDIsKeptSaysPosted(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		between func(*testing.T, *appRecovery)
		wait    string
	}{
		{"a pin that fails before the run pins its keys", func(t *testing.T, a *appRecovery) {
			other, err := ssh.NewPublicKey(&signertest.Key("other").PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			a.writePub(t, other)
		}, appRecoverWaitPublish},
		{"flags of another account than the state's", func(_ *testing.T, a *appRecovery) { a.account.Tenant = otherTenant }, appRecoverWaitPublish},
		{"the label wait", phoneTakesTheLabel, appRecoverWaitLabel},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAppRecovery(t, withoutTheMac, withTheAgent(t, "bot"))
			a.signedButUnpublished(t)
			refused := keys.RefusedCut{Field: keys.CutFieldAdmin, Label: "mac", Fingerprint: "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"}
			s := a.state(t)
			s.Recovery.CutRefused = []keys.RefusedCut{refused}
			if err := keys.Save(a.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			wantCuts := []droppedKeyDoc{}
			if tc.wait == appRecoverWaitPublish {
				wantCuts = cutRefusedDoc(s.Recovery.CutRefused)
			}
			kept := keys.AccountDoc{Tenant: a.account.Tenant, URL: a.account.URL, Pin: a.account.Pin}
			tc.between(t, a)
			a.stdout.Reset()
			err := a.run(t)
			var doc recoverAppDoc
			if jsonErr := json.Unmarshal(a.stdout.Bytes(), &doc); jsonErr != nil {
				t.Fatalf("the run = %v and printed %q: %v", err, a.stdout, jsonErr)
			}
			pinned := appKeyDocOf(keys.Key{Label: a.label, Pub: lineOf(signertest.PublicKey()), Storage: signer.StorageSE})
			if !errors.Is(err, machine.ErrSetupWaiting) || !doc.Posted || !slices.Equal(doc.WaitingFor, []string{tc.wait}) || !reflect.DeepEqual(doc.Key, pinned) ||
				doc.Account != kept || !reflect.DeepEqual(doc.CutRefused, wantCuts) {
				t.Errorf("the run = %v and printed %q, want the %s wait, posted, for the pinned key %+v of the state's account %+v, with the refused cuts %+v",
					err, a.stdout, tc.wait, pinned, kept, wantCuts)
			}
		})
	}
}

func TestADropsPolicyThatTheCoordinatorStoredWithAnErrorIsFollowedToItsHead(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac)
	a.confirm = a.dropsWait(t).Drops.Policy
	lost := func() error { return context.DeadlineExceeded }
	a.old.co.afterStore.Store(&lost)
	err := a.run(t)
	if !errors.Is(err, errAppRecoverNoRecoveryCall) || errors.Is(err, errAppRecoverLostHeld) || slices.Contains(labelsOf(a.head(t)), "phone") {
		t.Errorf("the run = %v with the head's admin keys %v, want the stop after the drops landed on a head without the phone", err, labelsOf(a.head(t)))
	}
}

func TestARefusedDropsPolicyLetsGoOfTheRecordAndPostsNoCut(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac)
	a.confirm = a.dropsWait(t).Drops.Policy
	a.old.co.refusal.Store(int32(ownerv1.Refusal_REFUSAL_UNKNOWN_FIELD))
	a.old.co.refuse.Store(true)
	err := a.run(t)
	files, _ := os.ReadDir(filepath.Join(a.paths.Owner, localstate.RecoveryDir))
	if err == nil || !errors.Is(err, machine.ErrSetupWaiting) || !strings.Contains(err.Error(), dropsFinal) || a.state(t).Recovery != nil ||
		len(files) != 0 || len(a.old.co.posted) != 0 {
		t.Errorf("the run = %v with the record %+v, %d files in recovery/ and %d records posted, want the publish wait with the refusal, no record, no file and no record posted",
			err, a.state(t).Recovery, len(files), len(a.old.co.posted))
	}
}

func listedBelow(t *testing.T, id string) *commonv1.Entry {
	t.Helper()
	signer, _ := ed25519Signer(t)
	for {
		_, msg, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{
			Tenant: tenant, Role: "owner", Scope: "tenant", TS: 1, Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)}),
		})
		if err != nil {
			t.Fatal(err)
		}
		if bundle.RecordID(msg) >= id {
			continue
		}
		sig, err := sshsig.Sign(signer, bundle.NamespaceRevokeOwner, msg)
		if err != nil {
			t.Fatal(err)
		}
		return &commonv1.Entry{Object: msg, Sigs: [][]byte{sig}}
	}
}

func (a *appRecovery) retireOf(t *testing.T, id string) *commonv1.Entry {
	t.Helper()
	return a.recoveryKeySigns(t, bundle.Revocation{Scope: names.ScopeTenant, TS: 2, Retire: bundle.NewList(id)})
}

func (a *appRecovery) recoveryKeySigns(t *testing.T, rev bundle.Revocation) *commonv1.Entry {
	t.Helper()
	rev.Tenant, rev.Role = tenant, "owner"
	_, msg, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, rev)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(a.old.backupSigner(t), bundle.NamespaceRevokeOwner, msg)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Entry{Object: msg, Sigs: [][]byte{sig}}
}

func TestTheKeptIDsAreTestedOnEveryPageBeforeNewDropsAreBuilt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name              string
		retire, listFails bool
		keepsAgents       bool
		servedCut         bool
	}{
		{name: "a posted record behind the first page", keepsAgents: true},
		{name: "a posted record that a listed retire ends", retire: true},
		{name: "a served cut that a listed retire names", keepsAgents: true, servedCut: true},
		{name: "a list that fails", listFails: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAppRecovery(t, withoutTheMac, withTheAgent(t, "bot"))
			a.signedButUnpublished(t)
			signed, _ := a.recordedDrops(t)
			agents, cuts := signed.Split()
			co := a.old.co
			co.listed, co.page = []*commonv1.Entry{listedBelow(t, agents[0]), co.posted[0]}, 1
			if tc.retire {
				co.listed = append(co.listed, a.retireOf(t, agents[0]))
			}
			if tc.servedCut {
				cut, err := keys.RecoveryEntry(a.paths.Owner, cuts[0], keys.RecordEntry)
				if err != nil {
					t.Fatal(err)
				}
				co.listed = append(co.listed, cut, a.retireOf(t, cuts[0]))
			}
			if tc.listFails {
				calls := 0
				failFirst := func() { calls++; co.listFails.Store(calls == 1) }
				co.onList.Store(&failFirst)
			}
			a.old.phonePublishes(t, expiresUp)
			if tc.listFails {
				a.stdout.Reset()
				err := a.run(t)
				s := a.state(t)
				if !errors.Is(err, machine.ErrSetupWaiting) || !strings.Contains(a.stdout.String(), `"waiting_for":["publish"]`) || (s.Recovery != nil && s.Recovery.Drops != nil) ||
					!slices.Equal(s.KeptIDs(), signed.Records) {
					t.Errorf("the run = %v and printed %q, with the record %+v and the kept IDs %v, want the publish wait with the dead drops let go of and the IDs %v kept as they were", err, a.stdout, s.Recovery, s.KeptIDs(), signed.Records)
				}
				return
			}
			// A record built in the same second as the one it replaces has its bytes, and so its ID.
			a.admin.Now = func() time.Time { return time.Now().Add(time.Minute) }
			a.old.co.now = a.admin.Now
			doc := a.dropsWait(t)
			d, _ := a.recordedDrops(t)
			var kept []string
			if tc.keepsAgents {
				kept = agents
			}
			newCuts := len(cuts)
			if tc.servedCut {
				kept, newCuts = slices.Concat(kept, cuts), 0
			}
			fresh := !slices.ContainsFunc(d.Records, func(id string) bool { return slices.Contains(signed.Records, id) })
			if got := a.state(t).KeptIDs(); !slices.Equal(got, kept) || len(d.Records) != len(signed.Records)-len(kept) || d.Cuts != newCuts || !fresh ||
				!slices.Equal(doc.Drops.Records, slices.Concat(kept, d.Records)) || doc.Posted != (len(kept) > 0) {
				t.Errorf("the state keeps %v, and the new drops record %v, of which %d are cuts, and list %v with posted %v, want %v kept, %d new records with %d cuts and none of %v, and the kept IDs listed first",
					got, d.Records, d.Cuts, doc.Drops.Records, doc.Posted, kept, len(signed.Records)-len(kept), newCuts, signed.Records)
			}
		})
	}
}

func lostPhoneOnWeb1(t *testing.T) *recoveryWorld {
	t.Helper()
	h := newHostRecovery(t, "web1")
	h.old.phonePublishes(t, withoutTheMac)
	h.serve(t, "web1", h.backup, h.backup)
	return h.recoveryWorld
}

func carryRecovery(t *testing.T) *appRecovery {
	t.Helper()
	return appRecoveryOf(t, lostPhoneOnWeb1(t))
}

func (r *recoveryWorld) phoneSigns(t *testing.T, rev bundle.Revocation) *commonv1.Entry {
	t.Helper()
	rev.Tenant, rev.Role, rev.Scope = tenant, "owner", cmp.Or(rev.Scope, names.ScopeTenant)
	_, msg, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, rev)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(r.old.phone, bundle.NamespaceRevokeOwner, msg)
	if err != nil {
		t.Fatal(err)
	}
	e := &commonv1.Entry{Object: msg, Sigs: [][]byte{sig}}
	r.old.co.listed = append(r.old.co.listed, e)
	return e
}

func (a *appRecovery) carriedOf(t *testing.T, d *keys.RecordedDrops) []bundle.Revocation {
	t.Helper()
	revs := make([]bundle.Revocation, d.Carried)
	for i, id := range d.Records[:d.Carried] {
		e, err := keys.RecoveryEntry(a.paths.Owner, id, keys.RecordEntry)
		if err != nil {
			t.Fatal(err)
		}
		draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, e.GetObject())
		if err != nil {
			t.Fatal(err)
		}
		revs[i], _ = draft.DraftRevocation()
	}
	return revs
}

func TestALostKeysEntryThatActedIsSignedAgainAndEndsTheLines(t *testing.T) {
	t.Parallel()
	a := carryRecovery(t)
	revoked := newKeyLine(t)
	a.phoneSigns(t, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: revoked})})
	doc := a.dropsWait(t)
	d, _ := a.recordedDrops(t)
	carried := a.carriedOf(t, d)
	if len(carried) != 1 || !slices.Equal(targets(carried[0]), []bundle.Target{{Key: revoked}}) || carried[0].Scope != names.ScopeTenant {
		t.Fatalf("the drops carry %+v, want 1 record of tenant scope that revokes %s", carried, revoked)
	}
	if want := "It keeps 1 revocation of phone's admin key, 0 lapse."; len(doc.Drops.Lines) == 0 || doc.Drops.Lines[len(doc.Drops.Lines)-1] != want {
		t.Errorf("the lines are %q, want %q last", doc.Drops.Lines, want)
	}
	a.phoneSigns(t, bundle.Revocation{TS: 2, Add: bundle.NewList(bundle.Target{Key: newKeyLine(t)})})
	if again := a.dropsWait(t); !slices.Equal(again.Drops.Lines, doc.Drops.Lines) || again.Drops.Policy != doc.Drops.Policy {
		t.Errorf("the rerun printed the drops %s with the lines %q, want the recorded %s with %q", again.Drops.Policy, again.Drops.Lines, doc.Drops.Policy, doc.Drops.Lines)
	}
}

func TestADropsWhoseCarryThisBuildCantSignStopsWithNothingSignedUntilDropCarry(t *testing.T) {
	t.Parallel()
	entry := func(t *testing.T, a *appRecovery) string {
		a.phoneSigns(t, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: newKeyLine(t)})})
		return ""
	}
	tests := []struct {
		name  string
		signs func(t *testing.T, a *appRecovery) string
		tune  func(*Publisher)
		want  error
		stop  string
		wayOn bool
	}{
		{"a retire", func(t *testing.T, a *appRecovery) string {
			key := newKeyLine(t)
			target := a.recoveryKeySigns(t, bundle.Revocation{Scope: names.ScopeTenant, TS: 1, Add: bundle.NewList(bundle.Target{Key: key})})
			a.old.co.listed = append(a.old.co.listed, target)
			a.phoneSigns(t, bundle.Revocation{TS: 2, Retire: bundle.NewList(bundle.RecordID(target.GetObject()))})
			return "the key " + fingerprint(t, key) + " loses every login it gives again on "
		}, nil, errAppRecoverCarry, stopCarry, true},
		{"a list past a host's room", func(t *testing.T, a *appRecovery) string {
			a.old.co.listed = append(a.old.co.listed, listedBelow(t, "sha256:"+strings.Repeat("f", 64)))
			entry(t, a)
			return unjudgedLine
		}, func(p *Publisher) { p.listCapOverride = 1 }, errAppRecoverCarry, stopCarry, true},
		{"records too large to keep", entry, func(p *Publisher) { p.maxChangeOverride = 1 }, errAppRecoverCarryTooLarge, stopCarry, true},
		{"lines past their cap", func(t *testing.T, a *appRecovery) string {
			entry(t, a)
			return "1 records that "
		}, func(p *Publisher) { p.maxLinesOverride = 500 }, errAppRecoverCarryLinesTooLarge, stopCarry, true},
		{"copies of the packed record at each timestamp", func(t *testing.T, a *appRecovery) string {
			revoked := bundle.Target{Key: newKeyLine(t)}
			a.phoneSigns(t, bundle.Revocation{TS: 1, Add: bundle.NewList(revoked)})
			now, copies := uint64(time.Now().Unix()), []string(nil) //nolint:gosec // G115: the clock is after 1970
			for ts := now; ts < now+60; ts++ {
				copies = append(copies, bundle.RecordID(a.phoneSigns(t, bundle.Revocation{TS: ts, Add: bundle.NewList(revoked)}).GetObject()))
			}
			a.phoneSigns(t, bundle.Revocation{TS: 2, Retire: bundle.NewList(copies...)})
			return ""
		}, nil, bundle.ErrInvalid, stopCarry, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := carryRecovery(t)
			shows := tc.signs(t, a)
			a.tune = tc.tune
			err := a.run(t)
			if !errors.Is(err, tc.want) || strings.Contains(fmt.Sprint(err), "--drop-carry") != tc.wayOn {
				t.Fatalf("the run = %v, want the stop %v, naming --drop-carry %t", err, tc.want, tc.wayOn)
			}
			if s := a.state(t); a.stdout.String() != a.wantDoc(t, func(d *recoverAppDoc) { d.Stop = &tc.stop }) || s.Recovery != nil {
				t.Errorf("the run printed %q and the state records %+v, want the document of the stop %s and no record", a.stdout, s.Recovery, tc.stop)
			}
			a.stdout.Reset()
			a.dropCarry = true
			doc := a.dropsWait(t)
			if d, _ := a.recordedDrops(t); d.Carried != 0 || shows != "" && !slices.ContainsFunc(doc.Drops.Lines, func(l string) bool { return strings.HasPrefix(l, shows) }) {
				t.Errorf("the drops of --drop-carry carry %d records with the lines %q, want none and a line that starts %q", d.Carried, doc.Drops.Lines, shows)
			}
			a.tune, a.dropCarry, a.confirm = nil, false, doc.Drops.Policy
			if err := a.run(t); !errors.Is(err, errAppRecoverNoRecoveryCall) {
				t.Errorf("the yes = %v, want the stop after the drops landed", err)
			}
		})
	}
}

func TestADropsWhoseSigningFailsPartwayRecordsNoSignature(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac)
	a.confirm = a.dropsWait(t).Drops.Policy
	inner, asks := a.admin.Passphrase, 0
	a.admin.Passphrase = func(prompt string) ([]byte, error) {
		if asks++; asks == 4 {
			return nil, errors.New("cancelled")
		}
		return inner(prompt)
	}
	if err := a.run(t); err == nil || errors.Is(err, errAppRecoverNotBuilt) || errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run = %v, want the failure to open the key for the policy", err)
	}
	a.nothingSigned(t)
	if kept := a.state(t).RecoveryKept; len(kept) != 0 {
		t.Errorf("the state keeps the IDs %v, want none, because no record was signed", kept)
	}
}

func TestTheDropsWordTheCarryAsTheTerminalsRevokeOfTheSameDeviceDoes(t *testing.T) {
	t.Parallel()
	a := carryRecovery(t)
	a.phoneSigns(t, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: newKeyLine(t)})})
	lines := a.dropsWait(t).Drops.Lines
	terminal := newDeviceOf(t, a.old)
	terminal.answer(slices.Repeat([]string{"y"}, 8)...)
	if err := terminal.recoverNow(t); err != nil {
		t.Fatalf("the terminal's recovery = %v", err)
	}
	shown := terminal.out.String()
	for _, line := range lines {
		if !strings.Contains(shown, line+"\n") {
			t.Errorf("the drops show %q, which the terminal does not:\n%s", line, terminal.out)
		}
	}
}

func TestTheYesPostsTheCarriedRecordBeforeThePolicyAndAsksForItOnce(t *testing.T) {
	t.Parallel()
	a := carryRecovery(t)
	a.phoneSigns(t, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: newKeyLine(t)})})
	a.confirm = a.dropsWait(t).Drops.Policy
	d, _ := a.recordedDrops(t)
	co := a.old.co
	policiesAt := map[string]int{}
	answer := func(entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		resp := &ownerv1.OwnerServicePostRecordsResponse{}
		for _, e := range entries {
			policiesAt[bundle.RecordID(e.GetObject())] = len(co.requests)
			resp.Results = append(resp.Results, &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED})
		}
		return resp, nil
	}
	co.answerRecords.Store(&answer)
	before := len(co.requests)
	asked := a.old.countAsks(t)
	if err := a.run(t); !errors.Is(err, errAppRecoverNoRecoveryCall) {
		t.Fatalf("the yes = %v, want the stop after the drops landed", err)
	}
	if n := asked(); d.Carried != 1 || n != 4+len(d.Records) {
		t.Errorf("the yes asked the passphrase %d times for drops of %d records, %d of them carried, want 1 carried and %d asks: the check, the read tokens, each record, the policy and the recovery publish",
			n, len(d.Records), d.Carried, 4+len(d.Records))
	}
	if got, ok := policiesAt[d.Records[0]]; !ok || got != before {
		t.Errorf("the carried record was posted (%v) after %d policies, want it posted before the drops' policy, after %d", ok, got, before)
	}
}

func TestTheYesSignsAndPostsACarriedRecordOfOneServersScope(t *testing.T) {
	t.Parallel()
	a := carryRecovery(t)
	a.phoneSigns(t, bundle.Revocation{TS: 1, Scope: names.ScopeServerPrefix + "web1", Add: bundle.NewList(bundle.Target{Key: newKeyLine(t)})})
	a.confirm = a.dropsWait(t).Drops.Policy
	d, _ := a.recordedDrops(t)
	carried := a.carriedOf(t, d)
	if err := a.run(t); !errors.Is(err, errAppRecoverNoRecoveryCall) {
		t.Fatalf("the yes = %v, want the stop after the drops landed", err)
	}
	if len(carried) != 1 || carried[0].Scope != names.ScopeServerPrefix+"web1" || !slices.Contains(a.postedIDs(), d.Records[0]) {
		t.Errorf("the drops carry %+v and the yes posted %v, want 1 record of web1's scope posted", carried, a.postedIDs())
	}
}

func TestDropsBuiltAgainCarryNothingThatAPostedCarriedRecordKeeps(t *testing.T) {
	t.Parallel()
	a := carryRecovery(t)
	a.phoneSigns(t, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: newKeyLine(t)})})
	a.signedButUnpublished(t)
	signed, _ := a.recordedDrops(t)
	co := a.old.co
	i := slices.IndexFunc(co.posted, func(e *commonv1.Entry) bool { return bundle.RecordID(e.GetObject()) == signed.Records[0] })
	if signed.Carried != 1 || i < 0 {
		t.Fatalf("the yes posted %v of the drops %+v, want their 1 carried record among them", a.postedIDs(), signed)
	}
	co.listed = append(co.listed, co.posted[i])
	a.old.phonePublishes(t, expiresUp)
	once := a.recoveryKeySigns(t, bundle.Revocation{Scope: names.ScopeTenant, TS: 3, Add: bundle.NewList(bundle.Target{Key: newKeyLine(t)})})
	co.listed = append(co.listed, once)
	calls := 0
	unlist := func() {
		if calls++; calls == 2 {
			co.mu.Lock()
			co.listed = slices.DeleteFunc(co.listed, func(e *commonv1.Entry) bool { return e == once })
			co.mu.Unlock()
		}
	}
	co.onList.Store(&unlist)
	doc := a.dropsWait(t)
	if !keptHolds(t, a.paths.Owner, once) {
		t.Error("the record that only the test of the kept IDs listed is not in the kept set")
	}
	d, _ := a.recordedDrops(t)
	if want := "It keeps 1 revocation of phone's admin key, 0 lapse."; d.Carried != 0 || !slices.Contains(a.state(t).KeptIDs(), signed.Records[0]) || len(doc.Drops.Lines) == 0 || doc.Drops.Lines[len(doc.Drops.Lines)-1] != want {
		t.Errorf("the new drops carry %d records, the state keeps %v and the lines are %q, want no carried record, %s kept and %q last",
			d.Carried, a.state(t).KeptIDs(), doc.Drops.Lines, signed.Records[0], want)
	}
}

func TestDropsBuiltAgainRevokeTenantWideAnAgentThatAKeptRecordRevokesOnOneServer(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac, withTheAgent(t, "bot"))
	a.dropsWait(t)
	bot, _ := a.head(t).Agents.Get("bot")
	kept := a.recoveryKeySigns(t, bundle.Revocation{Scope: names.ScopeServerPrefix + "web1", TS: 2, Add: bundle.NewList(bundle.Target{Key: bot.Key})})
	a.old.co.listed = append(a.old.co.listed, kept)
	s := a.state(t)
	s.RecoveryKept = append(s.RecoveryKept, keys.KeptRecord{ID: bundle.RecordID(kept.GetObject())})
	if err := keys.Save(a.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
	a.old.phonePublishes(t, expiresUp)
	a.dropsWait(t)
	d, _ := a.recordedDrops(t)
	others, _ := d.Split()
	var revoked [][]string
	for _, id := range others[d.Carried:] {
		e, err := keys.RecoveryEntry(a.paths.Owner, id, keys.RecordEntry)
		if err != nil {
			t.Fatal(err)
		}
		revoked = append(revoked, recordAdds(t, e.GetObject()))
	}
	if want := [][]string{{bot.Key}}; !slices.EqualFunc(revoked, want, slices.Equal) {
		t.Errorf("the new drops hold the device records %q, want the 1 record of the tenant's scope %q", revoked, want)
	}
}

func TestTheLargestDropsOwnLinesFitTheRoomBesideTheCarrysDescription(t *testing.T) {
	t.Parallel()
	name := func(i int) string { return fmt.Sprintf("%s%03d", strings.Repeat("a", 29), i) }
	keysOf := func(kind recovery.Kind, n int) []recovery.Key {
		out := make([]recovery.Key, n)
		for i := range out {
			out[i] = recovery.Key{Kind: kind, Line: keyLineOf(t), Name: name(i)}
		}
		return out
	}
	agents := keysOf(recovery.Agent, 256)
	b := beside{
		chosen:   slices.Concat(keysOf(recovery.Admin, 16), keysOf(recovery.Read, 16), keysOf(recovery.BreakGlass, 16), agents),
		otherKey: agents,
		kept:     keysOf(recovery.Admin, 4),
	}
	for i := range 64 {
		b.delegations = append(b.delegations, name(i))
	}
	lines := dropLines(name(0), 1, b)
	for i := 1; i < 16; i++ {
		lines = append(lines, dropLines(name(i), 1, beside{})...)
	}
	if n := keys.DescriptionBytes(lines); n > keys.LinesBeside {
		t.Errorf("the largest drop's own lines are %d bytes, past the %d that the lines file keeps beside the carry", n, keys.LinesBeside)
	}
}

func TestTheDropsLinesLeadWithTheFloorsHeadline(t *testing.T) {
	t.Parallel()
	head := publishedWorld(t).followed(t)
	cr := &carry{rest: signer.MaxAfterPair + 1, keep: keepEvery(nil)}
	carried, err := cr.text(head.Doc())
	if err != nil {
		t.Fatal(err)
	}
	lines, err := revocation{head: head}.dropsText(carried, head.Doc(), appChoice{})
	if err != nil || len(lines) == 0 || lines[0] != floodHeadline {
		t.Errorf("the lines are %q (%v), want the floor's headline first", lines, err)
	}
}

func TestADropCarryRunBuildsDropsThatCarryNothingAndEveryLaterBuildCarriesNothing(t *testing.T) {
	t.Parallel()
	a := carryRecovery(t)
	a.phoneSigns(t, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: newKeyLine(t)})})
	kept := a.dropsWait(t)
	// The next policy's expiry is the clock's second plus the life, so 2 builds in the same second give 1 policy.
	a.admin.Now = func() time.Time { return time.Now().Add(time.Minute) }
	a.old.co.now = a.admin.Now
	a.dropCarry = true
	dropped := a.dropsWait(t)
	d, _ := a.recordedDrops(t)
	if lapse := "It keeps 0 revocations of phone's admin key, 1 lapses."; d.Carried != 0 || dropped.Drops.Policy == kept.Drops.Policy || !slices.Contains(dropped.Drops.Lines, lapse) {
		t.Errorf("the drops of --drop-carry carry %d records under %s, with the lines %q, want none under a policy other than %s and the line %q",
			d.Carried, dropped.Drops.Policy, dropped.Drops.Lines, kept.Drops.Policy, lapse)
	}
	a.dropCarry = false
	a.old.phonePublishes(t, expiresUp)
	a.dropsWait(t)
	if d, _ := a.recordedDrops(t); d.Carried != 0 {
		t.Errorf("the drops built after the head moved carry %d records, want none, because the state recorded --drop-carry", d.Carried)
	}
}

func TestADropCarryRunOnSignedDropsSendsThemAsTheyAreAndSaysSo(t *testing.T) {
	t.Parallel()
	a := carryRecovery(t)
	a.phoneSigns(t, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: newKeyLine(t)})})
	a.signedButUnpublished(t)
	signed, _ := a.recordedDrops(t)
	a.dropCarry = true
	if err := a.run(t); !errors.Is(err, errAppRecoverNoRecoveryCall) {
		t.Fatalf("the rerun = %v, want the stop after the signed drops landed", err)
	}
	if told := a.out.String(); signed.Carried != 1 || !strings.Contains(told, "so --drop-carry changes nothing") {
		t.Errorf("the signed drops carry %d records, and the rerun told %q, want 1 carried and a line that --drop-carry changes nothing", signed.Carried, told)
	}
}

func TestARecordThatHoldsMarksAndNoDropsBuildsDropsInsteadOfReadingThem(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		edit func(t *testing.T, a *appRecovery, s *keys.State)
	}{
		{name: "a record of marks alone", edit: func(_ *testing.T, _ *appRecovery, s *keys.State) { s.Recovery = &keys.Recovery{Done: true} }},
		{name: "dead drops beside a mark", edit: func(t *testing.T, a *appRecovery, s *keys.State) {
			s.Recovery.Done = true
			a.old.phonePublishes(t, expiresUp)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAppRecovery(t, withoutTheMac)
			a.dropsWait(t)
			s := a.state(t)
			tc.edit(t, a, &s)
			if err := keys.Save(a.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			a.dropsWait(t)
			if rec := a.state(t).Recovery; rec == nil || rec.Drops == nil || !rec.Done {
				t.Errorf("the record after the run is %+v, want the new drops beside the Done mark", rec)
			}
		})
	}
}
