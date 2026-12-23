package keys

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/signer/signertest"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

func TestSetupWaitsListsWhatOwnerSetupLacksInFixedOrder(t *testing.T) {
	mac := Key{Label: "mac", Kind: "se"}
	recovery := []Key{{Label: recoveryLabels[0], Kind: kindRecovery}, {Label: recoveryLabels[1], Kind: kindRecovery}}
	all := []string{waitDeviceKey, waitAccount, waitBackup}
	tests := []struct {
		name  string
		state State
		want  []string
	}{
		{"a new device", State{}, all},
		{"a device key", State{Keys: []Key{mac}}, []string{waitAccount, waitBackup}},
		{"another device's key is not the device key", State{Keys: []Key{{Label: "phone", Kind: kindDevice}}}, all},
		{"the recovery keys are not the device key", State{Keys: recovery}, []string{waitDeviceKey, waitAccount}},
		{"1 recovery key is fewer than 2", State{Keys: []Key{mac, recovery[0]}, Tenant: accountTenant}, []string{waitBackup}},
		{"a key of another kind under a recovery key's label is no recovery key", State{Keys: []Key{mac, recovery[0], {Label: recoveryLabels[1], Kind: "sk"}}, Tenant: accountTenant}, []string{waitBackup}},
		{"a published device waits for no recovery key", State{Keys: []Key{mac}, Tenant: accountTenant, Published: true}, []string{}},
		{"the device key, the recovery keys and an account", State{Keys: append([]Key{mac}, recovery...), Tenant: accountTenant}, []string{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.state.SetupWaits(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("SetupWaits = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestLoadReadsOneJSONValueAndNothingAfterIt(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		wantText string
	}{
		{"a state and a newline", "{\"version\":1}\n", ""},
		{"a second value after the state", "{\"version\":1}\n{\"version\":2}\n", "data follows the JSON value"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, localstate.StateFile), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(dir)
			switch {
			case tc.wantText == "" && err != nil:
				t.Errorf("Load = %v, want the state", err)
			case tc.wantText != "" && (err == nil || !strings.Contains(err.Error(), tc.wantText)):
				t.Errorf("Load = %v, want an error saying %q", err, tc.wantText)
			}
		})
	}
}

func recoveryIndex(dropsVersion, publishVersion int) string {
	h := func(c string) string { return `"sha256:` + strings.Repeat(c, 64) + `"` }
	return fmt.Sprintf(`{"version":1,"recovery":{"drops":{"version":%d,"hash":%s,"keylist":%s,"lines":%s,"facts":%s,"signed":true},"publish":{"version":%d,"hash":%s,"keylist":%s}}}`,
		dropsVersion, h("a"), h("b"), h("e"), h("f"), publishVersion, h("c"), h("d"))
}

func TestAChoiceOfNoneIsToldApartFromNoChoice(t *testing.T) {
	tests := []struct {
		name   string
		record func(s *State) error
		want   bool
	}{
		{"no run recorded a choice", func(*State) error { return nil }, false},
		{"a choice of none", func(s *State) error { return s.RecordLost() }, true},
		{"a choice of 1 key", func(s *State) error {
			return s.RecordLost(policydoc.AdminKey{Key: keyLine(signertest.PublicKey()), Label: "mac"})
		}, true},
		{"a choice that was cleared", func(s *State) error {
			if err := s.RecordLost(); err != nil {
				return err
			}
			s.ClearRecoveryLost()
			return nil
		}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var s State
			if err := tc.record(&s); err != nil {
				t.Fatal(err)
			}
			if got := s.ChoiceRecorded(); got != tc.want {
				t.Errorf("ChoiceRecorded = %t, want %t", got, tc.want)
			}
		})
	}
}

var (
	zeroFingerprint  = "SHA256:" + strings.Repeat("A", 43)
	otherFingerprint = "SHA256:" + strings.Repeat("/", 42) + "8"
)

func cutJSON(field, label, fingerprint string) string {
	if label == "" {
		return fmt.Sprintf(`{"field":%q,"fingerprint":%q}`, field, fingerprint)
	}
	return fmt.Sprintf(`{"field":%q,"label":%q,"fingerprint":%q}`, field, label, fingerprint)
}

var (
	zeroHash   = "sha256:" + strings.Repeat("0", 64)
	itemJSON   = `{"id":"devices","name":"ipad","version":4}`
	signerLine = `"` + keyLine(signertest.PublicKey()) + `"`
)

func walkState(anchor, version int, hash, signers, items string) string {
	return fmt.Sprintf(`{"version":1,"removal_walk":{"anchor_version":%d,"anchor_hash":%q,"version":%d,"hash":%q,"signers":[%s],"items":[%s]}}`,
		anchor, hash, version, hash, signers, items)
}

func readHelperState(store, signerJSON string) string {
	return `{"version":1,"read_key":"` + keyLine(signertest.PublicKey()) + `","read_key_store":"` + store + `","read_key_signer":` + signerJSON + `}`
}

func TestLoadRefusesAStateThatThisTilismDoesNotRead(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		wantText string
	}{
		{"a head with a threshold", `{"version":1,"head":{"version":1,"hash":"sha256:00","threshold":1}}`, ""},
		{"a head with no threshold", `{"version":1,"head":{"version":1,"hash":"sha256:00"}}`, "a head with no threshold"},
		{"signed drops and a publish above them", recoveryIndex(3, 4), ""},
		{"a recovery publish at its drops' version", recoveryIndex(3, 3), "not above the signed drops"},
		{"drops at version 1", recoveryIndex(1, 4), "the version is 1"},
		{"a policy that is not named by a hash", strings.Replace(recoveryIndex(3, 4), strings.Repeat("a", 64), "zz", 1), "not named by a hash"},
		{"a grants server that is not a host name", strings.Replace(recoveryIndex(3, 4), `"signed":true`,
			`"grants":[{"server":"not a host","hash":"sha256:`+strings.Repeat("e", 64)+`"}],"signed":true`, 1), "not a host name"},
		{"marks and no publish", `{"version":1,"recovery":{"cut_refused":[` + cutJSON("admin_keys", "old", zeroFingerprint) +
			`,` + cutJSON("break_glass", "", otherFingerprint) + `],"refused":["db1"],"done":true}}`, ""},
		{"a refused cut's label that is no key name", `{"version":1,"recovery":{"cut_refused":[` + cutJSON("admin_keys", "Not A Name", zeroFingerprint) + `]}}`, "is not a name that a policy holds"},
		{"a refused cut's fingerprint that is no fingerprint", `{"version":1,"recovery":{"cut_refused":[` + cutJSON("break_glass", "", "SHA256:abc") + `]}}`, "is not a fingerprint"},
		{"a refused cut's field that no cut revokes", `{"version":1,"recovery":{"cut_refused":[` + cutJSON("hosts", "old", zeroFingerprint) + `]}}`, "is not a field whose keys a cut revokes"},
		{"a refused cut of the agents", `{"version":1,"recovery":{"cut_refused":[` + cutJSON("agents", "", "") + `]}}`, ""},
		{"a refused cut of the agents that holds a fingerprint", `{"version":1,"recovery":{"cut_refused":[` + cutJSON("agents", "", zeroFingerprint) + `]}}`, "names no key"},
		{"a key whose refused cut is marked twice", `{"version":1,"recovery":{"cut_refused":[` + cutJSON("admin_keys", "old", zeroFingerprint) +
			`,` + cutJSON("break_glass", "", zeroFingerprint) + `]}}`, "is marked twice"},
		{"a server whose refused grants document is marked twice", `{"version":1,"recovery":{"refused":["db1","db1"]}}`, "is marked twice"},
		{"a refused server that is not a host name", `{"version":1,"recovery":{"refused":["not a host"]}}`, "is not a name that a policy holds"},
		{"a lost device's label that is empty", `{"version":1,"recovery_lost_devices":[""]}`, "is not a name that a policy holds"},
		{"a lost device's label that is a name", `{"version":1,"recovery_lost_devices":["mac"]}`, ""},
		{"a host whose upload was refused as not newer", `{"version":1,"not_newer":["db1"]}`, ""},
		{"a host refused as not newer that is no host name", `{"version":1,"not_newer":["Not A Host"]}`, "is not a name that a policy holds"},
		{"a console origin in its 1 spelling", `{"version":1,"console_site":"https://console.example.com"}`, ""},
		{"a console origin in another spelling", `{"version":1,"console_site":"https://console.example.com:443"}`, "not in its one spelling"},
		{"a console origin over its cap", `{"version":1,"console_site":"https://` + strings.Repeat("a.", 110) + `com"}`, "over 224"},
		{"a removal's host key document of a server that is no host name", strings.Replace(recoveryIndex(3, 4), `"signed":true`,
			`"host_keys":[{"server":"not a host","hash":"sha256:`+strings.Repeat("e", 64)+`"}],"signed":true`, 1), "is not a name that a policy holds"},
		{"a read key helper that is pinned", readHelperState(helperReadKeyStore, `{"kind":"exec","cmd":["/usr/bin/h","--key","read"],"pub":"`+signertest.Pub()+`"}`), ""},
		{"a read key that is not the key the signer pins", strings.Replace(
			readHelperState(helperReadKeyStore, `{"kind":"exec","cmd":["/usr/bin/h"],"pub":"`+signertest.Pub()+`"}`),
			keyLine(signertest.PublicKey()), keyLine(signertest.OtherPublicKey()), 1), "is not the key that its read key signer pins"},
		{"a pinned signer and no read key", `{"version":1,"read_key_store":"helper","read_key_signer":{"kind":"exec","cmd":["/usr/bin/h"],"pub":"` +
			signertest.Pub() + `"}}`, "and no read key"},
		{"the helper's store and no signer", `{"version":1,"read_key_store":"helper"}`, "no read key signer"},
		{"a signer and another store", readHelperState(appReadKeyStore, `{"kind":"exec","cmd":["/usr/bin/h"],"pub":"`+signertest.Pub()+`"}`), "not a helper"},
		{"a signer that pins no key", readHelperState(helperReadKeyStore, `{"kind":"exec","cmd":["/usr/bin/h"]}`), "pins no key"},
		{"a signer that asks for presence", readHelperState(helperReadKeyStore, `{"kind":"exec","cmd":["/usr/bin/h"],"presence":true,"pub":"`+signertest.Pub()+`"}`), "asks for presence"},
		{"the app's options-only config", readHelperState(helperReadKeyStore, `{"kind":"exec","cmd":["--key","read"],"pub":"`+signertest.Pub()+`"}`), "path of a program"},
		{"a signer that is no exec helper", readHelperState(helperReadKeyStore, `{"kind":"file","path":"/k","pub":"`+signertest.Pub()+`"}`), "is of kind"},
		{"dismissed items and the CA", `{"version":1,"restore_dismissed":[{"id":"devices","name":"ipad","version":4},{"id":"ca","version":4}]}`, ""},
		{"a dismissed item that is no item's", `{"version":1,"restore_dismissed":[{"id":"phones","name":"ipad","version":4}]}`, "is no id of the checklist"},
		{"a dismissed item with no version", `{"version":1,"restore_dismissed":[{"id":"devices","name":"ipad"}]}`, "has no version"},
		{"an item dismissed twice", `{"version":1,"restore_dismissed":[{"id":"devices","name":"ipad","version":4},{"id":"devices","name":"ipad","version":5}]}`, "dismissed twice"},
		{"a removal that keeps a device", `{"version":1,"removal":{"label":"mac","lost":"` + zeroFingerprint + `","keep":["ipad"]}}`, ""},
		{"a removal whose lost key is no fingerprint", `{"version":1,"removal":{"label":"mac","lost":"abc"}}`, "is no fingerprint"},
		{"a removal that keeps the lost device", `{"version":1,"removal":{"label":"mac","lost":"` + zeroFingerprint + `","keep":["mac"]}}`, "is the lost one's"},
		{"a removal that keeps a device twice", `{"version":1,"removal":{"label":"mac","lost":"` + zeroFingerprint + `","keep":["ipad","ipad"]}}`, "keeps a label twice"},
		{"a recovery form that is neither", `{"version":1,"recovery_form":"phone"}`, "recovery form"},
		{"more dismissed items than the checklist can name", `{"version":1,"restore_dismissed":[` +
			strings.Repeat(`{"id":"ca","version":4},`, maxChecklistItems) + `{"id":"ca","version":4}]}`, "can exist"},
		{"a removal whose label is no label", `{"version":1,"removal":{"label":"Mac","lost":"` + zeroFingerprint + `"}}`, "is no label of an admin key"},
		{"a walk of the chain with an item", walkState(2, 5, zeroHash, signerLine, itemJSON), ""},
		{"a walk to a version below its anchor", walkState(5, 2, zeroHash, signerLine, itemJSON), "walked to version 2"},
		{"a walk with a hash that is no document's", walkState(2, 5, "abc", signerLine, itemJSON), "no document's"},
		{"a walk with no signer", walkState(2, 5, zeroHash, "", itemJSON), "names 0 signers"},
		{"a walk whose signer is no key", walkState(2, 5, zeroHash, `"x"`, itemJSON), "a signer"},
		{"a walk with an item that is no item's", walkState(2, 5, zeroHash, signerLine, `{"id":"phones","name":"ipad","version":4}`), "an item"},
		{"a walk with an item that its anchor's version took", walkState(2, 5, zeroHash, signerLine, `{"id":"ca","version":2}`), "was taken at version 2"},
		{"a walk with an item twice", walkState(2, 5, zeroHash, signerLine, itemJSON+","+itemJSON), "twice"},
		{"a walk with more items than are kept", walkState(2, 5, zeroHash, signerLine, strings.Repeat(itemJSON+",", MaxWalkedItems)+itemJSON), "at most"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, localstate.StateFile), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(dir)
			switch {
			case tc.wantText == "" && err != nil:
				t.Errorf("Load = %v, want the state", err)
			case tc.wantText != "" && (err == nil || !strings.Contains(err.Error(), tc.wantText)):
				t.Errorf("Load = %v, want %s", err, tc.wantText)
			}
		})
	}
}

// A release from before accounts with no service reads only version 1 and refuses a later one, so a local state is
// version 2 and a managed state stays version 1.
func TestALocalStateIsVersion2SoAnOlderReleaseRefusesItAndAManagedOneStaysVersion1(t *testing.T) {
	for _, tc := range []struct {
		name, url string
		want      int
	}{{"no service", svc.LocalURL, localStateVersion}, {"a service", accountURL, stateVersion}} {
		dir := t.TempDir()
		if err := Save(dir, State{Tenant: accountTenant, CoordinatorURL: tc.url, CoordinatorPin: svc.LocalPin}); err != nil {
			t.Fatal(err)
		}
		if got, err := Load(dir); err != nil || got.Version != tc.want {
			t.Errorf("a state at %s saved as version %d (%v), want %d", tc.name, got.Version, err, tc.want)
		}
	}
	for _, raw := range []string{
		fmt.Sprintf(`{"version":2,"keys":[],"tenant":%q,"coordinator_url":%q,"coordinator_pin":%q}`, accountTenant, accountURL, svc.LocalPin),
		fmt.Sprintf(`{"version":3,"keys":[],"tenant":%q,"coordinator_url":%q,"coordinator_pin":%q}`, accountTenant, svc.LocalURL, svc.LocalPin),
	} {
		if _, err := parseState([]byte(raw)); !errors.Is(err, ErrNewerState) {
			t.Errorf("parseState(%s) = %v, want %v", raw, err, ErrNewerState)
		}
	}
}

// Every reader of the owner state gets its mode already checked against the stored head, so a state edited into local
// mode over a managed head stops every command.
func TestLoadRefusesAStateWhoseModeDisagreesWithTheStoredHead(t *testing.T) {
	for _, tc := range []struct {
		name, stateURL, headURL string
		want                    error
	}{
		{"no service over a head with no coordinator", svc.LocalURL, "", nil},
		{"a service over a head that names it", accountURL, accountURL, nil},
		{"no service over a head that names a coordinator", svc.LocalURL, accountURL, ErrModesDisagree},
		{"a service over a head with no coordinator, which coordinator_url's being optional allows", accountURL, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := Save(dir, State{Tenant: accountTenant, CoordinatorURL: tc.stateURL, CoordinatorPin: svc.LocalPin}); err != nil {
				t.Fatal(err)
			}
			doc := fmt.Sprintf(`{"services":{"coordinator_url":%q}}`, tc.headURL)
			raw, err := json.Marshal(policydoc.Saved{Version: 1, Signed: policydoc.Signed{Doc: []byte(doc)}})
			if err != nil {
				t.Fatal(err)
			}
			if err := localstate.WriteFile(filepath.Join(dir, localstate.FollowerFile), raw); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(dir); !errors.Is(err, tc.want) {
				t.Fatalf("Load = %v, want %v", err, tc.want)
			}
		})
	}
}
