package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

func TestACompileOnNoServiceRefusesAServerWithoutTheOwnerLoginThatPushesUse(t *testing.T) {
	const web1 = "hosts:\n  web1: {target: ops@web1.example.test}\n"
	for _, tc := range []struct {
		name, text string
		managed    bool
		refused    bool
	}{
		{name: "no owner grant", text: web1, refused: true},
		{name: "an owner grant of another account", text: web1 + "grants:\n  - {who: owner, as: root, on: web1}\n", refused: true},
		{name: "the owner grant on the server", text: web1 + "grants:\n  - {who: owner, as: ops, on: web1}\n"},
		{name: "the owner grant on every server", text: web1 + "grants:\n  - {who: owner, as: ops, on: \"*\"}\n"},
		{name: "a target of root that root logs in as", text: "hosts:\n  web1: {target: root@web1.example.test}\ngrants:\n  - {who: owner, as: root, on: web1}\n"},
		{name: "a target of root where only Tilism Access's root account logs in", refused: true,
			text: "hosts:\n  web1: {target: root@web1.example.test, root_account: " + names.TilismRootAccount + "}\ngrants:\n  - {who: owner, as: root, on: web1}\n"},
		{name: "an account at a service", text: web1, managed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, found := Decode([]byte(tc.text))
			if len(found) > 0 {
				t.Fatalf("decode: %v", strs(found))
			}
			s := headSources(t)
			if !tc.managed {
				local(&s)
			}
			_, _, err := Compile(f, s)
			var field *policydoc.FieldError
			pushLogin := errors.As(err, &field) && strings.Contains(err.Error(), "this device pushes to web1 as")
			if pushLogin != tc.refused || !tc.refused && err != nil {
				t.Errorf("compile = %v, want the push-login refusal: %v", err, tc.refused)
			}
		})
	}
}
