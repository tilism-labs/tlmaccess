package publish

import (
	"bytes"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

func TestHostAddKeepsTheLoginThatPushesUseUnlessAGrantGivesItAlready(t *testing.T) {
	t.Parallel()
	const tail = "}\nroutine_sync_hours: 24\n"
	for _, tc := range []struct {
		name, file, wantLogin string
	}{
		{name: "a server that root logs in to", file: "hosts:\n  web1: {target: " + addTarget + tail, wantLogin: "deploy"},
		{name: "a server with Tilism Access's root account", wantLogin: "deploy",
			file: "hosts:\n  web1: {target: " + addTarget + ", root_account: " + names.TilismRootAccount + tail},
		{name: "a target of root, which the root login covers",
			file: "hosts:\n  web1: {target: root@" + addHost + tail + "grants:\n  - {who: owner, as: root, on: web1}\n"},
		{name: "a file whose grant on every server gives the login already",
			file: "hosts:\n  web1: {target: " + addTarget + tail + "grants:\n  - {who: owner, as: deploy, on: \"*\"}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ad := &addition{a: HostAdd{Name: "web1"}}
			next, err := ad.withPushLogin([]byte(tc.file))
			if err != nil {
				t.Fatal(err)
			}
			f, _ := policy.Decode(next)
			granted := false
			for _, g := range f.Grants.All() {
				granted = granted || (g.Kind() == policydoc.OwnerGrant && g.As == tc.wantLogin && g.On == "web1")
			}
			if ad.pushLogin != tc.wantLogin || granted != (tc.wantLogin != "") || bytes.Equal(next, []byte(tc.file)) != (tc.wantLogin == "") {
				t.Errorf("the edit added the login %q (grant %v), want %q:\n%s", ad.pushLogin, granted, tc.wantLogin, next)
			}
		})
	}
}
