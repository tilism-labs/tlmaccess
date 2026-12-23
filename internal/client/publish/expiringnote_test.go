package publish

import (
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

func TestStatusWarnsOfAPolicyThatExpiresWithinThirtyDaysAndNotBefore(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		name string
		left time.Duration
		want string
	}{
		{"31 days left", 31 * 24 * time.Hour, ""},
		{"30 days left", 30 * 24 * time.Hour, "in 30 days"},
		{"1 hour left", time.Hour, "in 0 days"},
		{"expired", -time.Second, ""},
	} {
		got := expiringNote(policydoc.Doc{Expires: now.Add(c.left).Unix()}, now)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: status says %q, want %q", c.name, got, c.want)
		}
	}
}
