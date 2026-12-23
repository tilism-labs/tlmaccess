package publish

import (
	"context"
)

// nudge has the server take the published policy now: over the enrolment's own session when the command table gave this
// run a push ([Publisher.PushOver]), as it does for an account on no service, whose servers fetch nothing, and otherwise by
// asking the server to pull.
func (ad *addition) nudge(ctx context.Context, r reach) {
	s, ok := r.(*sshReach)
	if !ok || ad.p.PushOver == nil {
		r.nudge(ctx)
		return
	}
	if err := ad.p.PushOver(ctx, s.session, ad.a.Name); err != nil {
		say(ad.p.Admin.Out, "Could not send %s your policy: %v. Run tlmaccess host push %s to send it again.\n", ad.a.Name, err, ad.a.Name)
	}
}

// noService reports whether this device's account runs with no service, which gives no narrowing or sync keys and fetches
// nothing for the servers.
func (p Publisher) noService() bool {
	_, s, err := p.Admin.Owner()
	return err == nil && s.Local()
}
