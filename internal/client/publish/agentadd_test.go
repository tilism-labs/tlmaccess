package publish

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/join"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/pkg/agentdoc"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

const leftOpenText = "can approve it until then"

type agentWorld struct{ *world }

func newAgentWorld(t *testing.T) *agentWorld { return agentWorldOn(t, publishedWorld(t)) }

func agentWorldOn(t *testing.T, w *world) *agentWorld {
	t.Helper()
	narrowing, sync := keyLineOf(t), p384LineOf(t)
	w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	w.saveStore(t, enrolledHosts(t, "web1", "web2"))
	if _, err := w.publishFile(t, serversChanged); err != nil {
		t.Fatalf("the publish of the head: %v", err)
	}
	w.phonePublishes(t, func(d *policydoc.Doc) { d.RoutineCA = keyLineOf(t) })
	return &agentWorld{w}
}

func (w *agentWorld) add(t *testing.T, name, keyLine, answer string) error {
	t.Helper()
	w.admin.In = strings.NewReader(answer)
	return w.publisher().publishAgent(t.Context(), w.paths, name, keyLine, "", "the code matched")
}

func (w *agentWorld) file(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(w.paths.Owner, policy.FileName))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAnAgentPublishThatDoesNotHappenRestoresPolicyYAML(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		key     func(t *testing.T, w *agentWorld) string
		noBatch bool
		answer  string
		want    string
	}{
		{"the owner declines the publish", func(t *testing.T, _ *agentWorld) string { return keyLineOf(t) }, true, "n\n", "restored"},
		{"the key is also an admin key", func(t *testing.T, w *agentWorld) string { return adminLine(w.headDoc(t), "phone") }, false, "y\n", "restored"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newAgentWorld(t)
			if tc.noBatch {
				w.helper.withoutBatches(t)
			}
			key := tc.key(t, w)
			before, version, asked, requests := w.file(t), w.headDoc(t).Version, len(w.asked(t)), len(w.co.requests)
			err := w.add(t, "bot", key, tc.answer)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("publishAgent = %v, want an error that says %q", err, tc.want)
			}
			if after := w.file(t); !bytes.Equal(after, before) || w.headDoc(t).Version != version || len(w.signedSince(t, asked)) != 0 || len(w.co.requests) != requests {
				t.Errorf("policy.yaml is %q, the head is version %d, the helper signed %v and the coordinator took %d more requests, want the file as it was (%q), version %d and none of the rest", after, w.headDoc(t).Version, w.signedSince(t, asked), len(w.co.requests)-requests, before, version)
			}
			if waits, statErr := localstate.PendingPublishExists(w.paths.Owner); statErr != nil || waits {
				t.Errorf("a signed pair waits = %v (%v), want none", waits, statErr)
			}
		})
	}
}

func TestAnAgentPublishCarriesTheGrantsWrittenForIt(t *testing.T) {
	t.Parallel()
	w := newAgentWorld(t)
	w.writePolicy(t, serversChanged+"grants:\n  - {who: bot, as: deploy, on: web1}\n")
	key, version, out := keyLineOf(t), w.headDoc(t).Version, w.out.Len()
	if err := w.add(t, "bot", key, "y\n"); err != nil {
		t.Fatalf("publishAgent: %v\n%s", err, w.out)
	}
	head := w.headDoc(t)
	agent, held := head.Agents.Get("bot")
	if !held || agent.Key != key || head.Version != version+1 || head.Grants.Len() != 1 {
		t.Errorf("the head is version %d, holds the agent = %v with the key %q and %d grants, want version %d, the agent with %q and 1 grant", head.Version, held, agent.Key, head.Grants.Len(), version+1, key)
	}
	told := w.out.String()[out:]
	for _, want := range []string{`the agent "bot" with the key SHA256:`, `the grant to "bot" as "deploy" on "web1"`, `web1: the routine login "deploy@web1"`} {
		if !strings.Contains(told, want) {
			t.Errorf("the diff that the owner confirmed does not say %q:\n%s", want, told)
		}
	}
}

func newAgentAddWorld(t *testing.T) (*inviteWorld, *agentWorld) {
	t.Helper()
	aw := agentWorldOn(t, cliSealedWorld(t))
	return inviteWorldOn(t, aw.world), aw
}

func (w *inviteWorld) joinsAtTheFirstWait(t *testing.T, out *bytes.Buffer, typed func(shown string) string, answer string, onJoined func(held, served *ownerv1.StoredInvite) error) {
	t.Helper()
	w.inv.getAnswer = func(s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		s.State = ownerv1.InviteState_INVITE_STATE_APPROVED
		return s, nil
	}
	w.inv.waitAnswer = func(n int, stored *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		if n != 1 {
			return stored, nil
		}
		tok, err := join.DecodeToken(strings.TrimSpace(out.String()))
		if err != nil {
			return nil, err
		}
		entry, err := w.joinFor(tok)
		if err != nil {
			return nil, err
		}
		held := w.inv.stored[tok.InviteID()]
		held.Join, held.State = entry, ownerv1.InviteState_INVITE_STATE_JOINED
		stored.Join, stored.State = entry, ownerv1.InviteState_INVITE_STATE_JOINED
		if onJoined != nil {
			if err := onJoined(held, stored); err != nil {
				return nil, err
			}
		}
		return stored, nil
	}
	w.typesAtTheReveal(func(shown string) string { return typed(shown) + "\n" + answer })
}

func servesSeal(make func(inv agentdoc.Invite) ([]byte, error)) func(held, served *ownerv1.StoredInvite) error {
	return func(held, served *ownerv1.StoredInvite) error {
		inv, err := agentdoc.DecodeInvite(held.GetInvite().GetPayload())
		if err != nil {
			return err
		}
		seal, err := make(inv)
		if err != nil {
			return err
		}
		held.Seal, served.Seal = seal, seal
		return nil
	}
}

func (w *inviteWorld) othersRevealFirst(t *testing.T, other policydoc.ReadKey) {
	t.Helper()
	ctx, head := t.Context(), w.headDoc(t)
	key, err := sealKeyFor(other.Device).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	w.inv.getAnswer = func(s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		inv := s.GetInvite()
		verified, err := agentdoc.VerifyInvite(ctx, w.verifier, policydoc.NamespaceKeys(head), tenant, inv.GetPayload(), inv.GetSig())
		if err != nil {
			return nil, err
		}
		nonce, err := agentdoc.OpenInvite(verified, head, other.Device, key, s.GetSeal())
		if err != nil {
			return nil, err
		}
		s.Reveals = append([]*ownerv1.InviteReveal{{Device: other.Device, Reveal: nonce}}, s.GetReveals()...)
		return s, nil
	}
}

func sealFor(inv agentdoc.Invite, head policydoc.Doc) ([]byte, error) {
	_, seal, err := agentdoc.SealInvite(inv, head)
	return seal, err
}

func withReadKeys(head policydoc.Doc, reads ...policydoc.ReadKey) policydoc.Doc {
	head.ReadKeys = policydoc.NewList(reads...)
	return head
}

func otherDevice(t *testing.T, head policydoc.Doc) policydoc.ReadKey {
	t.Helper()
	for _, k := range head.AdminKeys.All() {
		taken := slices.ContainsFunc(readKeysSlice(head), func(r policydoc.ReadKey) bool { return r.Device == k.Label })
		if !taken && k.Kind != "recovery" {
			return policydoc.ReadKey{Key: p384LineOf(t), Device: k.Label, SealKey: sealKeyNamed(t, k.Label)}
		}
	}
	t.Fatal("the head has no admin key that another device's read key could name")
	return policydoc.ReadKey{}
}

func ownRead(t *testing.T, w *world, head policydoc.Doc) (own policydoc.ReadKey, others []policydoc.ReadKey) {
	t.Helper()
	s := w.state(t)
	for _, r := range readKeysSlice(head) {
		if names.SameKey(r.Key, s.ReadKey) {
			own = r
		} else {
			others = append(others, r)
		}
	}
	if own.Key == "" {
		t.Fatal("the head holds no read key of this device")
	}
	return own, others
}

func TestAddAgentPublishesAKeyOnlyAfterItsCodeMatchedAndAnswersEachRefusalWithTheInvitesFate(t *testing.T) {
	t.Parallel()
	right := strings.ToLower
	wrong := func(n int) func(string) string {
		return func(shown string) string { return strings.Repeat("ZZZZ-ZZZZ\n", n) + shown }
	}
	tests := []struct {
		name      string
		prepare   func(t *testing.T, w *inviteWorld, aw *agentWorld)
		onJoined  func(t *testing.T, w *inviteWorld) func(held, served *ownerv1.StoredInvite) error
		typed     func(shown string) string
		answer    string
		wantErr   error
		wantText  string
		published bool
		kept      bool
		revealed  bool
		followed  bool
		misses    int
		cancelled ownerv1.CancelReason
		recorded  bool
		told      []string
		untold    string
	}{
		{name: "the code matches on the 1st well-formed try", typed: right, answer: "y\n", published: true, kept: true, revealed: true,
			told: []string{"Ctrl-C stops the wait and leaves the invite open until ", "tlmaccess agent approve " + inviteAgent + " on any of your devices approves it", "the next tlmaccess agent add " + inviteAgent + " offers to cancel it"}},
		{name: "a typo with an en dash, then the code", answer: "y\n", published: true, kept: true, revealed: true,
			typed: func(shown string) string { return strings.Replace(shown, "-", "–", 1) + "\n" + shown },
			told:  []string{"It is not counted"}},
		{name: "2 wrong codes, then the code", typed: wrong(2), answer: "y\n", published: true, kept: true, revealed: true, misses: 2,
			told: []string{"This device takes 2 more", "This device takes 1 more"}},
		{name: "3 wrong codes", typed: wrong(3), answer: "y\n", wantErr: join.ErrMismatch, wantText: "Run tlmaccess agent add " + inviteAgent + " for a new one",
			revealed: true, misses: 3, cancelled: ownerv1.CancelReason_CANCEL_REASON_MISMATCH},
		{name: "the seal's entry opens to a nonce that misses its commit", typed: right, answer: "y\n", wantErr: agentdoc.ErrSeal,
			cancelled: ownerv1.CancelReason_CANCEL_REASON_MISMATCH, recorded: true,
			onJoined: func(t *testing.T, w *inviteWorld) func(held, served *ownerv1.StoredInvite) error {
				head := w.headDoc(t)
				return servesSeal(func(inv agentdoc.Invite) ([]byte, error) { return sealFor(inv, head) })
			}},
		{name: "the seal leaves out a recipient of the head", typed: right, answer: "y\n", wantErr: bundle.ErrChain, wantText: "Approve it on a device that the seal names, or run tlmaccess agent add " + inviteAgent + " again",
			prepare: func(t *testing.T, w *inviteWorld, _ *agentWorld) {
				other := otherDevice(t, w.headDoc(t))
				w.phonePublishes(t, func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...) })
			},
			onJoined: func(t *testing.T, w *inviteWorld) func(held, served *ownerv1.StoredInvite) error {
				head := w.headDoc(t)
				own, _ := ownRead(t, w.world, head)
				return servesSeal(func(inv agentdoc.Invite) ([]byte, error) { return sealFor(inv, withReadKeys(head, own)) })
			}},
		{name: "the seal's version is above the head's", typed: right, answer: "y\n", wantErr: bundle.ErrChain, followed: true,
			onJoined: func(t *testing.T, w *inviteWorld) func(held, served *ownerv1.StoredInvite) error {
				ca, other := keyLineOf(t), otherDevice(t, w.headDoc(t))
				return func(held, served *ownerv1.StoredInvite) error {
					newer, err := w.tryNextPolicy(func(d *policydoc.Doc) { d.RoutineCA = ca }, nil)
					if err != nil {
						return err
					}
					return servesSeal(func(inv agentdoc.Invite) ([]byte, error) {
						return sealFor(inv, withReadKeys(newer, append(readKeysSlice(newer), other)...))
					})(held, served)
				}
			}},
		{name: "the head has no entry for this device's seal key", typed: right, answer: "y\n", wantErr: bundle.ErrScope,
			prepare: func(t *testing.T, w *inviteWorld, _ *agentWorld) {
				own, others := ownRead(t, w.world, w.headDoc(t))
				own.SealKey = sealKeyNamed(t, "not this device's")
				w.phonePublishes(t, func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(append(others, own)...) })
			}},
		{name: "a pin of this invite holds another join's hash", typed: right, answer: "y\n", wantErr: join.ErrPinned, recorded: true,
			onJoined: func(t *testing.T, w *inviteWorld) func(held, served *ownerv1.StoredInvite) error {
				owner := w.paths.Owner
				return func(held, _ *ownerv1.StoredInvite) error {
					inv, err := agentdoc.DecodeInvite(held.GetInvite().GetPayload())
					if err != nil {
						return err
					}
					pins, err := join.OpenPins(owner, time.Unix(int64(inv.TS), 0)) //nolint:gosec // G115: the decoder holds ts to 2^53-1
					if err != nil {
						return err
					}
					return pins.Pin(inv.InviteID, []byte("another join"), time.Unix(int64(inv.Expires), 0)) //nolint:gosec // see above
				}
			}},
		{name: "the first stored reveal is another device's", typed: right, answer: "y\n", wantErr: errOtherDeviceFirst, wantText: `tlmaccess agent approve ` + inviteAgent + ` on "mac" until `, revealed: true, untold: leftOpenText,
			prepare: func(t *testing.T, w *inviteWorld, _ *agentWorld) {
				other := otherDevice(t, w.headDoc(t))
				w.phonePublishes(t, func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...) })
				w.othersRevealFirst(t, other)
			}},
		{name: "the tenant lists a 2nd open invite for the name when the code is due", typed: right, answer: "y\n", wantErr: ErrOtherOpenInvite, untold: leftOpenText,
			prepare: func(_ *testing.T, w *inviteWorld, _ *agentWorld) {
				w.inv.listAnswer = func(n int, rows []*ownerv1.InviteRow) *ownerv1.ListInvitesResponse {
					if n == 2 {
						rows = append(rows, &ownerv1.InviteRow{InviteId: strings.Repeat("ee", 16), Agent: inviteAgent, State: ownerv1.InviteState_INVITE_STATE_OPEN, Expires: rows[0].GetExpires()})
					}
					return &ownerv1.ListInvitesResponse{Invites: rows}
				}
			}},
		{name: "the first stored reveal is one that no device of the head sealed", typed: right, answer: "y\n", wantText: "no device of yours sealed", revealed: true, recorded: true,
			prepare: func(_ *testing.T, w *inviteWorld, _ *agentWorld) {
				w.inv.getAnswer = func(s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
					s.Reveals = append([]*ownerv1.InviteReveal{{Device: "tablet", Reveal: bytes.Repeat([]byte{0x22}, agentdoc.NonceSize)}}, s.GetReveals()...)
					return s, nil
				}
			}},
		{name: "a join that the invite key did not sign", typed: right, answer: "y\n", wantErr: join.ErrBadJoin, cancelled: ownerv1.CancelReason_CANCEL_REASON_OWNER, recorded: true,
			onJoined: func(*testing.T, *inviteWorld) func(held, served *ownerv1.StoredInvite) error {
				return func(held, _ *ownerv1.StoredInvite) error {
					held.Join.Sigs[0] = held.Join.Sigs[1]
					return nil
				}
			}},
		{name: "the service serves a seal that does not decode", typed: right, answer: "y\n", wantText: "a seal that no Tilism Access makes", cancelled: ownerv1.CancelReason_CANCEL_REASON_OWNER, recorded: true,
			onJoined: func(*testing.T, *inviteWorld) func(held, served *ownerv1.StoredInvite) error {
				return func(held, served *ownerv1.StoredInvite) error {
					held.Seal, served.Seal = []byte("not a seal"), []byte("not a seal")
					return nil
				}
			}},
		{name: "RevealInvite answers REFUSAL_STALE", typed: right, answer: "y\n", wantText: "no longer joined", revealed: true,
			prepare: func(_ *testing.T, w *inviteWorld, _ *agentWorld) {
				w.inv.revealAnswer = func(*ownerv1.RevealInviteRequest) *ownerv1.RevealInviteResponse {
					stale := ownerv1.Refusal_REFUSAL_STALE
					return &ownerv1.RevealInviteResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &stale}
				}
			}},
		{name: "the service serves the invite with no seal", typed: right, answer: "y\n", wantErr: join.ErrUnsealed, wantText: "answer y to cancel it",
			onJoined: func(*testing.T, *inviteWorld) func(held, served *ownerv1.StoredInvite) error {
				return func(held, served *ownerv1.StoredInvite) error {
					held.Seal, served.Seal = nil, nil
					return nil
				}
			}},
		{name: "the clock is past expires at the prompt", typed: right, answer: "y\n", wantErr: join.ErrExpired, revealed: true,
			prepare: func(_ *testing.T, w *inviteWorld, _ *agentWorld) {
				w.inv.getAnswer = func(s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
					w.clock.advance(join.InviteLife)
					return s, nil
				}
			}},
		{name: "the owner declines the publish", typed: right, answer: "n\n", wantText: "The invite for " + inviteAgent + " is cancelled when this command ends",
			revealed: true, cancelled: ownerv1.CancelReason_CANCEL_REASON_OWNER},
		{name: "a publish that needs a second admin key", prepare: func(t *testing.T, _ *inviteWorld, aw *agentWorld) {
			aw.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
		}, typed: right, answer: "y\n", wantErr: ErrChangeWaits, kept: true, revealed: true},
		{name: "a publish that signs a pair that could not be sent", prepare: func(_ *testing.T, _ *inviteWorld, aw *agentWorld) { aw.co.downPublish.Store(true) },
			typed: right, answer: "y\n", wantErr: ErrPairWaits, kept: true, revealed: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, aw := newAgentAddWorld(t)
			var token bytes.Buffer
			w.admin.Out = &token
			var onJoined func(held, served *ownerv1.StoredInvite) error
			if tc.onJoined != nil {
				onJoined = tc.onJoined(t, w)
			}
			w.joinsAtTheFirstWait(t, &token, tc.typed, tc.answer, onJoined)
			if tc.prepare != nil {
				tc.prepare(t, w, aw)
			}
			before, version := aw.file(t), w.headDoc(t).Version
			err := w.publisher().AddAgent(t.Context(), w.name)
			if (tc.wantErr == nil && tc.wantText == "") != (err == nil) || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) || (err != nil && !strings.Contains(err.Error(), tc.wantText)) {
				t.Fatalf("AddAgent = %v, want an error that is %v and says %q\n%s", err, tc.wantErr, tc.wantText, w.out)
			}
			if tc.untold != "" && err != nil && strings.Contains(err.Error(), tc.untold) {
				t.Errorf("AddAgent = %v, want no %q, which is false for this end", err, tc.untold)
			}
			agent, held := w.headDoc(t).Agents.Get(w.name)
			if held != tc.published || (held && agent.Key != keyLine(w.agent.PublicKey())) {
				t.Errorf("the head holds the agent = %v with the key %q, want held = %v and the key of its join", held, agent.Key, tc.published)
			}
			if got := w.headDoc(t).Version; tc.published && got != version+1 {
				t.Errorf("the head is version %d, want the 1 publish after version %d", got, version)
			}
			if got := w.state(t).Head.Version; tc.followed && got != version+1 {
				t.Errorf("this device follows version %d, want version %d, which the other device published", got, version+1)
			}
			if named, _ := policy.AgentNamed(aw.file(t), w.name); named != tc.kept || (!tc.kept && !bytes.Equal(aw.file(t), before)) {
				t.Errorf("policy.yaml names the agent = %v, want %v, and the file is as it was unless the agent is kept", named, tc.kept)
			}
			_, creates, cancels := w.inv.snapshot()
			if len(creates) != 1 {
				t.Fatalf("the service took %d invites, want the 1 that the run signed", len(creates))
			}
			sent, decodeErr := agentdoc.DecodeInvite(creates[0].GetInvite().GetPayload())
			if decodeErr != nil {
				t.Fatal(decodeErr)
			}
			pins, pinsErr := join.OpenPins(w.paths.Owner, time.Unix(int64(sent.TS), 0)) //nolint:gosec // G115: the decoder holds ts to 2^53-1
			if pinsErr != nil {
				t.Fatal(pinsErr)
			}
			if n, missErr := pins.Misses(sent.InviteID); missErr != nil || n != tc.misses {
				t.Errorf("the pin store counts %d codes that differed (%v), want %d", n, missErr, tc.misses)
			}
			record := filepath.Join(w.paths.Owner, localstate.InvitePinsDir, sent.InviteID+".record")
			if _, statErr := os.Lstat(record); (statErr == nil) != tc.recorded || (tc.recorded && !strings.Contains(err.Error(), record)) {
				t.Errorf("the invite's record is there = %v and the error names it = %v, want both %v", statErr == nil, err != nil && strings.Contains(err.Error(), record), tc.recorded)
			}
			wantCancels := 0
			if tc.cancelled != ownerv1.CancelReason_CANCEL_REASON_UNSPECIFIED {
				wantCancels = 1
			}
			if len(cancels) != wantCancels || (wantCancels == 1 && cancels[0].reason != tc.cancelled) {
				t.Errorf("the service took cancels %v, want %d with the reason %v", cancels, wantCancels, tc.cancelled)
			}
			w.inv.mu.Lock()
			revealed, code := len(w.inv.reveals) > 0, w.code
			w.inv.mu.Unlock()
			if revealed != tc.revealed || (!tc.revealed && strings.Contains(w.out.String(), codePrompt)) {
				t.Errorf("this device revealed = %v and was asked for the code: %v, want revealed = %v and asked only after a reveal", revealed, strings.Contains(w.out.String(), codePrompt), tc.revealed)
			}
			for _, spelling := range []string{code, code[:min(4, len(code))] + "-" + code[min(4, len(code)):]} {
				if code != "" && (strings.Contains(w.out.String(), spelling) || (err != nil && strings.Contains(err.Error(), spelling))) {
					t.Errorf("the run said or returned the code %s", spelling)
				}
			}
			for _, want := range tc.told {
				if !strings.Contains(w.out.String(), want) {
					t.Errorf("the run did not say %q on Admin.Err", want)
				}
			}
			if errors.Is(tc.wantErr, join.ErrMismatch) && w.in.unread() == 0 {
				t.Error("the owner's answer to the publish was read after the last wrong code")
			}
			tok, tokErr := join.DecodeToken(strings.TrimSpace(token.String()))
			if tokErr != nil || strings.Count(token.String(), "\n") != 1 || tok.InviteID() == "" {
				t.Errorf("Admin.Out holds %q, want the join token on 1 line and nothing else (%v)", token.String(), tokErr)
			}
		})
	}
}

func TestAddAgentThatMeetsABusyLockAfterTheInviteWasSentIsALook(t *testing.T) {
	t.Parallel()
	w, _ := newAgentAddWorld(t)
	var token bytes.Buffer
	w.admin.Out = &token
	w.joinsAtTheFirstWait(t, &token, strings.ToLower, "y\n", nil)
	joins := w.inv.waitAnswer
	w.inv.waitAnswer = func(n int, stored *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		if n == 1 {
			held, err := localstate.LockMode(w.paths)
			if err != nil {
				t.Errorf("the lock of this test could not be taken: %v", err)
			} else {
				t.Cleanup(func() { _ = held.Release() })
			}
		}
		return joins(n, stored)
	}
	err := w.publisher().AddAgent(t.Context(), w.name)
	var look *LookError
	if !errors.As(err, &look) || errors.Is(err, localstate.ErrBusy) || !strings.Contains(err.Error(), "tlmaccess agent approve "+inviteAgent) {
		t.Errorf("AddAgent = %v, want a look that names tlmaccess agent approve %s and wraps no busy lock", err, inviteAgent)
	}
	if _, _, cancels := w.inv.snapshot(); len(cancels) != 0 || err == nil || !strings.Contains(err.Error(), leftOpenText) {
		t.Errorf("the service took cancels %v and AddAgent = %v, want the invite left open and the look to say that agent approve can approve it", cancels, err)
	}
}

func deviceMatchOfInvite(t *testing.T, w *world, head policydoc.Parsed, id string) join.Matched {
	t.Helper()
	raw, err := hex.DecodeString(id)
	if err != nil {
		t.Fatal(err)
	}
	inviteSeed := bytes.Repeat([]byte{1}, ed25519.SeedSize)
	now := time.Now()
	p, err := join.NewDeviceInvite(bytes.NewReader(append(raw, inviteSeed...)), now, tenant, "tablet", head)
	if err != nil {
		t.Fatal(err)
	}
	inviter, inviterLine := ed25519Signer(t)
	deviceKey, deviceLine := ed25519Signer(t)
	_, readLine := p384Signer(t)
	inviteKey, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(inviteSeed))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(by ssh.Signer, namespace string, doc []byte) []byte {
		sig, err := sshsig.Sign(by, namespace, doc)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	joinDoc, err := canon.Encode(agentdoc.DeviceJoin{InviteID: id, Key: deviceLine, Kind: "software", ReadKey: readLine, Tenant: tenant, TS: uint64(now.Unix())}) //nolint:gosec // G115: the clock is after 1970
	if err != nil {
		t.Fatal(err)
	}
	stored := &ownerv1.StoredInvite{
		Invite: &commonv1.Signed{Payload: p.Document(), Sig: sign(inviter, agentdoc.NamespaceDeviceInvite, p.Document())},
		Join: &commonv1.Entry{Object: joinDoc, Sigs: [][]byte{
			sign(inviteKey, agentdoc.NamespaceDeviceJoin, joinDoc), sign(deviceKey, agentdoc.NamespaceDeviceJoin, joinDoc),
		}},
		Seal: p.Seal(),
	}
	signers := policydoc.Doc{ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: inviterLine, Device: "mac"})}
	joined, err := p.Want().Verify(t.Context(), w.verifier, signers, stored, now)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x44}, agentdoc.NonceSize)
	pins, err := join.OpenPins(t.TempDir(), now)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := joined.ExpectDevice("mac", nonce, head.Hash(), pins)
	if err != nil {
		t.Fatal(err)
	}
	code, err := agentdoc.DeviceInviteCode(tenant, id, "mac", deviceKey.PublicKey(), nonce, head.Hash())
	if err != nil {
		t.Fatal(err)
	}
	m, err := expected.Match([]byte(code), now)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPublishAgentRefusesAKeyThatThisRunsInviteDidNotApprove(t *testing.T) {
	t.Parallel()
	w, aw := newAgentAddWorld(t)
	other, otherMatch := w.matched(t)
	defer func() { _ = other.Close() }()
	w.name = "build"
	run := w.started(t)
	defer func() { _ = run.Close() }()
	before, version := aw.file(t), w.headDoc(t).Version
	deviceMatch := deviceMatchOfInvite(t, w.world, run.head, run.id)
	for name, m := range map[string]join.Matched{
		"the match of another run's invite": otherMatch, "the zero match": {}, "the match of a device invite with this run's ID": deviceMatch,
	} {
		t.Run(name, func(t *testing.T) {
			if err := run.PublishAgent(t.Context(), m); !errors.Is(err, errNotThisMatch) {
				t.Errorf("PublishAgent = %v, want %v", err, errNotThisMatch)
			}
			if after := aw.file(t); !bytes.Equal(after, before) || w.headDoc(t).Version != version {
				t.Errorf("policy.yaml is %q and the head is version %d, want the file as it was and version %d", after, w.headDoc(t).Version, version)
			}
		})
	}
}
