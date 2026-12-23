package policy

import (
	"bytes"
	"cmp"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// NextSources are the sources of the policy that follows head, with the keys and threshold that this device staged and
// without the keys that `key revoke` marked. A key that the head holds keeps the head's label, kind and place, because a
// change of either needs the quorum.
func NextSources(s keys.State, head policydoc.Doc, headHash string, now time.Time, life time.Duration) Sources {
	admin := make([]policydoc.AdminKey, 0, head.AdminKeys.Len())
	removed := map[string]bool{}
	for _, k := range head.AdminKeys.All() {
		if s.IsRemoving(k.Key) {
			removed[k.Label] = true
			continue
		}
		admin = append(admin, k)
	}
	for _, k := range s.Keys {
		if k.Staged {
			admin = append(admin, policydoc.AdminKey{Key: k.Pub, Label: k.Label, Kind: k.Kind})
		}
	}
	src := followingHead(s, head, headHash, now, life)
	src.AdminKeys, src.AdminThreshold, src.ReadKeys = policydoc.NewList(admin...), cmp.Or(s.Require, head.AdminThreshold), nextReadKeys(s, head.ReadKeys, removed)
	return src
}

func followingHead(s keys.State, head policydoc.Doc, headHash string, now time.Time, life time.Duration) Sources {
	// The console URL is [Carried]'s alone, so that [Sources.Services] holds no second copy of it for [Sources.setOn] to overwrite.
	services := head.Services
	services.ConsoleURL = ""
	return Sources{
		Tenant: s.Tenant, Version: head.Version + 1, Previous: headHash, Expires: now.Add(life).Unix(),
		RoutineCA: head.RoutineCA, RoutineCAOperator: head.RoutineCAOperator, CAHost: head.CAHost, Services: services,
		Carried: carriedFrom(head), HeadGrants: head.Grants, NoService: s.Local(),
	}
}

// SealOnlySources are the sources of the policy that follows head and only adds this device's seal key ([WithOwnSealKey]).
// Nothing that the owner state stages, marks or requires reaches it, because the publish of a seal key carries that 1 change
// alone.
func SealOnlySources(s keys.State, head policydoc.Doc, headHash string, now time.Time, life time.Duration) Sources {
	src := followingHead(s, head, headHash, now, life)
	src.AdminKeys, src.AdminThreshold, src.ReadKeys = head.AdminKeys, head.AdminThreshold, WithOwnSealKey(head.ReadKeys, s)
	src.NarrowingKey, src.SyncKeys = head.NarrowingKey, head.SyncKeys
	return src
}

// Device is the admin key and the read key that a publish adds for a new owner device as 1 unit. The caller makes it from the
// keys of the join that an approved code matched, and from nothing else.
type Device struct {
	Admin policydoc.AdminKey
	Read  policydoc.ReadKey
}

// AddedTo is head with the device's 2 keys after the keys that it holds. It is the policy that [DeviceSources] makes, which
// a compile of those sources is held to.
func (d Device) AddedTo(head policydoc.Doc) policydoc.Doc {
	head.AdminKeys = withItem(head.AdminKeys, d.Admin)
	head.ReadKeys = withItem(head.ReadKeys, d.Read)
	return head
}

func withItem[T any](l policydoc.List[T], x T) policydoc.List[T] {
	items := make([]T, 0, l.Len()+1)
	for _, v := range l.All() {
		items = append(items, v)
	}
	return policydoc.NewList(append(items, x)...)
}

// DeviceSources are the sources of the policy that follows head and only adds the device d. Nothing that the owner state
// stages, marks or requires reaches it, because the publish that approves a device carries that device's keys alone.
func DeviceSources(s keys.State, head policydoc.Doc, headHash string, now time.Time, life time.Duration, d Device) Sources {
	src := followingHead(s, head, headHash, now, life)
	with := d.AddedTo(head)
	src.AdminKeys, src.AdminThreshold, src.ReadKeys = with.AdminKeys, head.AdminThreshold, with.ReadKeys
	src.NarrowingKey, src.SyncKeys = head.NarrowingKey, head.SyncKeys
	return src
}

func nextReadKeys(s keys.State, head policydoc.List[policydoc.ReadKey], removed map[string]bool) policydoc.List[policydoc.ReadKey] {
	if len(s.Removing) == 0 && !s.ReadKeyStaged {
		return head
	}
	next := make([]policydoc.ReadKey, 0, head.Len())
	held := false
	for _, r := range head.All() {
		own := names.SameKey(r.Key, s.ReadKey)
		switch {
		case removed[r.Device] && own:
			r.Device = s.SignerLabel()
		case removed[r.Device] || s.IsRemoving(r.Key):
			continue
		}
		held = held || own
		next = append(next, r)
	}
	if s.ReadKeyStaged && !held {
		next = append(next, policydoc.ReadKey{Key: s.ReadKey, Device: s.SignerLabel(), SealKey: s.SealKey})
	}
	return policydoc.NewList(next...)
}

// WithOwnSealKey is reads with the owner state's seal key as the seal_key of this device's read key, where
// [keys.State.SetsSealKeyOf] allows, and it never removes a seal key. A publish makes this change alone, because beside any
// other change the owner would approve a key change while reading about something else.
func WithOwnSealKey(reads policydoc.List[policydoc.ReadKey], s keys.State) policydoc.List[policydoc.ReadKey] {
	out := make([]policydoc.ReadKey, 0, reads.Len())
	for _, r := range reads.All() {
		if s.SealKey != "" && names.SameKey(r.Key, s.ReadKey) && s.SetsSealKeyOf(r) {
			r.SealKey = s.SealKey
		}
		out = append(out, r)
	}
	return policydoc.NewList(out...)
}

// Unchanged reports whether next holds what head holds, apart from the version, the chain link and the expiry that every
// policy has of its own. The two are compared as canonical bytes.
func Unchanged(head, next policydoc.Doc) (bool, error) {
	next.Version, next.Previous, next.Expires = head.Version, head.Previous, head.Expires
	a, err := policydoc.Encode(&head)
	if err != nil {
		return false, err
	}
	b, err := policydoc.Encode(&next)
	return bytes.Equal(a, b), err
}

// EditsBeyondKeys reports whether next differs from head in a field other than the version, the chain link, the expiry, the
// admin keys, the admin threshold and the read keys. It stays apart from [Unchanged], which decides whether a publish has
// anything to sign.
func EditsBeyondKeys(head, next policydoc.Doc) (bool, error) {
	next.AdminKeys, next.AdminThreshold, next.ReadKeys = head.AdminKeys, head.AdminThreshold, head.ReadKeys
	same, err := Unchanged(head, next)
	if err != nil {
		return false, err
	}
	return !same, nil
}
