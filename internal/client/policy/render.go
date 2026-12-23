package policy

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// ErrNotRenderable is a policy that policy.yaml can't say, because a time of it is past [policydoc.MaxExpires] or because
// the file that was written does not read back as the policy.
var ErrNotRenderable = errors.New("policy: the policy can't be written as policy.yaml")

// Render is the policy.yaml that doc compiles from, for a device that has the head policy and no file. It refuses with
// [ErrNotRenderable], naming the field, a time past [policydoc.MaxExpires]. It also decodes what it wrote and refuses unless
// the file gives the policy back, so a field that a writer forgot is an error.
func Render(doc policydoc.Doc) ([]byte, error) {
	r := &renderer{}
	r.past("expires", doc.Expires)
	f := fileOf(doc)
	top := &yaml.Node{Kind: yaml.MappingNode}
	r.set(top, "hosts", mapOf(r, f.Hosts, true, r.host))
	r.set(top, "agents", mapOf(r, f.Agents, false, func(name string, a policydoc.Agent) *yaml.Node {
		caKey, _ := f.AgentCAKeys.Get(name)
		return r.agent(a, caKey)
	}))
	r.set(top, "roles", mapOf(r, f.Roles, false, r.role))
	r.set(top, "grants", seqOf(f.Grants, r.grant))
	r.set(top, "delegations", mapOf(r, f.Delegations, false, r.delegation))
	r.set(top, "break_glass", r.strs(f.BreakGlass))
	r.set(top, "routine_sync_hours", r.count(f.RoutineSyncHours))
	if r.err != nil {
		return nil, r.err
	}
	out, err := encode(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{top},
		HeadComment: fmt.Sprintf("Rendered from policy version %d by tlmaccess init.", doc.Version)})
	if err != nil {
		return nil, err
	}
	return out, checkRendered(doc, out)
}

// checkRendered is nil when out reads back as doc, by the canonical bytes of both. A refusal wraps [ErrNotRenderable].
func checkRendered(doc policydoc.Doc, out []byte) error {
	back, found := Decode(out)
	if len(found) > 0 {
		return fmt.Errorf("%w: the file it made does not read, at line %d: %s", ErrNotRenderable, found[0].Line, found[0].Message)
	}
	again := doc
	back.setOn(&again)
	want, err := policydoc.Encode(&doc)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotRenderable, err)
	}
	got, err := policydoc.Encode(&again)
	if err != nil || !bytes.Equal(want, got) {
		return fmt.Errorf("%w: the file it made does not say what the policy says", ErrNotRenderable)
	}
	return nil
}

// renderer keeps the first refusal of a render, which is a time that the file can't spell.
type renderer struct{ err error }

func (r *renderer) past(path string, unix int64) {
	if unix > policydoc.MaxExpires && r.err == nil {
		r.err = fmt.Errorf("%w: %s is the Unix time %d, which is past 9999-12-31T23:59:59Z, and the file spells a year in 4 digits. The policy was written by a tool other than Tilism Access, so a recovery can't render it", ErrNotRenderable, path, unix)
	}
}

func (*renderer) set(m *yaml.Node, name string, v *yaml.Node) {
	if v != nil {
		m.Content = append(m.Content, text(name), v)
	}
}

func (*renderer) object(fill func(m *yaml.Node)) *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode}
	fill(m)
	if len(m.Content) == 0 {
		m.Style = yaml.FlowStyle
	}
	return m
}

func (*renderer) strs(l policydoc.List[string]) *yaml.Node {
	if l.Len() == 0 {
		return nil
	}
	seq := &yaml.Node{Kind: yaml.SequenceNode}
	for _, s := range l.All() {
		seq.Content = append(seq.Content, text(s))
	}
	return seq
}

func (*renderer) str(s string) *yaml.Node {
	if s == "" {
		return nil
	}
	return text(s)
}

func (*renderer) count(n uint64) *yaml.Node {
	if n == 0 {
		return nil
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.FormatUint(n, 10)}
}

func (*renderer) flag(b bool) *yaml.Node {
	if !b {
		return nil
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}
}

func (*renderer) duration(secs uint64) *yaml.Node {
	if secs == 0 {
		return nil
	}
	return text(spell(secs))
}

func (r *renderer) when(path string, unix int64) *yaml.Node {
	r.past(path, unix)
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!timestamp", Value: time.Unix(unix, 0).UTC().Format(time.RFC3339)}
}

// mapOf is nil for no entry unless always, because the file requires `hosts`. A value with no field is `{}`, which is
// how the file writes a host with no settings.
func mapOf[T any](r *renderer, e policydoc.Entries[T], always bool, build func(name string, v T) *yaml.Node) *yaml.Node {
	if e.Len() == 0 && !always {
		return nil
	}
	return r.object(func(m *yaml.Node) {
		for entry := range e.All() {
			r.set(m, entry.Name, build(entry.Name, entry.Value))
		}
	})
}

func seqOf[T any](l policydoc.List[T], build func(T) *yaml.Node) *yaml.Node {
	if l.Len() == 0 {
		return nil
	}
	seq := &yaml.Node{Kind: yaml.SequenceNode}
	for _, item := range l.All() {
		seq.Content = append(seq.Content, build(item))
	}
	return seq
}

func (r *renderer) host(_ string, h policydoc.Host) *yaml.Node {
	return r.object(func(m *yaml.Node) {
		r.set(m, "names", r.strs(h.Names))
		r.set(m, "addrs", r.strs(h.Addrs))
		r.set(m, "port", r.count(h.Port))
		r.set(m, "tags", r.strs(h.Tags))
		r.set(m, "target", r.str(h.Target))
		r.set(m, "strict", r.flag(h.Strict))
		r.set(m, "sudo", r.flag(h.Sudo))
		r.set(m, "root_account", r.str(h.RootAccount))
		r.set(m, "roles", mapOf(r, h.Roles, false, r.role))
	})
}

func (r *renderer) agent(a policydoc.Agent, caKey string) *yaml.Node {
	return r.object(func(m *yaml.Node) {
		r.set(m, "key", r.str(a.Key))
		r.set(m, "from", r.str(a.From))
		r.set(m, "ca_key", r.str(caKey))
	})
}

func (r *renderer) role(_ string, ro policydoc.Role) *yaml.Node {
	return r.object(func(m *yaml.Node) {
		r.set(m, "account", r.str(ro.Account))
		r.set(m, "groups", r.strs(ro.Groups))
		r.set(m, "sudo", r.strs(ro.Sudo))
		r.set(m, "sudo_as", mapOf(r, ro.SudoAs, false, func(_ string, users policydoc.List[string]) *yaml.Node { return r.strs(users) }))
	})
}

func (r *renderer) grant(g policydoc.Grant) *yaml.Node {
	return r.object(func(m *yaml.Node) {
		r.set(m, "who", r.str(g.Who))
		r.set(m, "as", r.str(g.As))
		r.set(m, "on", r.str(g.On))
		r.set(m, "ttl", r.duration(g.TTL))
		r.set(m, "command", r.str(g.Command))
		r.set(m, "approval", r.str(g.Approval))
		r.set(m, "max", r.duration(g.Max))
		r.set(m, "envelope", r.flag(g.Envelope))
		r.set(m, "commands", r.strs(g.Commands))
	})
}

func (r *renderer) delegation(name string, d policydoc.Delegation) *yaml.Node {
	return r.object(func(m *yaml.Node) {
		r.set(m, "keys", r.strs(d.Keys))
		r.set(m, "quorum", r.count(d.Quorum))
		r.set(m, "expires", r.when(canon.PathField(canon.PathKey("delegations", name), "expires"), d.Expires))
		r.set(m, "scope", r.object(func(s *yaml.Node) {
			r.set(s, "hosts", r.strs(d.Scope.Hosts))
			r.set(s, "kinds", r.strs(d.Scope.Kinds))
			r.set(s, "accounts", r.strs(d.Scope.Accounts))
			r.set(s, "agents", r.strs(d.Scope.Agents))
			r.set(s, "commands", r.strs(d.Scope.Commands))
			r.set(s, "max_ttl", r.duration(d.Scope.MaxTTL))
		}))
		r.set(m, "host", r.str(d.Host))
	})
}
