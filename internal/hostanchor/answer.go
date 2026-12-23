package hostanchor

import (
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/readauth"
)

const AnswerVersion = 1

// MaxAnswer is the most bytes an answer may have, which [DecodeAnswer] refuses before it reads a field. The largest legal
// answer is under 64,000 bytes, because every key line of its anchor is bare.
const MaxAnswer = 80 << 10

var answerLimits = canon.Limits{MaxBytes: MaxAnswer, MaxDepth: 3, MaxKey: 16, MaxString: MaxCA, MaxEntries: bundle.MaxAdminKeys,
	MaxValues: 90, MaxHeld: 256 << 10}

// ErrAnswer is an answer of a server join that a server must not take, and that the owner's device must therefore not send.
// It wraps the reason that the answer breaks, such as [bundle.ErrLimit] for a cap, [ErrAnchor] for an anchor that differs
// from the answer, and [ErrPolicyAnchor] for the policy anchor.
var ErrAnswer = errors.New("hostanchor: not an answer of a server join")

// Answer is what the owner's device sends a server in message 2 of a join. Anchor is the enrolment anchor under which the
// server verifies its first grants document, Labels are the owner's names for Anchor's admin keys in their order, and
// Policy is the head that the device followed and verified.
type Answer struct {
	Server, Tenant string
	Anchor         Anchor
	// CoordinatorURL is the anchor's coordinator_url as written, which the server holds byte for byte to the URL that it
	// registered with, while Anchor's coordinator may be any spelling of the same origin. [DecodeAnswer] sets it.
	CoordinatorURL string
	Labels         []string
	Policy         policydoc.Anchor
}

type answerFile struct {
	Anchor file       `bundle:"anchor"`
	Labels []string   `bundle:"labels"`
	Policy policyFile `bundle:"policy"`
	Server string     `bundle:"server"`
	Tenant string     `bundle:"tenant"`
	V      uint64     `bundle:"v"`
}

// EncodeAnswer is the bytes of a, which [DecodeAnswer] reads back as a. It refuses with [ErrAnswer] what the server would
// refuse, so that the device never sends an answer that burns the code there.
func EncodeAnswer(a Answer) ([]byte, error) {
	anchor, err := fileOf(a.Anchor)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAnswer, err)
	}
	if a.Policy.Threshold < 0 {
		return nil, fmt.Errorf("%w: %w: a threshold of %d is not a threshold", ErrAnswer, ErrPolicyAnchor, a.Policy.Threshold)
	}
	f := answerFile{Anchor: anchor, Labels: a.Labels, Policy: policyFileOf(a.Policy), Server: a.Server, Tenant: a.Tenant, V: AnswerVersion}
	b, err := canon.Encode(&f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAnswer, err)
	}
	back, err := DecodeAnswer(b)
	if err != nil {
		return nil, err
	}
	if err := back.CheckPolicyKeys(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAnswer, err)
	}
	return b, nil
}

// DecodeAnswer reads the answer of message 2 and refuses with [ErrAnswer] one over [MaxAnswer] bytes, before any field is
// read, or one that breaks a rule of its fields. It checks the answer alone, and the caller runs [Answer.CheckPolicyKeys]
// after it. An Answer is not to be trusted until CheckPolicyKeys has passed, because until then its policy anchor need not
// hold its anchor's admin keys or threshold.
func DecodeAnswer(raw []byte) (Answer, error) {
	var f answerFile
	if _, err := canon.Decode(raw, answerLimits, &f); err != nil {
		return Answer{}, fmt.Errorf("%w: %w", ErrAnswer, err)
	}
	a, err := f.answer()
	if err != nil {
		return Answer{}, fmt.Errorf("%w: %w", ErrAnswer, err)
	}
	return a, nil
}

func (f answerFile) answer() (Answer, error) {
	switch {
	case f.V != AnswerVersion:
		return Answer{}, canon.Refuse(bundle.ErrInvalid, "format version %d, and this package reads %d", f.V, AnswerVersion)
	case !readauth.ValidTenant(f.Tenant):
		return Answer{}, canon.Refuse(bundle.ErrName, "tenant %s is not a tenant ID", canon.Quote([]byte(f.Tenant)))
	case !bundle.ValidServer(f.Server):
		return Answer{}, canon.Refuse(bundle.ErrName, "server %s is not a server name", canon.Quote([]byte(f.Server)))
	}
	if err := checkLabels(f.Labels); err != nil {
		return Answer{}, err
	}
	// The anchor's refusal is Anchor whatever rule it breaks, since the caps above leave none of its rules that refuse
	// with Limit, so its error's text is kept and its sentinels are not.
	anchor, err := f.Anchor.anchor()
	if err != nil {
		return Answer{}, fmt.Errorf("%w: %s", ErrAnchor, err.Error())
	}
	switch {
	case anchor.NoCoordinator:
		return Answer{}, fmt.Errorf("%w: a join runs through a coordinator, and the anchor names none", ErrAnchor)
	case anchor.Tenant != f.Tenant || anchor.Server != f.Server:
		return Answer{}, fmt.Errorf("%w: the anchor's tenant and server are not the answer's", ErrAnchor)
	case len(f.Labels) != len(anchor.AdminKeys):
		return Answer{}, canon.Refuse(bundle.ErrInvalid, "%d labels for the anchor's %d admin keys", len(f.Labels), len(anchor.AdminKeys))
	}
	policy, err := f.Policy.anchor()
	if err != nil {
		return Answer{}, err
	}
	return Answer{Server: f.Server, Tenant: f.Tenant, Anchor: anchor, CoordinatorURL: f.Anchor.CoordinatorURL, Labels: f.Labels, Policy: policy}, nil
}

// checkLabels holds labels to their rules other than their count: each an account name, which is [bundle.ErrName], and none
// twice, which is [bundle.ErrInvalid].
func checkLabels(labels []string) error {
	for i, l := range labels {
		switch {
		case !names.ValidAccount(l):
			return canon.Refuse(bundle.ErrName, "label %d, %s, is not an account name", i, canon.Quote([]byte(l)))
		case slices.Contains(labels[:i], l):
			return canon.Refuse(bundle.ErrInvalid, "the label %s is given twice", l)
		}
	}
	return nil
}

// CheckPolicyKeys holds a's policy anchor to its anchor's admin keys and threshold, and otherwise is [ErrAnchor]. The keys
// are compared as a set of wire() encodings, so that a comment or the order makes no difference.
func (a Answer) CheckPolicyKeys() error {
	if a.Policy.Threshold != a.Anchor.Threshold {
		return fmt.Errorf("%w: the policy anchor's threshold is %d, and the anchor's is %d", ErrAnchor, a.Policy.Threshold, a.Anchor.Threshold)
	}
	got := make([]ssh.PublicKey, 0, len(a.Policy.Keys))
	for i, line := range a.Policy.Keys {
		k, err := names.KeyLine(line)
		if err != nil {
			return fmt.Errorf("%w: the policy anchor's key %d: %s", ErrAnchor, i, err.Error())
		}
		got = append(got, k)
	}
	if !slices.Equal(wireSet(got), wireSet(a.Anchor.AdminKeys)) {
		return fmt.Errorf("%w: the policy anchor's admin keys are not the anchor's", ErrAnchor)
	}
	return nil
}

func wireSet(keys []ssh.PublicKey) []string {
	set := make([]string, 0, len(keys))
	for _, k := range keys {
		set = append(set, string(k.Marshal()))
	}
	slices.Sort(set)
	return slices.Compact(set)
}
