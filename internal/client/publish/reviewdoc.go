package publish

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
)

const (
	retireOffered  = "offered"
	retireCosigned = "cosigned"
	retireStays    = "stays"
	retireSigned   = "signed"
)

// The values of `waiting_for` in the review's document. Its `stop` ids are 3 of the recovery's ([stopService],
// [stopDeclined] and [stopOther]), with the same words.
const (
	waitChoice  = "choice"
	waitPosting = "posting"
	waitHosts   = "hosts"
)

// reviewDocVersion is the `v` of `key review --json`. A change to a key, a type or a meaning of it is the next version.
const reviewDocVersion = 1

// ReviewDoc is the document of `tlmaccess key review --json`. Every key is always present and every list is `[]` when empty
// ([ReviewDoc.Write]). It holds only public facts.
type ReviewDoc struct {
	V          int            `json:"v"`
	Reviews    []ReviewOpen   `json:"reviews"`
	Lines      []string       `json:"lines"`
	Records    []ReviewRecord `json:"records"`
	Earlier    ReviewEarlier  `json:"earlier"`
	Offer      *string        `json:"offer"`
	Retired    []string       `json:"retired"`
	Waiting    int            `json:"waiting"`
	WaitingFor []string       `json:"waiting_for"`
	Stop       *string        `json:"stop"`
}

type ReviewOpen struct {
	Role        string   `json:"role"`
	Label       *string  `json:"label"`
	Fingerprint string   `json:"fingerprint"`
	Version     uint64   `json:"version"`
	OpenOn      []string `json:"open_on"`
}

type ReviewRecord struct {
	ID      string   `json:"id"`
	Role    string   `json:"role"`
	Retire  string   `json:"retire"`
	Lines   []string `json:"lines"`
	Regains []Regain `json:"regains"`
}

// Regain is what 1 headline of a record's lines says: who regains what, and on which servers. It is built where the
// headline's words are ([entryNamer.name] and [retiredRecord.headlines]), never from the words.
type Regain struct {
	Who  RegainWho `json:"who"`
	What string    `json:"what"`
	// Principal is the principal of an entry that names one, and null for any other. It is a field beside What so that What
	// stays a plain value that a reader can switch on.
	Principal   *string  `json:"principal"`
	Servers     []string `json:"servers"`
	EveryServer bool     `json:"every_server"`
}

// RegainWho is the key or the holder that regains access: its kind and the head's label for it, or null when the head gives
// the key none. A fingerprint is never a name.
type RegainWho struct {
	Kind string  `json:"kind"`
	Name *string `json:"name"`
}

func (r Regain) on(reach serverReach) Regain {
	r.Servers, r.EveryServer = slices.Clone(reach.named), reach.later
	return r
}

type ReviewEarlier struct {
	Records []string `json:"records"`
	Line    *string  `json:"line"`
}

func (d ReviewDoc) Write(w io.Writer) error {
	d.V = reviewDocVersion
	d.Reviews, d.Lines, d.Records = listOrEmpty(d.Reviews), listOrEmpty(d.Lines), listOrEmpty(d.Records)
	d.Earlier.Records, d.Retired, d.WaitingFor = listOrEmpty(d.Earlier.Records), listOrEmpty(d.Retired), listOrEmpty(d.WaitingFor)
	for i := range d.Reviews {
		d.Reviews[i].OpenOn = listOrEmpty(d.Reviews[i].OpenOn)
	}
	for i := range d.Records {
		d.Records[i].Regains = listOrEmpty(d.Records[i].Regains)
		for j := range d.Records[i].Regains {
			d.Records[i].Regains[j].Servers = listOrEmpty(d.Records[i].Regains[j].Servers)
		}
	}
	return jsondoc.Write(w, d)
}

// offerHash is the `offer` of recs: "sha256:" and the hex SHA-256 of their IDs, sorted and each ended by 1 LF.
func offerHash(recs []*reviewed) string {
	h := sha256.New()
	for _, x := range recs {
		_, _ = io.WriteString(h, x.id+"\n")
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// waitingFor is the `waiting_for` with offer as the run's `offer`. Records that the run's cap left unsigned wait for the
// owner's choice as an offer does, because the next run offers them.
func (rv *review) waitingFor(offer *string) []string {
	switch {
	case offer != nil || rv.waiting > 0:
		return []string{waitChoice}
	case rv.posting():
		return []string{waitPosting}
	case slices.ContainsFunc(rv.open, func(on []string) bool { return len(on) > 0 }):
		return []string{waitHosts}
	}
	return nil
}

// document is the run's document, with retired the owner records that it signed and the coordination service stored. A
// record that can't be described stops the run ([errNotDescribed]), so that the document offers nothing that the owner
// could not read.
func (rv *review) document(retired []string) (ReviewDoc, error) {
	doc := ReviewDoc{Retired: retired, Waiting: rv.waiting}
	for i, o := range rv.owed.Owed {
		if len(rv.open[i]) == 0 {
			continue
		}
		open := ReviewOpen{Role: o.Role, Fingerprint: ssh.FingerprintSHA256(rv.drops[i].Key), Version: o.Version, OpenOn: rv.open[i]}
		if o.Label != "" {
			open.Label = &o.Label
		}
		doc.Reviews = append(doc.Reviews, open)
	}
	sorted := slices.Clone(rv.records)
	slices.SortFunc(sorted, func(a, b *reviewed) int { return strings.Compare(a.id, b.id) })
	var fresh []retiredRecord
	for _, x := range sorted {
		if !x.earlier && x.retire == retireOffered {
			fresh = append(fresh, x.retiredRecord)
		}
	}
	n, err := namerOf(&rv.doc, fresh)
	if err != nil {
		return ReviewDoc{Reviews: doc.Reviews, Retired: retired, Waiting: rv.waiting}, err
	}
	offered := 0
	for _, x := range sorted {
		if x.earlier {
			doc.Earlier.Records = append(doc.Earlier.Records, x.id)
			continue
		}
		lines, regains, err := x.lines(rv.now, n, offered)
		if err != nil {
			return ReviewDoc{Reviews: doc.Reviews, Retired: retired, Waiting: rv.waiting}, err
		}
		doc.Records = append(doc.Records, ReviewRecord{ID: x.id, Role: x.rev.Role, Retire: x.retire, Lines: lines, Regains: regains})
		if x.retire == retireOffered {
			offered++
		}
	}
	text, err := describeRetires(&rv.doc, fresh)
	if err != nil {
		return ReviewDoc{Reviews: doc.Reviews, Retired: retired, Waiting: rv.waiting}, err
	}
	if text != "" {
		doc.Lines = strings.Split(text, "\n")
	}
	if n := len(doc.Earlier.Records); n > 0 {
		line := strconv.Itoa(n) + " records that this device showed before can still act on a server. They are in this offer, and tlmaccess key review offers them too."
		doc.Earlier.Line = &line
	}
	if all := rv.offered(false); len(all) > 0 {
		offer := offerHash(all)
		doc.Offer = &offer
	}
	doc.WaitingFor = rv.waitingFor(doc.Offer)
	return doc, nil
}

func (x *reviewed) lines(now time.Time, n entryNamer, at int) (lines []string, regains []Regain, err error) {
	switch x.retire {
	case retireCosigned:
		return []string{"The record " + x.id + " was also signed by " + roleKeyWords(x.rev.Role) + " of the policy, so no retire is offered for it."}, nil, nil
	case retireStays:
		return []string{"The record " + x.id + " can't be retired here, because it holds a retire or its retire needs more than 1 admin key's signature or a recovery key. Its entries stay in force on a server that holds it, and you give the access back by issuing it again, for example with a new certificate or key."}, nil, nil
	case retireSigned:
		return []string{"This device signed the retire of the record " + x.id + ", which the coordination service has not stored yet, and Tilism Access posts it again on each run."}, nil, nil
	}
	heads, err := x.headlines(n, at)
	if err != nil {
		return nil, nil, err
	}
	var out []string
	for _, h := range heads {
		out = append(out, h.text)
		regains = append(regains, h.regain)
	}
	out = append(out, "The dropped key's record "+x.id+caseText[bundle.CaseNoSigner])
	for i, t := range x.rev.Add.All() {
		if t.NotAfter > 0 && now.Unix() > t.NotAfter+int64(7*24*time.Hour/time.Second) {
			continue
		}
		who, what, err := n.words(t, entryPlace{record: at, entry: i})
		if err != nil {
			return nil, nil, err
		}
		line := "An entry revokes " + who + " (" + what + ")" + entryFields(t) + "."
		if x.quiet[i] {
			line += " It is not headlined, because the new policy stops it or an owner record of the policy keeps it."
		}
		out = append(out, line)
	}
	return out, regains, nil
}

func roleKeyWords(role string) string {
	switch role {
	case "owner":
		return "an admin key"
	case "narrowing":
		return "the narrowing key"
	case "agent":
		return "a read key"
	}
	return "a key of delegation " + strings.TrimPrefix(role, "delegated:")
}

func (rv *review) say(w io.Writer, in reviewInput, doc ReviewDoc) {
	if rv.skipped > 0 {
		say(w, "%d records that the coordination service lists could not be judged and are left out, such as one of another tenant or one that does not read (the first: %v).\n", rv.skipped, rv.skipWhy)
	}
	if in.answer != nil || !rv.r.p.Admin.Terminal {
		return
	}
	for _, o := range doc.Reviews {
		say(w, "The review of the %s key %s, dropped by policy version %d, is open on %s.\n", o.Role, o.Fingerprint, o.Version, serversText(serverReach{named: o.OpenOn}))
	}
	for _, rec := range doc.Records {
		if rec.Retire != retireOffered {
			say(w, "%s\n", rec.Lines[0])
		}
	}
	if fresh := rv.offered(true); len(fresh) > 0 {
		holder := "The coordination service"
		if rv.r.p.noService() {
			holder = "This device"
		}
		say(w, "%s holds %d records that the dropped keys signed and that can still act on a server. A retire ends them, which gives back what they revoked:\n", holder, len(fresh))
		for _, line := range doc.Lines {
			say(w, "%s\n", line)
		}
	}
	if n := len(doc.Earlier.Records); n > 0 && in.publish {
		say(w, "%d records that this device showed before can still act on a server. Run tlmaccess key review to retire them.\n", n)
	} else if n > 0 {
		say(w, "%s\n", *doc.Earlier.Line)
	}
}
