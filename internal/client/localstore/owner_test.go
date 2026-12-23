package localstore

import (
	"bytes"
	"crypto/ed25519"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
)

func TestARecordListOverOneBatchComesInPagesThatEachFitTheBatchCap(t *testing.T) {
	var d data
	for n := range 5 {
		object := bytes.Repeat([]byte{byte('a' + n)}, commonv1.MaxRecordBatch/3)
		d.Records = append(d.Records, encode(&commonv1.Entry{Object: object}))
	}
	seen, after := 0, ""
	for pages := 0; ; pages++ {
		if pages > 5 {
			t.Fatal("the pages do not end")
		}
		page, next := records(&d, after, nil)
		size := 0
		for _, e := range page {
			size += commonv1.EncodedLen(e)
		}
		if size > commonv1.MaxRecordBatch {
			t.Fatalf("a page of %d bytes, over the cap of %d", size, commonv1.MaxRecordBatch)
		}
		seen += len(page)
		if next == nil {
			break
		}
		after = *next
	}
	if seen != 5 {
		t.Fatalf("the pages hold %d records, want all 5", seen)
	}
}

// The store is written and read back between the steps, as it is between publishes, so that an ID the file would not keep fails.
func TestAPublishKeepsOnlyTheKeyListsOfKeysTheNewDocStillHolds(t *testing.T) {
	kept, gone := ed25519Key(t), ed25519Key(t)
	id := func(k ed25519.PublicKey) string {
		pub, err := ssh.NewPublicKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return keyListID(pub)
	}
	var doc policydoc.Doc
	doc.AdminKeys = policydoc.NewList(policydoc.AdminKey{Key: keyLine(t, kept), Label: "laptop", Kind: "software"})
	s := &Store{dir: filepath.Join(t.TempDir(), Dir)}
	steps := []func(d *data) (bool, error){
		func(d *data) (bool, error) {
			d.KeyLists = map[string][]byte{id(kept): []byte("a"), id(gone): []byte("b")}
			return true, nil
		},
		func(d *data) (bool, error) { dropRemovedKeyLists(d.KeyLists, doc); return true, nil },
		func(d *data) (bool, error) {
			if string(d.KeyLists[id(kept)]) != "a" || len(d.KeyLists) != 1 {
				t.Errorf("the lists after a publish are %d, want only the kept key's", len(d.KeyLists))
			}
			return false, nil
		},
	}
	for _, step := range steps {
		if err := s.with(t.Context(), step); err != nil {
			t.Fatal(err)
		}
	}
}
