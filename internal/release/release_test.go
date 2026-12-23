package release

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/sshsigtest"
	"github.com/tilism-labs/tlmaccess/internal/testexe"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

var goodFiles = map[string]string{
	"tlmaccess-apply-linux-amd64": "apply binary",
	"tlmaccess-syncd-linux-amd64": "sync binary",
	"tlmaccess-ca-linux-amd64":    "ca binary",
	"install.sh":                  "install script",
	"uninstall.sh":                "uninstall script",
	"tlmaccess-apply.service":     "apply unit",
}

var linuxAMD64 = Target{"linux", "amd64"}

type fixture struct {
	dir    string
	signer ssh.Signer
	keys   []ssh.PublicKey
	lines  []string
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sumLine(content, name string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:]) + "  " + name
}

func newRelease(t *testing.T) *fixture {
	t.Helper()
	return newReleaseOf(t, goodFiles)
}

func newReleaseOf(t *testing.T, files map[string]string) *fixture {
	t.Helper()
	f := &fixture{dir: t.TempDir(), signer: newSigner(t)}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		writeFile(t, filepath.Join(f.dir, name), files[name])
		f.lines = append(f.lines, sumLine(files[name], name))
	}
	f.sign(t)
	keys, err := Keys("# the release key\n\n" + string(ssh.MarshalAuthorizedKey(f.signer.PublicKey())))
	if err != nil {
		t.Fatal(err)
	}
	f.keys = keys
	return f
}

func (f *fixture) sign(t *testing.T) {
	t.Helper()
	sums := []byte(strings.Join(f.lines, "\n") + "\n")
	sig, err := sshsig.Sign(f.signer, Namespace, sums)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(f.dir, SumsName), string(sums))
	writeFile(t, filepath.Join(f.dir, SigName), string(sig))
}

func (f *fixture) without(name string) {
	f.lines = slices.DeleteFunc(f.lines, func(l string) bool { return strings.HasSuffix(l, "  "+name) })
}

func verifierFor(t *testing.T, keygen string) *sshsig.OpenSSHVerifier {
	t.Helper()
	scratch := sshsigtest.ScratchDir(t)
	real, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen == "" {
		keygen = real
	}
	keygen, err = filepath.Abs(keygen)
	if err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func refusingKeygen(t *testing.T) string {
	t.Helper()
	real, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ssh-keygen")
	body := "#!/bin/sh\nin=$(cat)\ncase \"$in\" in *tlmaccess-apply-linux-amd64*) echo 'Could not verify signature.'; echo 'stand-in refusal' >&2; exit 255;; esac\n" +
		"printf %s \"$in\" | exec " + real + " \"$@\"\n"
	testexe.Write(t, path, body)
	return path
}

func TestVerifyRefusesEachWayAReleaseIsNotTheSignedOne(t *testing.T) {
	if want := []Target{{"linux", "amd64"}, {"linux", "arm64"}, {"freebsd", "amd64"}}; !slices.Equal(Targets(), want) {
		t.Errorf("Targets() = %v, nonettest's list is %v", Targets(), want)
	}
	hashOf := func(content string) string { return strings.Fields(sumLine(content, "x"))[0] }
	otherDir := t.TempDir()
	writeFile(t, filepath.Join(otherDir, "install.sh"), goodFiles["install.sh"])

	rows := []struct {
		name   string
		edit   func(t *testing.T, f *fixture)
		keygen func(t *testing.T) string
		want   error
		text   []string
	}{
		{name: "a release that is the signed one is accepted"},
		{name: "another key signed the list", want: sshsig.ErrUntrustedKey, edit: func(t *testing.T, f *fixture) {
			f.signer = newSigner(t)
			f.sign(t)
		}},
		{name: "only the Go verifier accepts the signature", want: sshsig.ErrOpenSSHRefused, text: []string{"stand-in refusal"}, keygen: refusingKeygen},
		{name: "a listed file's byte differs from what was signed", want: ErrRelease, text: []string{`"tlmaccess-syncd-linux-amd64"`, "SHA-256"}, edit: func(t *testing.T, f *fixture) {
			writeFile(t, filepath.Join(f.dir, "tlmaccess-syncd-linux-amd64"), "Sync binary")
		}},
		{name: "a listed file is missing", want: ErrRelease, text: []string{`"uninstall.sh"`, "no such file"}, edit: func(t *testing.T, f *fixture) {
			if err := os.Remove(filepath.Join(f.dir, "uninstall.sh")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a file and a subdirectory are in the directory and not in the list", want: ErrRelease, text: []string{`"sub"`, `"x.sh"`}, edit: func(t *testing.T, f *fixture) {
			writeFile(t, filepath.Join(f.dir, "x.sh"), "x")
			if err := os.Mkdir(filepath.Join(f.dir, "sub"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "the list holds a binary of another platform", want: ErrRelease, text: []string{`"tlmaccess-apply-linux-arm64"`, "other than linux-amd64"}, edit: func(t *testing.T, f *fixture) {
			writeFile(t, filepath.Join(f.dir, "tlmaccess-apply-linux-arm64"), "arm")
			f.lines = append(f.lines, sumLine("arm", "tlmaccess-apply-linux-arm64"))
			f.sign(t)
		}},
		{name: "the list lacks a file a release needs", want: ErrRelease, text: []string{"uninstall.sh", "needs"}, edit: func(t *testing.T, f *fixture) {
			f.without("uninstall.sh")
			if err := os.Remove(filepath.Join(f.dir, "uninstall.sh")); err != nil {
				t.Fatal(err)
			}
			f.sign(t)
		}},
		{name: "the list names release.pub", want: ErrRelease, text: []string{"release's own files"}, edit: func(t *testing.T, f *fixture) {
			writeFile(t, filepath.Join(f.dir, PubName), "a key")
			f.lines = append(f.lines, sumLine("a key", PubName))
			f.sign(t)
		}},
		{name: "a listed file is a link to the signed bytes", want: ErrRelease, text: []string{`"install.sh"`, "not a regular file"}, edit: func(t *testing.T, f *fixture) {
			if err := os.Remove(filepath.Join(f.dir, "install.sh")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(otherDir, "install.sh"), filepath.Join(f.dir, "install.sh")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "release.pub is a link", want: ErrRelease, text: []string{`"release.pub"`, "not a regular file"}, edit: func(t *testing.T, f *fixture) {
			if err := os.Symlink(filepath.Join(otherDir, "install.sh"), filepath.Join(f.dir, PubName)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "the directory is named with a trailing slash", want: ErrRelease, text: []string{"clean path"}, edit: func(t *testing.T, f *fixture) {
			f.dir += "/"
		}},
		{name: "a list line is in binary mode", want: ErrRelease, text: []string{"line 6", "2 spaces"}, edit: func(t *testing.T, f *fixture) {
			f.without("install.sh")
			f.lines = append(f.lines, hashOf(goodFiles["install.sh"])+" *install.sh")
			f.sign(t)
		}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			f := newRelease(t)
			if r.edit != nil {
				r.edit(t, f)
			}
			keygen := ""
			if r.keygen != nil {
				keygen = r.keygen(t)
			}
			got, err := Verify(t.Context(), verifierFor(t, keygen), f.keys, f.dir, linuxAMD64, nil)
			if r.want == nil {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				var names []string
				for _, file := range got.Files {
					names = append(names, file.Name)
					if want := hashOf(goodFiles[file.Name]); file.SHA256 != want {
						t.Errorf("%s has hash %s, want %s", file.Name, file.SHA256, want)
					}
				}
				if want := slices.Sorted(maps.Keys(goodFiles)); !slices.Equal(names, want) || got.Target != linuxAMD64 {
					t.Errorf("Verify = %v for %v, want %v for %v", names, got.Target, want, linuxAMD64)
				}
				return
			}
			if !errors.Is(err, r.want) {
				t.Fatalf("Verify error = %v, want one wrapping %v", err, r.want)
			}
			for _, s := range r.text {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("Verify error = %q, want it to say %q", err, s)
				}
			}
			if got.Files != nil {
				t.Errorf("a refusal returned the files %v", got.Files)
			}
		})
	}
}

func TestVerifyAcceptsAFreeBSDReleaseWithNoCA(t *testing.T) {
	f := newReleaseOf(t, map[string]string{
		"tlmaccess-apply-freebsd-amd64": "apply binary",
		"tlmaccess-syncd-freebsd-amd64": "sync binary",
		"install.sh":                    "install script",
		"uninstall.sh":                  "uninstall script",
	})
	if _, err := Verify(t.Context(), verifierFor(t, ""), f.keys, f.dir, Target{"freebsd", "amd64"}, nil); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestKeysTakesOnlyTextOfReleaseKeys(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	line := func(s ssh.Signer) string { return string(ssh.MarshalAuthorizedKey(s.PublicKey())) }
	for _, tc := range []struct {
		name, pub string
		want      error
	}{
		{"a P-384 key after a comment", "# the release key\n" + line(newSigner(t)), nil},
		{"comments only", "# a comment\n\n   \n", ErrNoReleaseKey},
		{"a P-384 key beside an ssh-ed25519 key", line(newSigner(t)) + line(ed), ErrReleaseKeyType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Keys(tc.pub); !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
				t.Errorf("Keys = %v, want %v", err, tc.want)
			}
		})
	}
}
