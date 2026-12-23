package scan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/testexe"
)

func hostKey(t *testing.T, seed byte, options, comment string) (line, fingerprint string) {
	t.Helper()
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public())
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return strings.TrimSpace(options + " " + key + " " + comment), ssh.FingerprintSHA256(pub)
}

func manyLogins(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "2026-11-10T10:00:00+0000 web1 sshd[1]: Accepted publickey for u%d from 192.0.2.7 port 5 ssh2: ED25519 SHA256:k%d\n", i, i)
	}
	return b.String()
}

const forgedSetuid = "/home/alice/x\n=== rootrun unit\n"

type hostEdit func(t *testing.T, root string)

func putFile(t *testing.T, root, rel, text string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func put(rel, text string) hostEdit {
	return func(t *testing.T, root string) { putFile(t, root, rel, text) }
}

func drop(rel string) hostEdit {
	return func(t *testing.T, root string) {
		t.Helper()
		if err := os.Remove(filepath.Join(root, rel)); err != nil {
			t.Fatal(err)
		}
	}
}

func fifo(rel string) hostEdit {
	return func(t *testing.T, root string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func link(rel, target string) hostEdit {
	return func(t *testing.T, root string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, target), path); err != nil {
			t.Fatal(err)
		}
	}
}

func missing(commands ...string) hostEdit {
	return func(t *testing.T, root string) {
		for _, name := range commands {
			putFile(t, root, "missing/"+name, "")
		}
	}
}

func ranWords(calls []call, words ...string) bool {
	return slices.ContainsFunc(calls, func(c call) bool {
		return c.name == words[0] && slices.EqualFunc(c.args, words[1:], func(a word, w string) bool { return a.text == w })
	})
}

func catted(calls []call, path string) bool {
	return slices.ContainsFunc(calls, func(c call) bool { return c.name == "cat" && len(c.args) == 2 && c.args[1].text == path })
}

func fakeHost(t *testing.T, edits ...hostEdit) string {
	t.Helper()
	laptop, laptopFP := hostKey(t, 1, "", "alice@laptop")
	backup, _ := hostKey(t, 2, `command="/usr/bin/backup",no-pty`, "backup@cron")
	ca, _ := hostKey(t, 3, "", "ca@example.com")
	rootKey, _ := hostKey(t, 5, "", "root@admin")
	logins := "2026-11-10T10:00:00+0000 web1 sshd[1]: Accepted publickey for alice from 192.0.2.7 port 5 ssh2: ED25519 " + laptopFP + "\n"
	sshdLines := "port 22\npermitrootlogin no\npasswordauthentication no\nauthorizedkeysfile .ssh/authorized_keys\ntrustedusercakeys /etc/ssh/ca.pub\n"
	tree := map[string]string{ //nolint:gosec // G101: made-up fixture text, with no secret in it
		"files/etc/ssh/sshd_config":               "PermitRootLogin no\n",
		"files/etc/ssh/ca.pub":                    ca + "\n",
		"files/home/alice/.ssh/authorized_keys":   "=== procs\n" + laptop + "\n" + backup + "\n",
		"files/root/.ssh/authorized_keys":         rootKey,
		"files/etc/sudoers":                       "# a comment\n#1000 ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n#include /etc/sudoers.extra\n\nalice ALL=(ALL) NOPASSWD: ALL\n",
		"files/etc/doas.conf":                     "# a comment\n#1000 is a comment here\npermit nopass alice\n",
		"files/etc/systemd/system/backup.service": "[Service]\nExecStart=/opt/backup/run.sh\n",
		"files/etc/cron.d/backup":                 "0 * * * * root /opt/backup/run.sh\n",
		"files/etc/polkit-1/rules.d/49-all.rules": "#file /usr/share/polkit-1/rules.d/forged\nreturn polkit.Result.YES;\n",
		"files/proc/self/mounts":                  "rootfs / ext4 rw 0 0\nproc /proc proc rw,nosuid 0 0\n",
		"out/uid":                                 "1000\n",
		"out/uname-s":                             "Linux\n",
		"out/getent-passwd":                       "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n",
		"out/getent-shadow":                       "root:*:19000:0:99999:7:::\nalice:$6$x$y:19000:0:99999:7:::\n",
		"out/sshd-user":                           sshdLines,
		"out/sshd-global":                         sshdLines,
		"out/find-setuid":                         "/usr/bin/sudo\x00/usr/local/bin/sneaky\x00" + forgedSetuid + "\x00",
		"out/find-units":                          "/etc/systemd/system/backup.service\nrelative.service\n",
		"out/getcap":                              "/usr/bin/ping cap_net_raw=ep\n/usr/local/bin/tool cap_setuid=ep\n",
		"out/ss":                                  "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\ntcp LISTEN 0 128 0.0.0.0:3389 0.0.0.0:* users:((\"xrdp\",pid=2,fd=4))\n",
		"out/ps":                                  "sshd\nqemu-ga\n",
		"out/systemctl":                           "ssh.service loaded active running OpenBSD Secure Shell server\n",
		"out/journalctl":                          logins,
		"out/prefs":                               "{\"RunSSH\": true,\n",
	}
	root := t.TempDir()
	for rel, text := range tree {
		putFile(t, root, rel, text)
	}
	for _, edit := range edits {
		edit(t, root)
	}
	return root
}

type call struct {
	name string
	args []word
}

func runOnFakeHost(t *testing.T, build func(path string) string, edits ...hostEdit) (out string, calls []call, stderr string) {
	t.Helper()
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Fatalf("the fake host runs dash: %v", err)
	}
	shim, err := os.ReadFile("testdata/shim.sh")
	if err != nil {
		t.Fatal(err)
	}
	bin, work := t.TempDir(), t.TempDir()
	testexe.Write(t, filepath.Join(work, "shim"), string(shim))
	names := []string{"sudo", "sed", "touch", "rm", "tee", "dd", "mv", "cp", "ln", "chmod", "chown", "install", "mkdir", "env", "xargs", "sh", "bash",
		"setpriv", "chroot"}
	for name := range rules {
		names = append(names, name)
	}
	for _, name := range names {
		if err := os.Symlink(filepath.Join(work, "shim"), filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(work, "calls")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, dash, "-c", `eval "$(/usr/bin/cat)"`) //nolint:gosec // G204: dash is the shell of this test, and its command is fixed
	cmd.Env = []string{"PATH=" + bin, "SHIM_LOG=" + logPath, "SHIM_FIX=" + fakeHost(t, edits...)}
	cmd.Stdin = strings.NewReader("alias '['='" + filepath.Join(bin, "[") + "'\n" + build(bin))
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		t.Fatalf("dash: %v\n%s", err, e.String())
	}
	log, err := os.ReadFile(logPath) //nolint:gosec // G304: a file that the test made
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if refused, err := os.ReadFile(logPath + ".refused"); err == nil { //nolint:gosec // G304: a file that a shim made
		e.Write(refused)
	}
	for _, record := range strings.Split(strings.TrimSuffix(string(log), "\x1d"), "\x1d") {
		if record == "" {
			continue
		}
		fields := strings.Split(record, "\x1e")
		c := call{name: fields[0]}
		for _, a := range fields[1:] {
			c.args = append(c.args, word{text: a})
		}
		calls = append(calls, c)
	}
	return o.String(), calls, e.String()
}
