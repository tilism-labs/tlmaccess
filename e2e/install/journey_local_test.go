//go:build unix

package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/e2e/journey"
	"github.com/tilism-labs/tlmaccess/e2e/lab"
	"github.com/tilism-labs/tlmaccess/internal/client/agentdir"
	"github.com/tilism-labs/tlmaccess/internal/client/cmdtab"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
	"github.com/tilism-labs/tlmaccess/pkg/names"
)

const (
	localHost2     = "web2"
	localAgent     = "build"
	localAgent2    = "deployer"
	localAccount   = "ci"
	localAlias     = localAccount + "." + journeyHost
	imageUbuntu    = "install-ubuntu"
	unreachedRetry = "tlmaccess host push " + localHost2
	behindWeb2     = localHost2 + " doesn't run your current policy"
	// sysvinitLook is the exit of a push to web1: its sysvinit has no journal, so the host proves no sshd login, and the push's
	// own connection makes its report need a look.
	sysvinitLook    = cmdtab.ExitLook
	promptDropAgent = "), which only \"owner\"'s versions added? [Y/n]"
	credsSocket     = "/run/systemd/io.systemd.Credentials" //nolint:gosec // G101: the path of a socket, not a credential
)

// TestJourneyLocal runs an owner who has no service at all: init owner --local, host add, a plain ssh, an agent on the same
// device, a server that is down during a publish and then sent it, both revocations, removal and uninstall, and a run with no
// network but the servers', and last a recovery on a second device from state export and a recovery key. It needs no coordinator.
func TestJourneyLocal(t *testing.T) {
	j := newLocalJourney(t)
	journey.Journey{Name: "local", Steps: []journey.Step{
		{Name: "init owner --local sets the owner up on this device and adds the Include line", Run: j.initLocal},
		{Name: "host add web1 (Debian 13) installs, enrols, sends the policy and signs the owner in", Run: j.addWeb1},
		{Name: "a plain ssh web1 logs in with the owner certificate", Run: j.sshPlain},
		{Name: "host add web2 (Ubuntu 24.04) does the same", Run: j.addWeb2},
		{Name: "agent add makes the agent on this device in 1 step, and the publish names the agent's own CA key", Run: j.agentJoins},
		{Name: "the agent logs in to web1 with a certificate that its CA key signed, and a copy of that key reaches neither root nor the owner's account", Run: j.agentLogs},
		{Name: "agent revoke with web2 cut off names web2 and how to send it again", Run: j.revokeWhileDown},
		{Name: "host push web2 sends it once web2 is back, and the agent's login and its copied CA key are refused", Run: j.retryAndRefuse},
		{Name: "cert revoke of the owner's login is sent, and sshd refuses that certificate", Run: j.revokeOwnerCert},
		{Name: "with no network but the servers', login, host push and ssh still work", Run: j.noEgress},
		{Name: "host remove web1 rolls it back, and uninstall.sh removes the service", Run: j.removeAndUninstall},
		{Name: "the agent pairs again with a grant on web2 and logs in, so that an agent is granted when the device is lost", Run: j.agentAgain},
		{Name: "state export, a newer policy on web2, and a recovery from the older backup that names web2 as trusting the old key", Run: j.exportAndRecover},
		{Name: "web2 reset as the recovery says: removed, reinstalled, added again, and reached by ssh", Run: j.resetAhead},
		{Name: "once the recovery is sent, web2 refuses what a copy of the lost device's agent CA key signs", Run: j.stolenRefused},
		{Name: "an agent paired after recovery logs in to web2", Run: j.agentAfterRecovery},
	}, OnFail: j.failureState}.Test(t)
}

type localJourney struct {
	*ownerJourney
	web2         *sysvHost
	web2Address  string
	ownerSerial  uint64
	routineCert  string
	firstContact string
	second       ownerDevice
	stolen       []string
	again        ownerDevice
}

func newLocalJourney(t *testing.T) *localJourney {
	t.Helper()
	in := journeyInputs{tilismBin: journey.Required(t, envTilismBin), fixtureDir: journey.Required(t, envReleaseDir)}
	j := &localJourney{ownerJourney: newJourneyBase(t, in)}
	j.startHost()
	j.web2, j.web2Address = j.startServer(localHost2, imageUbuntu, "ubuntu.Dockerfile", lab.Systemd)
	j.web2.waitFor("sshd is running", "sh", "-c", "systemctl is-active --quiet ssh || systemctl is-active --quiet ssh.socket")
	j.firstContact = j.holdFirstContactKey()
	askpass, err := writeAskpass(mkdir(t, j.scratch, "askpass"))
	if err != nil {
		t.Fatal(err)
	}
	if err := j.useTilism(in.tilismBin, j.home, "SSH_AUTH_SOCK="+j.firstContact, "SSH_ASKPASS="+askpass, "SSH_ASKPASS_REQUIRE=force"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { removeHolderSockets(journey.OwnerDir(j.home)) })
	return j
}

func (j *localJourney) runLocal(ctx context.Context, want int, contains []string, rules []journey.Rule, args ...string) (journey.Result, error) {
	agent := (&agentJourney{}).agentSecrets()
	return j.run(ctx, want, contains, append(rules, agent...), args...)
}

// initLocal is init owner --local. The test's $HOME is not the home that the password database gives, which is where ssh reads
// ~/.ssh/config, so the offer leaves that file alone and prints the lines, which [localJourney.sshPlain] adds in a container
// whose home is the test's. policy.yaml stays as init wrote it, so host add and the first ssh run on a policy that nobody
// edited.
func (j *localJourney) initLocal(ctx context.Context) error {
	res, err := j.runLocal(ctx, 0, []string{"add these 2 lines at the top of it yourself"}, []journey.Rule{
		journey.Typed(promptKeyKind, "3"),
		journey.Typed(promptKeyLabel, journeyOwnerLabel),
		j.saved(),
		journey.Typed(promptInclude, "y"),
		journey.Typed(promptSign, "y"),
	}, "init", "owner", "--local")
	if err != nil {
		return err
	}
	j.t.Logf("init owner --local:\n%s", j.redact(string(res.Output)))
	return nil
}

func (j *localJourney) inOwnerContainer(ctx context.Context, script string) (string, error) {
	return j.inContainer(ctx, j.home, script)
}

// inContainer runs script as this user, with home as its password database's home and owner state, in a container on the lab's
// internal network, which reaches the servers and nothing else. tlmaccess and the journey's files are at the same paths.
func (j *localJourney) inContainer(ctx context.Context, home, script string) (string, error) {
	n, err := j.lab.Network(ctx)
	if err != nil {
		return "", err
	}
	tag, err := j.lab.Image(imageHostAdd, "sysvinit.Dockerfile#hostadd")
	if err != nil {
		return "", err
	}
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	asOwner := `{ N=$(getent passwd "$U" | cut -d: -f1); if [ -n "$N" ]; then usermod -d "$HOME" "$N"; else useradd -M -u "$U" -d "$HOME" -s /bin/sh owner; fi; } && exec setpriv --reuid="$U" --regid="$G" --clear-groups sh -c "$SCRIPT"`
	env := []string{"U=" + uid, "G=" + gid, "SCRIPT=set -e; " + script, "HOME=" + home, "TLMACCESS_STATE=" + journey.OwnerDir(home),
		"SSH_ASKPASS_REQUIRE=force", "SSH_ASKPASS=" + envValue(j.tilism.Environ(), "SSH_ASKPASS"), "PATH=" + filepath.Dir(j.inputs.tilismBin) + ":/usr/bin:/bin:/usr/sbin"}
	args := []string{"run", "--rm", "--network", n.Name(), "-v", home + ":" + home, "-v", j.scratch + ":" + j.scratch + ":ro",
		"-v", filepath.Dir(j.inputs.tilismBin) + ":" + filepath.Dir(j.inputs.tilismBin) + ":ro"}
	// The owner's read key is sealed by this machine's systemd-creds, which answers on a local socket, not the network.
	if _, err := os.Stat(credsSocket); err == nil {
		args = append(args, "-v", credsSocket+":"+credsSocket)
	}
	for _, kv := range env {
		args = append(args, "-e", kv)
	}
	args = append(args, "--entrypoint", "sh", tag, "-c", asOwner)
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() //nolint:gosec // G204: the lab's own image and paths
	if err != nil {
		return "", fmt.Errorf("the owner's container: %w: %s", err, tail(out))
	}
	return string(out), nil
}

func (j *localJourney) addWeb1(ctx context.Context) error {
	return j.addOn(ctx, journeyHost, j.host, j.address, sysvinitLook)
}

// addWeb2 exits 3 for web1, not web2: adding a server changes the policy, so host add sends web1 its new grants too, and
// web1's sysvinit has no journal, so its report needs a look as at its own host add.
func (j *localJourney) addWeb2(ctx context.Context) error {
	return j.addOn(ctx, localHost2, j.web2, j.web2Address, sysvinitLook)
}

// addOn is host add of name, which in local mode ends signed in, so that no login step follows it, and with the report that a
// push after the sign-in reads. want is its exit code.
func (j *localJourney) addOn(ctx context.Context, name string, server *sysvHost, address string, want int) error {
	fingerprint, err := server.fingerprint(ctx)
	if err != nil {
		return err
	}
	res, err := j.runLocal(ctx, want, []string{"Signed in to", name + ": applied v"}, []journey.Rule{journey.Typed(promptSign, "y")},
		"host", "add", name, "--target", journeyAccount+"@"+address, "--fingerprint", fingerprint, "--release", j.fx.V1)
	if err != nil {
		return err
	}
	j.t.Logf("host add %s:\n%s", name, j.redact(string(res.Output)))
	return nil
}

// sshPlain adds the Include line that init printed to ~/.ssh/config and runs a plain ssh web1, with no -F, in the owner's
// container.
func (j *localJourney) sshPlain(ctx context.Context) error {
	cert, err := readCertificate(ownerCertPath(j.self()))
	if err != nil {
		return err
	}
	j.ownerSerial = cert.Serial
	include := sshconfig.IncludeLines(sshconfig.ConfigPath(journey.OwnerDir(j.home)))[0]
	out, err := j.inOwnerContainer(ctx, `mkdir -p -m 700 "$HOME/.ssh"; printf '%s\n' '`+include+`' > "$HOME/.ssh/config"; ssh -o BatchMode=yes `+journeyHost+` id -un`)
	if err != nil {
		return err
	}
	if got := strings.TrimSpace(out); !strings.HasSuffix(got, journeyAccount) {
		return fmt.Errorf("ssh %s printed %q, want it to end in %s", journeyHost, got, journeyAccount)
	}
	return j.host.requireAcceptedCertificate(ctx, journeyAccount, cert)
}

func (j *localJourney) agentJoins(ctx context.Context) error {
	return j.pairAgent(ctx, j.self(), j.self(), localAgent, journeyHost, sysvinitLook, []string{journeyHost + ": applied v"})
}

// pairAgent is agent add of name, run by the tlmaccess of agent, which has the owner state of d and its own empty agent
// directory, with a grant on the server on written into d's policy first, so that the 1 publish of agent add carries both.
// want and contains are what agent add must exit with and print.
func (j *localJourney) pairAgent(ctx context.Context, d, agent ownerDevice, name, on string, want int, contains []string) error {
	if err := editPolicyAt(d.home, withLocalAgent(name, on)); err != nil {
		return err
	}
	rules := append([]journey.Rule{journey.Typed(promptSign, "y")}, (&agentJourney{}).agentSecrets()...)
	res, err := j.runOn(ctx, agent, want, append(contains, "Agent "+name+" is ready"), rules, "agent", "add", name)
	if err == nil {
		j.t.Logf("agent add %s:\n%s", name, j.redact(string(res.Output)))
	}
	return err
}

func withLocalAgent(name, on string) func([]byte) ([]byte, error) {
	return func(data []byte) ([]byte, error) {
		return editYAML(data, func(top *yaml.Node) error {
			if role := yamlEntry(yamlEntry(top, "roles", yaml.MappingNode), localAccount, yaml.MappingNode); len(role.Content) == 0 {
				*role = *yamlFlow("account", localAccount)
			}
			grants := yamlEntry(top, "grants", yaml.SequenceNode)
			grants.Content = append(grants.Content, yamlFlow("who", name, "as", localAccount, "on", on, "ttl", "1h"))
			return nil
		})
	}
}

func (j *localJourney) agentDir() string { return envValue(j.tilism.Environ(), "TLMACCESS_AGENT_DIR") }

// agentLogs is the agent's ssh to ci.web1, whose ensure asks this device for the certificate. No admin key may have signed it.
// agentLogs logs status, which on an account with no service exits 3 here only for web1's sysvinit notice, and then has the
// agent log in. The push that agent add ended with confirmed that web1 applied the policy that names the agent.
func (j *localJourney) agentLogs(ctx context.Context) error {
	status, err := j.tilism.Run(ctx, nil, "status")
	if err != nil {
		return err
	}
	if status.Exit != 0 && status.Exit != sysvinitLook {
		return fmt.Errorf("status exited %d: %s", status.Exit, tail(status.Output))
	}
	j.t.Logf("status:\n%s", status.Output)
	got, err := sshAs(ctx, j.tilism.Environ(), sshconfig.ConfigPath(j.agentDir()), localAlias)
	if err != nil {
		return err
	}
	if got != localAccount {
		return fmt.Errorf("ssh %s ran as %q, want %s", localAlias, got, localAccount)
	}
	if j.routineCert, err = localstate.RoutineCertFile(j.agentDir(), localAlias); err != nil {
		return err
	}
	cert, err := readCertificate(j.routineCert)
	if err != nil {
		return err
	}
	rec, err := agentdir.Load(j.agentDir())
	if err != nil {
		return err
	}
	ca, err := names.KeyLine(rec.CAKey)
	if err != nil || !signedBy(cert, ca) {
		return fmt.Errorf("the agent's certificate is not signed by the CA key that agent.json records: %w", err)
	}
	if err := j.host.requireAcceptedCertificate(ctx, localAccount, cert); err != nil {
		return err
	}
	stolen, err := j.stealCA(j.agentDir())
	if err != nil {
		return err
	}
	for _, user := range []string{"root", journeyAccount} {
		if err := j.forgedLogin(ctx, j.tilism.Environ(), j.agentDir(), localAlias, stolen, user, user+"@"+journeyHost); err == nil {
			return fmt.Errorf("a certificate that a copy of the agent's CA key signed logged in to %s as %s", journeyHost, user)
		}
	}
	// The agent's own certificate goes back, so that the next steps start from what ensure wrote.
	return os.WriteFile(j.routineCert, ssh.MarshalAuthorizedKey(cert), 0o600)
}

func (j *localJourney) network(ctx context.Context, verb string, c *lab.Container) error {
	n, err := j.lab.Network(ctx)
	if err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, "docker", "network", verb, n.Name(), c.Name).CombinedOutput() //nolint:gosec // G204: the lab's own names
	if err != nil {
		return fmt.Errorf("docker network %s: %w: %s", verb, err, out)
	}
	return nil
}

func (j *localJourney) revokeWhileDown(ctx context.Context) error {
	if err := j.network(ctx, "disconnect", j.web2.c); err != nil {
		return err
	}
	res, err := j.runLocal(ctx, cmdtab.ExitLook, []string{unreachedRetry, behindWeb2},
		[]journey.Rule{journey.Typed(promptSign, "y")}, "agent", "revoke", localAgent)
	if err != nil {
		return err
	}
	j.t.Logf("agent revoke with web2 down:\n%s", j.redact(string(res.Output)))
	return nil
}

func (j *localJourney) retryAndRefuse(ctx context.Context) error {
	if err := j.network(ctx, "connect", j.web2.c); err != nil {
		return err
	}
	if _, err := j.runLocal(ctx, 0, []string{localHost2}, nil, "host", "push", localHost2); err != nil {
		return err
	}
	if _, err := sshAs(ctx, j.tilism.Environ(), sshconfig.ConfigPath(j.agentDir()), localAlias); err == nil {
		return errors.New("the revoked agent still logged in to web1")
	}
	if err := j.forgedLogin(ctx, j.tilism.Environ(), j.agentDir(), localAlias, j.stolen[0], localAccount, localAccount+"@"+journeyHost); err == nil {
		return errors.New("a copy of the revoked agent's CA key still signed a login to web1")
	}
	return nil
}

func (j *localJourney) revokeOwnerCert(ctx context.Context) error {
	if _, err := j.runLocal(ctx, sysvinitLook, nil, []journey.Rule{journey.Typed(promptSign, "y")}, "cert", "revoke", strconv.FormatUint(j.ownerSerial, 10)); err != nil {
		return err
	}
	cert := ownerCertPath(j.self())
	_, err := runSSH(ctx, ownerSSHEnv(j.self()), journeyHost, "-o", "BatchMode=yes", "-o", "CertificateFile="+cert, "-o", "IdentitiesOnly=yes",
		"-i", strings.TrimSuffix(cert, "-cert.pub"), journeyHost, "true")
	if err == nil {
		return errors.New("sshd still took the revoked owner certificate")
	}
	return nil
}

// noEgress runs the owner's tlmaccess and ssh in a container on the lab's internal network, which reaches the servers and
// nothing else, so any call to a service would fail the step.
func (j *localJourney) noEgress(ctx context.Context) error {
	out, err := j.inOwnerContainer(ctx, "tlmaccess login </dev/null; { tlmaccess host push </dev/null || test $? = 3; }; ssh -o BatchMode=yes "+journeyHost+" true; ssh -o BatchMode=yes "+localHost2+" true")
	if err != nil {
		return err
	}
	j.t.Logf("no egress:\n%s", out)
	// Each server's sync stopped once enrol wrote etc/no-coordinator, so nothing of Tilism Access's on a server dials out.
	for _, s := range []*sysvHost{j.host, j.web2} {
		if res := s.exec("pgrep", "-x", "tlmaccess-syncd"); res.Exit != 1 {
			return fmt.Errorf("tlmaccess-syncd still runs on a server with no coordinator: pgrep exited %d: %s", res.Exit, res.Combined())
		}
	}
	return nil
}

func (j *localJourney) removeAndUninstall(ctx context.Context) error {
	if _, err := j.runLocal(ctx, 0, []string{"is out of the policy"}, []journey.Rule{journey.Typed(promptSign, "y")}, "host", "remove", journeyHost); err != nil {
		return err
	}
	return uninstall(ctx, j.host, j.fx.V1)
}

// uninstall runs the release's uninstall.sh on server.
func uninstall(ctx context.Context, server *sysvHost, release string) error {
	script, err := os.ReadFile(filepath.Join(release, "uninstall.sh")) //nolint:gosec // G304: the journey's own release
	if err != nil {
		return err
	}
	if err := server.c.Put(ctx, lab.File{Path: "/root/uninstall.sh", Data: script, Mode: 0o700}); err != nil {
		return err
	}
	res, err := server.c.Exec(ctx, lab.Cmd{Argv: []string{"sh", "/root/uninstall.sh"}})
	switch {
	case err != nil:
		return err
	case res.Exit != 0:
		return fmt.Errorf("uninstall.sh exited %d: %s", res.Exit, tail([]byte(res.Combined())))
	}
	return nil
}

// exportAndRecover is state export on this device, then a republish that web2 applies, so that the backup is older than the
// server, and init --recover on a second device that holds only that backup and the recovery key's 2 files. web2 keeps its
// newer policy, which trusts the lost device's key, and the recovery must name it as trusting the old key and say how to reset
// it. Losing this device loses no server.
func (j *localJourney) exportAndRecover(ctx context.Context) error {
	second := ownerDevice{home: journey.Home(j.t)}
	if err := holderSocketsFit(second.home); err != nil {
		return err
	}
	j.t.Cleanup(func() { removeHolderSockets(journey.OwnerDir(second.home)) })
	backup := filepath.Join(second.home, "backup.json")
	res, err := j.runLocal(ctx, 0, []string{"Wrote your backup"}, nil, "state", "export", backup)
	if err != nil {
		return err
	}
	j.t.Logf("state export:\n%s", res.Output)
	if res, err = j.runLocal(ctx, 0, []string{localHost2 + ": applied v"}, []journey.Rule{journey.Typed(promptSign, "y")}, "publish", "--republish"); err != nil {
		return err
	}
	j.t.Logf("publish --republish after the backup:\n%s", j.redact(string(res.Output)))
	// A program that ran as the owner on the lost device could have copied the agent's CA key. Its copy logs in to web2 now,
	// so that the refusal after the recovery shows what the recovery changed.
	dir := envValue(j.again.tilism.Environ(), "TLMACCESS_AGENT_DIR")
	stolen, err := j.stealCA(dir)
	if err == nil {
		err = j.forgedLogin(ctx, j.again.tilism.Environ(), dir, localAccount+"."+localHost2, stolen, localAccount, localAccount+"@"+localHost2)
	}
	if err != nil {
		return fmt.Errorf("a copy of the agent's CA key before the recovery: %w", err)
	}
	key := filepath.Join(second.home, backupLabel)
	for _, suffix := range []string{"", ".pub"} {
		data, err := os.ReadFile(filepath.Join(journey.OwnerDir(j.home), "keys", backupLabel+suffix)) //nolint:gosec // G304: the journey's own file
		if err == nil {
			err = os.WriteFile(key+suffix, data, 0o600) //nolint:gosec // G703: the journey's own directory
		}
		if err != nil {
			return fmt.Errorf("the recovery key's file: %w", err)
		}
	}
	if second.tilism, err = j.newTilism(j.inputs.tilismBin, second.home, "SSH_ASKPASS="+envValue(j.tilism.Environ(), "SSH_ASKPASS"), "SSH_ASKPASS_REQUIRE=force"); err != nil {
		return err
	}
	// The backup pins web2, and its host key document, which only the lost device signed, no longer counts, so its report
	// waits for the server to be added again, as after a managed recovery. web2 runs a newer policy than the backup's.
	res, err = j.runOn(ctx, second, cmdtab.ExitLook, []string{"Your account is recovered on this device.", "This device pins " + localHost2 + " already.",
		"it can't report to Tilism Access until it is added again", "Signed in to", "every agent goes with it", behindWeb2,
		localHost2 + " runs a policy that this device doesn't hold and kept it"}, []journey.Rule{
		journey.Typed(promptAccount, "y"), journey.Typed(promptSign, "y"), journey.Typed(promptInclude, "n"), journey.Typed(promptOwnerLost, "y"),
		journey.Typed(promptRevoke, "y"), journey.Typed(promptCarry, "y"), journey.Typed(promptRetire, "n"), journey.Typed(promptDropAgent, "n"),
		{Prompt: "Enter passphrase for " + key + ":", Reply: func([]byte) (string, error) { return j.remember(nil), nil }},
	}, "init", "--recover", "--key", key, "--from", backup)
	if err != nil {
		return err
	}
	j.t.Logf("init --recover on a second device:\n%s", j.redact(string(res.Output)))
	j.second = second
	return nil
}

// resetAhead does what the recovery said for web2: host remove --force, since web2 does not trust this device for a rollback,
// tlmaccess-apply rollback, uninstall.sh and the removal of what it stored on web2, and host add web2 again. The agent's grant on web2, which the removal
// dropped, is written again and published, and last a plain ssh web2 from that device's own container reaches it.
func (j *localJourney) resetAhead(ctx context.Context) error {
	sign := []journey.Rule{journey.Typed(promptSign, "y")}
	res, err := j.runOn(ctx, j.second, 0, []string{"is out of the policy"}, sign, "host", "remove", localHost2, "--force")
	if err != nil {
		return err
	}
	j.t.Logf("host remove %s --force:\n%s", localHost2, j.redact(string(res.Output)))
	// web2 does not trust this device, so its owner rolls it back on the server, as root there, before the reinstall.
	if res, err := j.web2.c.Exec(ctx, lab.Cmd{Argv: []string{"/usr/sbin/tlmaccess-apply", "rollback"}}); err != nil || res.Exit != 0 {
		return fmt.Errorf("tlmaccess-apply rollback on %s: %w: %s", localHost2, err, tail([]byte(res.Combined())))
	}
	if err := uninstall(ctx, j.web2, j.fx.V1); err != nil {
		return err
	}
	// uninstall.sh keeps the server's record of what it applied, and a server that keeps it refuses to enrol again until #339.
	// It keeps the probe account too, which a new enrolment refuses to adopt without the record that it made it, and the
	// rollback leaves the agent's account and its home, which a new enrolment reads as the server's own and refuses to grant.
	// web2 runs logind, which keeps the user manager of the agent's login in agentAgain for up to UserStopDelaySec (10 s)
	// after it ends, and userdel refuses an account that a process runs as, so the agent's account is retried for 30 s.
	userdelAgent := `i=0; until userdel "$1"; do i=$((i+1)); [ "$i" -lt 30 ] || exit 1; sleep 1; done`
	for _, argv := range [][]string{{"rm", "-rf", "/etc/tlmaccess", "/var/lib/tlmaccess"}, {"userdel", names.ProbeAccount},
		{"sh", "-c", userdelAgent, "sh", localAccount}, {"rm", "-rf", "/home/" + localAccount}} {
		if res, err := j.web2.c.Exec(ctx, lab.Cmd{Argv: argv}); err != nil || res.Exit != 0 {
			return fmt.Errorf("clearing what %s stored, %s: %w: %s", localHost2, argv[0], err, tail([]byte(res.Combined())))
		}
	}
	fingerprint, err := j.web2.fingerprint(ctx)
	if err != nil {
		return err
	}
	// A new install takes its first login with the lab's first-contact key, as host add of web2 did on the lost device.
	adder := j.second
	if adder.tilism, err = j.newTilism(j.inputs.tilismBin, adder.home, "SSH_AUTH_SOCK="+j.firstContact,
		"SSH_ASKPASS="+envValue(j.tilism.Environ(), "SSH_ASKPASS"), "SSH_ASKPASS_REQUIRE=force"); err != nil {
		return err
	}
	if res, err = j.runOn(ctx, adder, 0, []string{"Signed in to", localHost2 + ": applied v"}, sign,
		"host", "add", localHost2, "--target", journeyAccount+"@"+j.web2Address, "--fingerprint", fingerprint, "--release", j.fx.V1); err != nil {
		return err
	}
	j.t.Logf("host add %s on the recovered device:\n%s", localHost2, j.redact(string(res.Output)))
	include := sshconfig.IncludeLines(sshconfig.ConfigPath(journey.OwnerDir(j.second.home)))[0]
	out, err := j.inContainer(ctx, j.second.home, `mkdir -p -m 700 "$HOME/.ssh"; printf '%s\n' '`+include+`' > "$HOME/.ssh/config"; ssh -o BatchMode=yes `+localHost2+` id -un`)
	if err != nil {
		return err
	}
	if got := strings.TrimSpace(out); !strings.HasSuffix(got, journeyAccount) {
		return fmt.Errorf("ssh %s from the second device printed %q, want it to end in %s", localHost2, got, journeyAccount)
	}
	return nil
}

// stealCA copies the sealed agent CA key file of the agent directory dir to the journey's scratch, as a program running as
// the owner could, and returns the copy's path. The journey takes the thief to know the passphrase too.
func (j *localJourney) stealCA(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, agentdir.SealedCAKeyFile)) //nolint:gosec // G304: the journey's own state
	if err != nil {
		return "", fmt.Errorf("a copy of the agent's CA key: %w", err)
	}
	stolen := filepath.Join(j.scratch, "stolen"+strconv.Itoa(len(j.stolen)))
	j.stolen = append(j.stolen, stolen)
	return stolen, os.WriteFile(stolen, data, 0o600) //nolint:gosec // G703: the journey's own scratch
}

// forgedLogin writes to alias's certificate file in the agent directory dir the certificate that is there with principal in
// place of its own, signed by the copied CA key at stolen, and logs in with it as user through the agent's logins file, which
// runs no ensure.
func (j *localJourney) forgedLogin(ctx context.Context, env []string, dir, alias, stolen, user, principal string) error {
	certFile, err := localstate.RoutineCertFile(dir, alias)
	if err != nil {
		return err
	}
	cert, err := readCertificate(certFile)
	if err != nil {
		return err
	}
	a := keys.Admin{Getenv: func(k string) string { return envValue(env, k) }, Now: time.Now, In: strings.NewReader(""), Out: io.Discard, Err: io.Discard}
	rec, err := agentdir.Load(dir)
	if err != nil {
		return err
	}
	store, err := a.AgentKeyStore(ctx, rec.KeyStore)
	if err != nil {
		return err
	}
	ca, err := a.OpenAgentCAKey(ctx, stolen, store, false)
	if err != nil {
		return fmt.Errorf("opening the copied CA key: %w", err)
	}
	forged := *cert
	forged.ValidPrincipals = []string{principal}
	if err := ca.SignCert(&forged); err != nil {
		return err
	}
	if err := os.WriteFile(certFile, ssh.MarshalAuthorizedKey(&forged), 0o600); err != nil {
		return err
	}
	_, err = sshAs(ctx, env, sshconfig.AgentLoginsPath(dir), alias, "User="+user)
	return err
}

// agentAgain takes this machine's revoked agent mode off and pairs build again from a new agent directory, since the old one
// keeps the revoked key, with a grant on web2, and has it log in, so that the policy grants an agent when the device is lost.
func (j *localJourney) agentAgain(ctx context.Context) error {
	if _, err := j.runLocal(ctx, 0, nil, nil, "mode", "remove", "agent"); err != nil {
		return err
	}
	tl, err := j.newTilism(j.inputs.tilismBin, j.home, "SSH_AUTH_SOCK="+j.firstContact, "SSH_ASKPASS="+envValue(j.tilism.Environ(), "SSH_ASKPASS"),
		"SSH_ASKPASS_REQUIRE=force", "TLMACCESS_AGENT_DIR="+filepath.Join(j.home, "agent2"))
	if err != nil {
		return err
	}
	j.again = ownerDevice{tilism: tl, home: j.home, keyFile: journeyOwnerLabel}
	if err := j.pairAgent(ctx, j.self(), j.again, localAgent, localHost2, 0, []string{localHost2 + ": applied v"}); err != nil {
		return err
	}
	return j.agentSSH(ctx, j.again, localHost2)
}

// agentSSH is the ssh of the agent whose tlmaccess is agent to ci on the server on, through ensure.
func (j *localJourney) agentSSH(ctx context.Context, agent ownerDevice, on string) error {
	dir := envValue(agent.tilism.Environ(), "TLMACCESS_AGENT_DIR")
	if got, err := sshAs(ctx, agent.tilism.Environ(), sshconfig.ConfigPath(dir), localAccount+"."+on); err != nil || got != localAccount {
		return fmt.Errorf("the agent's ssh %s.%s ran as %q: %w", localAccount, on, got, err)
	}
	return nil
}

// stolenRefused logs in to web2 with a certificate that each copy of an agent CA key signed, and web2 must refuse each,
// since the recovery dropped every agent. The copy taken before the recovery logged in, so only the recovery can have
// changed that.
func (j *localJourney) stolenRefused(ctx context.Context) error {
	dir := envValue(j.again.tilism.Environ(), "TLMACCESS_AGENT_DIR")
	for _, stolen := range j.stolen {
		if err := j.forgedLogin(ctx, j.again.tilism.Environ(), dir, localAccount+"."+localHost2, stolen, localAccount, localAccount+"@"+localHost2); err == nil {
			return fmt.Errorf("web2 took a certificate that the copied CA key %s signed", filepath.Base(stolen))
		}
	}
	return nil
}

// agentAfterRecovery pairs a new agent on the recovered device, with a grant on web2, and has it log in.
func (j *localJourney) agentAfterRecovery(ctx context.Context) error {
	if err := j.pairAgent(ctx, j.second, j.second, localAgent2, localHost2, 0, []string{"grants 1 accepted"}); err != nil {
		return err
	}
	return j.agentSSH(ctx, j.second, localHost2)
}
