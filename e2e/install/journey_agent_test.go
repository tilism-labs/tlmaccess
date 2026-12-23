//go:build unix

package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/e2e/fixture"
	"github.com/tilism-labs/tlmaccess/e2e/journey"
	"github.com/tilism-labs/tlmaccess/e2e/lab"
	"github.com/tilism-labs/tlmaccess/internal/cahost/calayout"
	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/cmdtab"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
)

const (
	agentName       = "build-agent"
	approvedAccount = "release"
	routineAccount  = "build"
	routineAlias    = routineAccount + "." + journeyHost
	caHostName      = "ca1"
	imageCAHost     = "install-cahost"

	requestLife   = "30m"
	requestReason = "the journey's approved login"
	revokedReason = "after the revocation"
	approvalMax   = "30m"
	routineLife   = "1h"

	codeWait  = 2 * time.Minute
	caWait    = 90 * time.Second
	pollEvery = 2 * time.Second

	// agentKeyOnHost is not under /tmp or /run, which are tmpfs mounts of the lab's containers that a Put does not reach.
	// minValidity is the least that a certificate has left when it is tried, because sshd would refuse an expired one anyway.
	agentKeyOnHost = "/root/journey-agent.pub"
	minValidity    = 5 * time.Minute
)

const (
	promptAgentNew   = "Passphrase for this agent's key: "
	promptAgentAgain = "Type the passphrase for this agent's key again: "
	promptAgentOpen  = "Enter the passphrase of this agent's key: "
	promptCode       = "Type the pairing code that Tilism Access shows on the agent's machine: "
	// inviteNotice ends what `agent add` says after it prints the token, so a run that has reached it has printed the whole token.
	inviteNotice  = "offers to cancel it.\n"
	pairingNotice = " to approve this agent.\n"
)

// joinTokenText matches a line that starts with the first word of any version of the join token, so that a later version is
// redacted before this pattern is updated.
var joinTokenText = regexp.MustCompile(`tlmaccess-join-v\S* [^\r\n]*`)

// deviceTokenText is joinTokenText for the device token (internal/client/join, devicetoken.go).
var deviceTokenText = regexp.MustCompile(`tlmaccess-device-v\S* [^\r\n]*`)

// redactTokens is text with every join token, an agent's or a new owner device's, replaced by a marker. A token is a secret
// that works once, and `agent add` and `device add` show it in the output, so no failure message may hold it.
func redactTokens(text string) string {
	return deviceTokenText.ReplaceAllString(joinTokenText.ReplaceAllString(text, "[join token]"), "[device token]")
}

func TestJourneyAgent(t *testing.T) {
	j := newAgentJourney(t)
	journey.Journey{Name: "agent", Steps: []journey.Step{
		{Name: "init owner makes the owner key and the recovery key", Run: j.initOwner},
		{Name: "the operator makes the account and init owner takes its token", Run: j.takeAccount},
		{Name: "publish makes the first policy", Run: j.firstPublish},
		{Name: "host add pins web1 on its fingerprint, installs it and enrols it", Run: j.hostAddWeb},
		{Name: "host add pins ca1 on its fingerprint, installs it and enrols it", Run: j.hostAddCA},
		{Name: "ca host makes ca1 the routine CA, and the journey keeps its CA key", Run: j.makeRoutineCA},
		{Name: "the CA serves", Run: j.caServes},
		{Name: "agent add and init agent run together, and the owner's code approves the join", Run: j.agentJoins},
		{Name: "web1 applies the policy that names the agent", Run: j.hostApplies},
		{Name: "the agent requests release@web1, which waits for the owner", Run: j.agentRequests},
		{Name: "the owner approves the request", Run: j.ownerApproves},
		{Name: "wait keeps the approved certificate", Run: j.agentWaits},
		{Name: "ssh logs in with the approved certificate, which an owner key signed", Run: j.sshApproved},
		{Name: "ssh logs in through ensure with a routine certificate that ca1's key signed", Run: j.sshRoutine},
		{Name: "the owner takes the agent's routine grant out of the policy and publishes", Run: j.ownerNarrows},
		{Name: "web1 applies the policy that no longer holds the agent's routine grant", Run: j.hostApplies},
		{Name: "sshd refuses the agent's next routine login, which ensure leaves on the certificate it has", Run: j.hostRefusesDroppedGrant},
		{Name: "the owner revokes the agent and declines the publish, so the record stands alone", Run: j.ownerRevokes},
		{Name: "web1's KRL holds the agent's key", Run: j.hostHoldsRevocation},
		{Name: "sshd refuses both of the revoked agent's certificates, which are still valid", Run: j.hostRefusesRevokedCertificates},
		{Name: "the coordinator still takes the revoked agent's request", Run: j.revokedAgentRequests},
	}, OnFail: j.failureState}.Test(t)
}

type agentJourney struct {
	*ownerJourney
	agent        *journey.Tilism
	agentScratch string
	ca           *sysvHost
	caAddress    string
	caKey        ssh.PublicKey
	requestID    string
}

func newAgentJourney(t *testing.T) *agentJourney {
	t.Helper()
	j := &agentJourney{ownerJourney: newJourneyBase(t, requiredInputs(t))}
	agentHome := journey.Home(t)
	if err := holderSocketsFit(agentHome); err != nil {
		t.Fatal(err)
	}
	j.agentScratch = mkdir(t, j.scratch, "agent")
	j.startHost()
	// Only the approved account is made here: apply makes the routine account, and render writes the routine CA's line only for
	// an account that apply made. A routine account that this useradd made would have its login refused.
	j.host.must("useradd", "--create-home", "--shell", "/bin/sh", "--password", "*", approvedAccount)
	j.startCA()
	j.startOwner()
	if err := j.startAgent(agentHome); err != nil {
		t.Fatal(err)
	}
	return j
}

const systemdState = `exec 2>&1
systemctl --failed --no-pager
systemctl status ssh ssh.socket tlmaccess-syncd tlmaccess-apply tlmaccess-ca --no-pager
journalctl -u tlmaccess-syncd -u tlmaccess-apply -u tlmaccess-ca --no-pager -n 80
journalctl --no-pager -n 30 -o cat
true`

// startCA starts ca1, a server whose init is systemd, because `ca host` refuses any other.
func (j *agentJourney) startCA() {
	j.ca, j.caAddress = j.startServer(caHostName, imageCAHost, "cahost.Dockerfile", lab.Systemd)
	j.ca.waitFor("sshd is running", "sh", "-c", "systemctl is-active --quiet ssh || systemctl is-active --quiet ssh.socket")
}

func (j *agentJourney) startAgent(home string) error {
	askpass, err := writeAskpass(j.agentScratch)
	if err != nil {
		return err
	}
	if err := j.useAgentTilism(j.inputs.tilismBin, home, askpass); err != nil {
		return err
	}
	if err := distinctState(j.tilism.Environ(), j.agent.Environ()); err != nil {
		return err
	}
	j.t.Cleanup(func() { removeHolderSockets(j.agentDir()) })
	return nil
}

func (j *agentJourney) useAgentTilism(bin, home, askpass string) error {
	tl, err := journey.NewTilism(bin, home, "SSH_ASKPASS="+askpass, "SSH_ASKPASS_REQUIRE=force")
	if err != nil {
		return err
	}
	tl.Redact = redactTokens
	j.agent = tl
	return nil
}

// writeAskpass writes the SSH_ASKPASS script into dir, 0700, and returns its path. The passphrase is in the script's body, so that
// it is in no argument and no variable of any process that the journey starts.
func writeAskpass(dir string) (string, error) {
	path := filepath.Join(dir, "askpass")
	script := "#!/bin/sh\nprintf '%s\\n' '" + journeyPassphrase + "'\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { //nolint:gosec // G306: the script must be executable
		return "", err
	}
	return path, nil
}

// distinctState is an error when the owner's and the agent's environments share the home or a state directory, which would
// make them 1 machine.
func distinctState(owner, agent []string) error {
	for _, name := range []string{"HOME", "TLMACCESS_STATE", "TLMACCESS_AGENT_DIR"} {
		if vo, va := envValue(owner, name), envValue(agent, name); vo == va {
			return fmt.Errorf("the owner's and the agent's Tilism Access both have %s=%s, and they must be 2 machines", name, vo)
		}
	}
	return nil
}

func envValue(env []string, name string) string {
	var value string
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, name+"="); ok {
			value = v
		}
	}
	return value
}

// agentSecrets answer the agent key's passphrase questions whenever they come, at most [maxPassphraseAsks] times in 1 run.
func (j *agentJourney) agentSecrets() []journey.Rule {
	rules := []journey.Rule{
		journey.Typed(promptAgentOpen, journeyPassphrase),
		journey.Typed(promptAgentNew, journeyPassphrase),
		journey.Typed(promptAgentAgain, journeyPassphrase),
	}
	for i := range rules {
		rules[i].Max = maxPassphraseAsks
	}
	return rules
}

func (j *agentJourney) runAgent(ctx context.Context, want int, contains []string, rules []journey.Rule, args ...string) (journey.Result, error) {
	return runTilism(ctx, j.agent, want, contains, append(rules, j.agentSecrets()...), args...)
}

func (j *agentJourney) agentDir() string { return envValue(j.agent.Environ(), "TLMACCESS_AGENT_DIR") }

// hostAddWeb is [ownerJourney.hostAddPinned] for web1, which every journey of the owner that enrols web1 runs.
func (j *ownerJourney) hostAddWeb(ctx context.Context) error {
	return j.hostAddPinned(ctx, journeyHost, j.host, j.address)
}

// hostAddCA is [ownerJourney.hostAddPinned] for ca1, the agent journey's routine CA.
func (j *agentJourney) hostAddCA(ctx context.Context) error {
	return j.hostAddPinned(ctx, caHostName, j.ca, j.caAddress)
}

// hostAddPinned is `host add name` with the server's fingerprint, which pins its key and confirms the pin in 1 run.
func (j *ownerJourney) hostAddPinned(ctx context.Context, name string, server *sysvHost, address string) error {
	fingerprint, err := server.fingerprint(ctx)
	if err != nil {
		return err
	}
	_, err = j.run(ctx, 0, []string{"pin fingerprint"}, []journey.Rule{journey.Typed(promptSign, "y")},
		"host", "add", name, "--target", journeyAccount+"@"+address, "--fingerprint", fingerprint, "--release", j.fx.V1)
	return err
}

func (j *agentJourney) makeRoutineCA(ctx context.Context) error {
	if _, err := j.run(ctx, 0, []string{caHostName + " is now your routine CA, which it starts once it applies this policy."}, []journey.Rule{journey.Typed(promptSign, "y")},
		"ca", "host", caHostName, "--no-tpm"); err != nil {
		return err
	}
	res, err := j.ca.c.Exec(ctx, lab.Cmd{Argv: []string{"ssh-keygen", "-y", "-f", calayout.DefaultLayout().CAKeyFile()}})
	if err != nil {
		return err
	}
	if res.Exit != 0 {
		return fmt.Errorf("ssh-keygen -y of the CA key exited %d: %s", res.Exit, tail(res.Stderr))
	}
	j.caKey, _, _, _, err = ssh.ParseAuthorizedKey(res.Stdout)
	if err != nil {
		return fmt.Errorf("the CA's public key: %w", err)
	}
	return nil
}

func (j *agentJourney) caServes(ctx context.Context) error {
	var lines []byte
	for deadline := time.Now().Add(caWait); ; {
		res, err := j.ca.c.Exec(ctx, lab.Cmd{Argv: []string{"journalctl", "--no-pager", "-u", "tlmaccess-ca", "-o", "cat"}})
		if err != nil {
			return err
		}
		if lines = res.Stdout; relayServes(lines) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the CA's relay did not serve in %s, and its log ends %s", caWait, tail(lines))
		}
		if err := sleep(ctx, pollEvery); err != nil {
			return err
		}
	}
}

func relayServes(log []byte) bool {
	serves := false
	for line := range strings.SplitSeq(string(log), "\n") {
		switch {
		case strings.Contains(line, "the CA serves"), strings.Contains(line, "the relay works again"):
			serves = true
		case strings.Contains(line, "the relay waits"):
			serves = false
		}
	}
	return serves
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// agentJoins takes the token at the line that ends the owner's notice, where a watch types nothing, because a line end typed
// there would answer the next question and cancel the invite. The grants are written only once the token is taken, because a
// grant of an agent that the policy does not hold is refused.
func (j *agentJourney) agentJoins(ctx context.Context) error {
	tokenFile := filepath.Join(j.agentScratch, "join.token")
	tokenTaken := make(chan struct{})
	codes := make(chan string, 1)
	owner := func(ctx context.Context) error {
		takeToken := journey.Watch(inviteNotice, func(seen []byte) error {
			token, err := journey.ParseJoinToken(seen)
			if err != nil {
				return err
			}
			if err := journey.WriteJoinToken(tokenFile, token); err != nil {
				return err
			}
			if err := j.grantAgentAccess(); err != nil {
				return err
			}
			close(tokenTaken)
			return nil
		})
		takeToken.Max = 1
		_, err := j.run(ctx, 0, []string{"is in your policy"}, []journey.Rule{
			takeToken,
			{Prompt: promptCode, Max: 1, Reply: func([]byte) (string, error) { return awaitCode(ctx, codes) }},
			journey.Typed(promptSign, "y"),
		}, "agent", "add", agentName)
		return err
	}
	agent := func(ctx context.Context) error {
		select {
		case <-tokenTaken:
		case <-ctx.Done():
			return ctx.Err()
		}
		showCode := journey.Watch(pairingNotice, func(seen []byte) error {
			code, err := journey.ParseInviteCode(seen)
			if err != nil {
				return err
			}
			codes <- code
			return nil
		})
		showCode.Max = 1
		_, err := j.runAgent(ctx, 0, []string{"This machine is agent " + agentName}, []journey.Rule{showCode},
			"init", "agent", "--token-file", tokenFile)
		return err
	}
	return journey.Together(ctx, owner, agent)
}

func awaitCode(ctx context.Context, codes <-chan string) (string, error) {
	select {
	case code := <-codes:
		return code, nil
	case <-time.After(codeWait):
		return "", fmt.Errorf("the joining machine showed no pairing code in %s", codeWait)
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (j *agentJourney) grantAgentAccess() error { return j.editPolicy(withAgentAccess) }

func (j *agentJourney) editPolicy(edit func([]byte) ([]byte, error)) error {
	return editPolicyAt(j.home, edit)
}

// editPolicyAt applies edit to policy.yaml of the owner whose home is home.
func editPolicyAt(home string, edit func([]byte) ([]byte, error)) error {
	file := filepath.Join(journey.OwnerDir(home), policy.FileName)
	data, err := policy.ReadFile(file)
	if err != nil {
		return err
	}
	edited, err := edit(data)
	if err != nil {
		return err
	}
	return os.WriteFile(file, edited, 0o600)
}

func withAgentAccess(data []byte) ([]byte, error) {
	return editYAML(data, func(top *yaml.Node) error {
		roles := yamlEntry(top, "roles", yaml.MappingNode)
		roles.Content = append(roles.Content, yamlText(routineAccount), yamlFlow("account", routineAccount))
		grants := yamlEntry(top, "grants", yaml.SequenceNode)
		grants.Content = append(grants.Content,
			yamlFlow("who", agentName, "as", routineAccount, "on", journeyHost, "ttl", routineLife),
			yamlFlow("who", agentName, "as", approvedAccount, "on", journeyHost, "approval", "required", "max", approvalMax))
		return nil
	})
}

func withoutRoutineGrant(data []byte) ([]byte, error) {
	return editYAML(data, func(top *yaml.Node) error {
		grants := yamlEntry(top, "grants", yaml.SequenceNode)
		before := len(grants.Content)
		grants.Content = slices.DeleteFunc(grants.Content, func(g *yaml.Node) bool {
			return yamlField(g, "who") == agentName && yamlField(g, "as") == routineAccount
		})
		if len(grants.Content) == before {
			return fmt.Errorf("policy.yaml has no grant of %s as %s to take out", agentName, routineAccount)
		}
		return nil
	})
}

func editYAML(data []byte, edit func(top *yaml.Node) error) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("policy.yaml does not read: %w", err)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("policy.yaml is not a mapping")
	}
	if err := edit(doc.Content[0]); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(&doc), enc.Close()); err != nil {
		return nil, fmt.Errorf("policy.yaml could not be written back: %w", err)
	}
	return out.Bytes(), nil
}

func yamlField(m *yaml.Node, key string) string {
	if m.Kind != yaml.MappingNode {
		return ""
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1].Value
		}
	}
	return ""
}

func yamlEntry(top *yaml.Node, key string, kind yaml.Kind) *yaml.Node {
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == key {
			return top.Content[i+1]
		}
	}
	value := &yaml.Node{Kind: kind}
	top.Content = append(top.Content, yamlText(key), value)
	return value
}

func yamlText(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }

func yamlFlow(pairs ...string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
	for _, s := range pairs {
		n.Content = append(n.Content, yamlText(s))
	}
	return n
}

// agentRequests is the agent's request for the approved login. It waits for the owner, which is exit code 4, and prints the
// request's ID alone on a line.
func (j *agentJourney) agentRequests(ctx context.Context) error {
	res, err := j.runAgent(ctx, cmdtab.ExitWaiting, nil, nil, "request", approvedAccount+"@"+journeyHost, requestLife, requestReason)
	if err != nil {
		return err
	}
	j.requestID, err = journey.ParseRequestID(res.Output)
	return err
}

func (j *agentJourney) ownerApproves(ctx context.Context) error {
	_, err := j.run(ctx, 0, nil, nil, "approve", j.requestID, "--yes")
	return err
}

func (j *agentJourney) agentWaits(ctx context.Context) error {
	_, err := j.runAgent(ctx, cmdtab.ExitDone, nil, nil, "wait", j.requestID)
	return err
}

func (j *agentJourney) sshApproved(ctx context.Context) error {
	login, err := j.approvedLogin()
	if err != nil {
		return err
	}
	admin, err := j.adminKeys()
	if err != nil {
		return err
	}
	return j.sshWith(ctx, login.target, approvedAccount, login.certPath, func(cert *ssh.Certificate) error {
		if !signedBy(cert, admin...) {
			return errors.New("its signing key is not one of the owner's admin keys")
		}
		return nil
	})
}

func (j *agentJourney) sshRoutine(ctx context.Context) error {
	login, err := j.routineLogin()
	if err != nil {
		return err
	}
	admin, err := j.adminKeys()
	if err != nil {
		return err
	}
	return j.sshWith(ctx, login.target, routineAccount, login.certPath, func(cert *ssh.Certificate) error {
		switch {
		case signedBy(cert, admin...):
			return errors.New("an owner's admin key signed it, and only the routine CA may")
		case !signedBy(cert, j.caKey):
			return errors.New("its signing key is not the routine CA's key that ca host made")
		}
		return nil
	})
}

type agentLogin struct {
	target, certPath string
	options          []string
}

func (j *agentJourney) approvedLogin() (agentLogin, error) {
	path, err := localstate.ApprovedCertFile(j.agentDir(), approvedAccount, journeyHost)
	return agentLogin{target: approvedAccount + "@" + journeyHost, certPath: path}, err
}

func (j *agentJourney) routineLogin() (agentLogin, error) {
	path, err := localstate.RoutineCertFile(j.agentDir(), routineAlias)
	return agentLogin{target: routineAlias, certPath: path}, err
}

var carriedOptions = []string{
	"hostname", "port", "hostkeyalias", "hostkeyalgorithms", "identityfile", "identityagent", "userknownhostsfile",
	"globalknownhostsfile", "stricthostkeychecking", "updatehostkeys", "verifyhostkeydns", "knownhostscommand", "forwardagent",
}

func (j *agentJourney) explicitRoutineLogin(ctx context.Context, approved, routine agentLogin) (agentLogin, error) {
	ctx, cancel := context.WithTimeout(ctx, stepRunTimeout)
	defer cancel()
	out, err := runSSH(ctx, j.agent.Environ(), approved.target, "-G", "-F", sshconfig.ConfigPath(j.agentDir()), "-o", "BatchMode=yes", approved.target)
	if err != nil {
		return agentLogin{}, fmt.Errorf("%w%s", err, j.ensureFailure())
	}
	resolved := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		key, value, ok := strings.Cut(line, " ")
		if _, seen := resolved[key]; ok && !seen {
			resolved[key] = value
		}
	}
	if resolved["hostkeyalias"] != journeyHost {
		return agentLogin{}, fmt.Errorf("the config holds no block for %s, which the routine login takes its options from: ssh -G gave the host key alias %q, want %s", approved.target, resolved["hostkeyalias"], journeyHost)
	}
	options := []string{"IdentitiesOnly=yes", "CertificateFile=" + routine.certPath}
	for _, name := range carriedOptions {
		if value, ok := resolved[name]; ok {
			options = append(options, name+"="+value)
		}
	}
	return agentLogin{target: routineAccount + "@" + journeyHost, certPath: routine.certPath, options: options}, nil
}

func (j *agentJourney) ownerNarrows(ctx context.Context) error {
	if err := j.editPolicy(withoutRoutineGrant); err != nil {
		return err
	}
	_, err := j.run(ctx, 0, nil, []journey.Rule{journey.Typed(promptSign, "y")}, "publish")
	return err
}

func (j *agentJourney) ownerRevokes(ctx context.Context) error {
	_, err := j.run(ctx, cmdtab.ExitFailed, []string{
		"Posted the revocation of the agent " + canon.Quote([]byte(agentName)),
		"is restored because the policy was not published",
	}, []journey.Rule{journey.Typed(promptSign, "n")}, "agent", "revoke", agentName)
	return err
}

func (j *agentJourney) hostHoldsRevocation(ctx context.Context) error {
	line, _, err := j.agentPublicKey()
	if err != nil {
		return err
	}
	return j.host.waitKRLHolds(ctx, line, agentKeyOnHost, "the agent's key")
}

// waitKRLHolds puts the key line on web1 at onHost and waits, for up to [appliedTimeout], until the KRL that sshd -T
// names revokes it by `ssh-keygen -Q`. what names the key in the error of a wait that ends without it.
func (h *sysvHost) waitKRLHolds(ctx context.Context, line []byte, onHost, what string) error {
	if err := h.c.Put(ctx, lab.File{Path: onHost, Data: line, Mode: 0o644}); err != nil {
		return err
	}
	krl, err := h.revokedKeysFile(ctx)
	if err != nil {
		return err
	}
	for deadline := time.Now().Add(appliedTimeout); ; {
		res, err := h.c.Exec(ctx, lab.Cmd{Argv: []string{"ssh-keygen", "-Q", "-f", krl, onHost}})
		if err != nil {
			return err
		}
		revoked, err := krlVerdict(res)
		if err != nil {
			return fmt.Errorf("web1's KRL %s: %w", krl, err)
		}
		if revoked {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("web1's KRL %s did not hold %s in %s, and ssh-keygen -Q exited %d and said %s",
				krl, what, appliedTimeout, res.Exit, tail([]byte(strings.TrimSpace(res.Combined()))))
		}
		if err := sleep(ctx, pollEvery); err != nil {
			return err
		}
	}
}

// krlVerdict reads `ssh-keygen -Q`: exit 1 with REVOKED means the KRL holds the key, and exit 0 means it does not. Any other
// exit, or 1 without REVOKED, says nothing about the KRL. It is an error, and not a "not revoked yet" that a wait would sit out.
func krlVerdict(res lab.Result) (revoked bool, err error) {
	said := strings.TrimSpace(res.Combined())
	switch {
	case res.Exit == 0:
		return false, nil
	case res.Exit == 1 && strings.HasSuffix(said, ": REVOKED"):
		return true, nil
	}
	return false, fmt.Errorf("ssh-keygen -Q exited %d and said %s, which is no answer about the key", res.Exit, tail([]byte(said)))
}

func (j *agentJourney) agentPublicKey() ([]byte, ssh.PublicKey, error) {
	line, err := os.ReadFile(filepath.Join(j.agentDir(), filepath.FromSlash(localstate.AgentPubFile)))
	if err != nil {
		return nil, nil, err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		return nil, nil, fmt.Errorf("the agent's public key: %w", err)
	}
	return line, key, nil
}

func (h *sysvHost) revokedKeysFile(ctx context.Context) (string, error) {
	res, err := h.c.Exec(ctx, lab.Cmd{Argv: []string{"/usr/sbin/sshd", "-T"}})
	if err != nil {
		return "", err
	}
	if res.Exit != 0 {
		return "", fmt.Errorf("sshd -T exited %d: %s", res.Exit, tail(res.Stderr))
	}
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		if file, ok := strings.CutPrefix(line, "revokedkeys "); ok && strings.TrimSpace(file) != "none" {
			return strings.TrimSpace(file), nil
		}
	}
	return "", errors.New("sshd -T names no revokedkeys file, so sshd reads no KRL")
}

func (j *agentJourney) hostRefusesDroppedGrant(ctx context.Context) error {
	routine, err := j.routineLogin()
	if err != nil {
		return err
	}
	return j.requireRefused(ctx, routine, j.host.droppedPrincipal(routineAccount))
}

func (j *agentJourney) hostRefusesRevokedCertificates(ctx context.Context) error {
	_, key, err := j.agentPublicKey()
	if err != nil {
		return err
	}
	approved, err := j.approvedLogin()
	if err != nil {
		return err
	}
	routine, err := j.routineLogin()
	if err != nil {
		return err
	}
	if routine, err = j.explicitRoutineLogin(ctx, approved, routine); err != nil {
		return err
	}
	for _, login := range []agentLogin{approved, routine} {
		if err := j.requireRefused(ctx, login, j.host.revokedByFile(ssh.FingerprintSHA256(key))); err != nil {
			return fmt.Errorf("the login %s: %w", login.target, err)
		}
	}
	return nil
}

const sshRefused = 255

// requireRefused is the agent's ssh by login, which [requireSSHRefused] holds to proof, with what `ensure` left when it fails.
func (j *agentJourney) requireRefused(ctx context.Context, login agentLogin, proof refusalProof) error {
	if err := requireSSHRefused(ctx, j.agent.Environ(), sshconfig.ConfigPath(j.agentDir()), login.target, login.certPath, proof, login.options...); err != nil {
		return fmt.Errorf("%w%s", err, j.ensureFailure())
	}
	return nil
}

// requireSSHRefused is `ssh -F config` with options to target and the environment env, which has to end in exit 255 while the certificate in
// the file at certPath, which the config logs in with, is valid for at least [minValidity], and then web1's sshd has to have
// logged, since the ssh began, the line that proof describes. That line is what ties the refusal to its cause, because ssh ends
// in 255 for any failure to connect or to authenticate. The lines are counted before the ssh, and a line that was there already
// is no proof.
func requireSSHRefused(ctx context.Context, env []string, config, target, certPath string, proof refusalProof, options ...string) error {
	cert, err := readCertificate(certPath)
	if err != nil {
		return err
	}
	if left := validFor(cert); left < minValidity {
		return fmt.Errorf("the certificate is valid for %s more, and a refusal proves %s only for one with %s left", left.Round(time.Second), proof.cause, minValidity)
	}
	ctx, cancel := context.WithTimeout(ctx, stepRunTimeout)
	defer cancel()
	before, err := proof.lines(ctx, cert)
	if err != nil {
		return err
	}
	var exit *exec.ExitError
	switch _, err := sshAs(ctx, env, config, target, options...); {
	case err == nil:
		return fmt.Errorf("ssh logged in, and the certificate has to be refused for %s", proof.cause)
	case !errors.As(err, &exit) || exit.ExitCode() != sshRefused:
		return fmt.Errorf("ssh did not end in exit %d: %w", sshRefused, err)
	}
	return requireRefusalLogged(ctx, cert, proof, len(before))
}

// farFuture is a time in seconds since 1970, about 35,000 years on, that time.Time holds. A certificate with no end has
// ValidBefore at the largest uint64, which time.Unix can't hold.
const farFuture = 1 << 40

func validFor(cert *ssh.Certificate) time.Duration {
	return time.Until(time.Unix(int64(min(cert.ValidBefore, farFuture)), 0))
}

type refusalProof struct {
	cause, logged string
	lines         func(ctx context.Context, cert *ssh.Certificate) ([]string, error)
}

const revokedScript = `grep -rIh "revoked by file" /var/log || true`

const failedScript = `grep -rIh "Failed publickey" /var/log || true`

func (h *sysvHost) revokedByFile(fingerprint string) refusalProof {
	return refusalProof{
		cause:  "the revocation",
		logged: "refusal of the key " + fingerprint + " as revoked by file",
		lines: func(ctx context.Context, _ *ssh.Certificate) ([]string, error) {
			return h.sshdLines(ctx, revokedScript, fingerprint)
		},
	}
}

func (h *sysvHost) droppedPrincipal(account string) refusalProof {
	return h.failedCertificate(account, "the dropped principal")
}

// failedCertificate is the proof that sshd failed the login to account with the certificate of the login, which the
// line names by its ID and serial, for a refusal whose cause the rest of the journey pins down. sshd logs the line at
// VERBOSE (auth.c, auth_log) for every failed publickey query, whatever refused it.
func (h *sysvHost) failedCertificate(account, cause string) refusalProof {
	return refusalProof{
		cause:  cause,
		logged: "failed login to " + account + " with the certificate",
		lines: func(ctx context.Context, cert *ssh.Certificate) ([]string, error) {
			return h.sshdLines(ctx, failedScript, "Failed publickey for "+account+" ", certIdentity(cert))
		},
	}
}

func (h *sysvHost) sshdLines(ctx context.Context, script string, all ...string) ([]string, error) {
	res, err := h.c.Exec(ctx, lab.Cmd{Argv: []string{"sh", "-c", script}})
	if err != nil {
		return nil, err
	}
	var lines []string
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		if !slices.ContainsFunc(all, func(text string) bool { return !strings.Contains(line, text) }) {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

func requireRefusalLogged(ctx context.Context, cert *ssh.Certificate, proof refusalProof, before int) error {
	var lines []string
	for deadline := time.Now().Add(logWait); ; time.Sleep(time.Second) {
		var err error
		if lines, err = proof.lines(ctx, cert); err != nil {
			return err
		}
		if len(lines) > before {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sshd logged no new %s in %s, and it had logged %d before: %s", proof.logged, logWait, before, tail([]byte(strings.Join(lines, "\n"))))
		}
	}
}

func (j *agentJourney) revokedAgentRequests(ctx context.Context) error {
	res, err := j.runAgent(ctx, cmdtab.ExitWaiting, nil, nil, "request", approvedAccount+"@"+journeyHost, requestLife, revokedReason)
	if err != nil {
		return err
	}
	id, err := journey.ParseRequestID(res.Output)
	if err != nil {
		return err
	}
	if id == j.requestID {
		return fmt.Errorf("the request got the ID %s of step 10's request, so the coordinator answered with that request and stored no new one", id)
	}
	return nil
}

func (j *agentJourney) sshWith(ctx context.Context, target, account, certPath string, signer func(*ssh.Certificate) error) error {
	ctx, cancel := context.WithTimeout(ctx, stepRunTimeout)
	defer cancel()
	got, err := sshAs(ctx, j.agent.Environ(), sshconfig.ConfigPath(j.agentDir()), target)
	if err != nil {
		return fmt.Errorf("%w%s", err, j.ensureFailure())
	}
	if got != account {
		return fmt.Errorf("ssh %s ran as %s, want %s", target, canon.Quote([]byte(got)), account)
	}
	cert, err := readCertificate(certPath)
	if err != nil {
		return err
	}
	if err := signer(cert); err != nil {
		return fmt.Errorf("the certificate of %s: %w", target, err)
	}
	return j.host.requireAcceptedCertificate(ctx, account, cert)
}

func (j *agentJourney) ensureFailure() string {
	note, err := os.ReadFile(filepath.Join(j.agentDir(), localstate.EnsureFailedFile))
	if err != nil {
		return ""
	}
	return "; ensure left " + tail(note)
}

// adminKeys are the owner's admin keys, which the first step printed as the anchor. A line that is no key is an error, and so is
// an anchor with none, because "no admin key signed it" is true of any certificate then.
func (j *agentJourney) adminKeys() ([]ssh.PublicKey, error) {
	var keys []ssh.PublicKey
	for _, line := range j.anchor.Keys {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("an anchor key of the owner: %w", err)
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, errors.New("the owner's anchor has no admin key")
	}
	return keys, nil
}

func signedBy(cert *ssh.Certificate, keys ...ssh.PublicKey) bool {
	return slices.ContainsFunc(keys, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), cert.SignatureKey.Marshal()) })
}

func TestTheAgentsAccessIsWhatAddAgentTakes(t *testing.T) {
	_, pub, err := fixture.NewKeyFile()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, before string
		grants       int
	}{
		{"a file with a grant and no roles", "hosts: {web1: {}}\ngrants:\n  - {who: owner, as: deploy, on: \"*\"}\n", 1},
		{"a file with a role and a grant", "hosts: {web1: {}}\nroles:\n  deploy: {account: deploy}\ngrants:\n  - {who: owner, as: deploy, on: web1}\n", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			edited, err := withAgentAccess([]byte(c.before))
			if err != nil {
				t.Fatal(err)
			}
			added, err := policy.AddAgent(edited, agentName, strings.TrimSpace(string(fixture.Line(pub))), "")
			if err != nil {
				t.Fatalf("AddAgent of the edited file: %v\n%s", err, edited)
			}
			file, found := policy.Decode(added)
			if len(found) > 0 {
				t.Fatalf("the file does not read: %s\n%s", found[0].Message, added)
			}
			role, ok := file.Roles.Get(routineAccount)
			if !ok || role.Account != routineAccount {
				t.Errorf("role %s = %+v, %v, want the account %s", routineAccount, role, ok, routineAccount)
			}
			if got := file.Grants.Len(); got != c.grants+2 {
				t.Fatalf("the file has %d grants, want %d", got, c.grants+2)
			}
			routine, approval := file.Grants.At(c.grants), file.Grants.At(c.grants+1)
			if routine.Who != agentName || routine.As != routineAccount || routine.On != journeyHost || routine.TTL != 3600 || routine.Approval != "" {
				t.Errorf("the routine grant is %+v", routine)
			}
			if approval.Who != agentName || approval.As != approvedAccount || approval.On != journeyHost || approval.Approval != "required" || approval.Max != 1800 {
				t.Errorf("the approval grant is %+v", approval)
			}
		})
	}
}

func TestTheNarrowingTakesOutOnlyTheRoutineGrant(t *testing.T) {
	_, pub, err := fixture.NewKeyFile()
	if err != nil {
		t.Fatal(err)
	}
	edited, err := withAgentAccess([]byte("hosts: {web1: {}}\ngrants:\n  - {who: owner, as: deploy, on: \"*\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	added, err := policy.AddAgent(edited, agentName, strings.TrimSpace(string(fixture.Line(pub))), "")
	if err != nil {
		t.Fatal(err)
	}
	narrowed, err := withoutRoutineGrant(added)
	if err != nil {
		t.Fatalf("withoutRoutineGrant: %v\n%s", err, added)
	}
	file, found := policy.Decode(narrowed)
	if len(found) > 0 {
		t.Fatalf("the narrowed file does not read: %s\n%s", found[0].Message, narrowed)
	}
	if got := file.Grants.Len(); got != 2 {
		t.Fatalf("the narrowed file has %d grants, want the owner's and the approval grant\n%s", got, narrowed)
	}
	if owner := file.Grants.At(0); owner.Who != "owner" || owner.As != "deploy" {
		t.Errorf("the first grant is %+v, want the owner's", owner)
	}
	if approval := file.Grants.At(1); approval.Who != agentName || approval.As != approvedAccount || approval.Approval != "required" {
		t.Errorf("the grant after the owner's is %+v, want the agent's approval grant", approval)
	}
	if _, err := withoutRoutineGrant(narrowed); err == nil {
		t.Error("a second narrowing took out a grant that the file no longer has, and it has to be an error")
	}
}

func TestSSHAsTakesTheAccountFromStandardOutputAlone(t *testing.T) {
	for _, c := range []struct {
		name, script, want, wantErr string
		options                     []string
	}{
		{name: "a login that prints a renewal on standard error", script: "echo 'tlmaccess: certificate for build.web1 until 10:00' >&2\necho build", want: "build"},
		{name: "a login that is refused", script: "echo 'Permission denied (publickey).' >&2\nexit 255", wantErr: "Permission denied"},
		{name: "a login with options", script: `echo "$@"`, options: []string{"IdentitiesOnly=yes", "CertificateFile=/c"},
			want: "-F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o CertificateFile=/c build@web1 id -un"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\n"+c.script+"\n"), 0o700); err != nil { //nolint:gosec // G306: the fake ssh must be executable
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			got, err := sshAs(t.Context(), []string{"PATH=" + dir}, "/dev/null", "build@web1", c.options...)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("sshAs = %q, %v, want an error that holds %q", got, err, c.wantErr)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("sshAs = %q, %v, want %q", got, err, c.want)
			}
		})
	}
}

func TestTheOwnerAndTheAgentMustNotShareState(t *testing.T) {
	env := func(home, state, agentDir string) []string {
		return []string{"HOME=" + home, "TLMACCESS_STATE=" + state, "TLMACCESS_AGENT_DIR=" + agentDir}
	}
	owner := env("/home/o", "/home/o/state", "/home/o/agent")
	for _, c := range []struct {
		name  string
		agent []string
		want  string
	}{
		{"2 machines", env("/home/a", "/home/a/state", "/home/a/agent"), ""},
		{"1 home", env("/home/o", "/home/a/state", "/home/a/agent"), "HOME=/home/o"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := distinctState(owner, c.agent)
			switch {
			case c.want == "" && err != nil:
				t.Errorf("distinctState = %v, want nil", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Errorf("distinctState = %v, want an error that holds %q", err, c.want)
			}
		})
	}
}

func TestRelayServesFollowsTheLastLineAboutTheRelay(t *testing.T) {
	for _, c := range []struct {
		name, log string
		want      bool
	}{
		{"no line about the relay", "starting\n", false},
		{"the CA serves", "starting\nthe CA serves\n", true},
		{"the relay waits after it served", "the CA serves\nthe relay waits for the coordinator\n", false},
		{"the relay works again after it waited", "the relay waits\nthe relay works again\nother line\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := relayServes([]byte(c.log)); got != c.want {
				t.Errorf("relayServes = %v, want %v", got, c.want)
			}
		})
	}
}

func TestValidForReadsTheEndOfACertificate(t *testing.T) {
	now := uint64(time.Now().Unix()) //nolint:gosec // G115: the clock is after 1970
	for _, c := range []struct {
		name        string
		validBefore uint64
		wantEnough  bool
	}{
		{"ends in an hour", now + 3600, true},
		{"ends in 1 minute", now + 60, false},
		{"has no end", ssh.CertTimeInfinity, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := validFor(&ssh.Certificate{ValidBefore: c.validBefore}) >= minValidity; got != c.wantEnough {
				t.Errorf("validFor(ValidBefore %d) >= %s is %v, want %v", c.validBefore, minValidity, got, c.wantEnough)
			}
		})
	}
}
