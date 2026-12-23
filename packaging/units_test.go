package packaging

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

const (
	apply     = "tlmaccess-apply.service"
	path      = "tlmaccess-apply.path"
	timer     = "tlmaccess-apply.timer"
	syncd     = "tlmaccess-syncd.service"
	routineCA = "tlmaccess-ca.service"

	absent = "(absent)"
)

// applyReadOnly is the parts of /etc that load code or configure auth, which apply's write access to /etc must leave
// out.
const applyReadOnly = "-/etc/pam.d -/etc/security -/etc/systemd -/etc/cron.d -/etc/cron.daily -/etc/cron.hourly -/etc/cron.weekly " +
	"-/etc/cron.monthly -/etc/crontab -/etc/ld.so.preload -/etc/ld.so.conf -/etc/ld.so.conf.d -/etc/profile -/etc/profile.d " +
	"-/etc/environment -/etc/sudoers -/etc/ssh/sshd_config -/etc/init.d -/etc/udev -/etc/apt -/etc/modprobe.d -/etc/modules-load.d " +
	"-/etc/sysctl.d -/etc/sudo.conf -/etc/logrotate.d -/etc/logrotate.conf -/etc/update-motd.d -/etc/ld.so.cache " +
	"-/etc/nsswitch.conf -/etc/polkit-1/rules.d -/etc/rc.local -/etc/default -/etc/bash.bashrc"

func TestUnitsCarryEveryDirectiveTheHostDesignNames(t *testing.T) {
	rows := []struct{ unit, section, key, want string }{
		{syncd, "Service", "Type", "exec"},
		{syncd, "Service", "Restart", "always"},
		{syncd, "Service", "RestartSec", "5"},
		{syncd, "Service", "RestartPreventExitStatus", "64"},
		{syncd, "Service", "SuccessExitStatus", "64"},
		{syncd, "Service", "Environment", "GOMEMLIMIT=24MiB GOMAXPROCS=2"},
		{syncd, "Service", "ProtectSystem", "strict"},
		{syncd, "Service", "ProtectHome", "yes"},
		{syncd, "Service", "PrivateTmp", "yes"},
		{syncd, "Service", "PrivateDevices", "yes"},
		{syncd, "Service", "NoNewPrivileges", "yes"},
		{syncd, "Service", "CapabilityBoundingSet", ""},
		{syncd, "Service", "SystemCallFilter", "@system-service\n~capset"},
		{syncd, "Service", "RestrictAddressFamilies", "AF_INET AF_INET6 AF_UNIX"},
		{syncd, "Service", "MemoryMax", "64M"},
		{syncd, "Service", "ProtectKernelTunables", "yes"},
		{syncd, "Service", "ProtectKernelModules", "yes"},
		{syncd, "Service", "ProtectKernelLogs", "yes"},
		{syncd, "Service", "ProtectControlGroups", "yes"},
		{syncd, "Service", "RestrictNamespaces", "yes"},
		{syncd, "Service", "LockPersonality", "yes"},
		{syncd, "Service", "MemoryDenyWriteExecute", "yes"},
		{syncd, "Service", "RestrictSUIDSGID", "yes"},
		{syncd, "Service", "ProtectProc", "invisible"},
		{syncd, "Install", "WantedBy", "multi-user.target"},

		{apply, "Service", "Type", "oneshot"},
		{apply, "Service", "TimeoutStartSec", "40min"},
		{apply, "Service", "IPAddressDeny", "any"},
		{apply, "Service", "RestrictAddressFamilies", "AF_UNIX"},
		{apply, "Service", "MemoryMax", "256M"},
		{apply, "Service", "Environment", "GOMEMLIMIT=80MiB"},
		{apply, "Service", "ProtectSystem", "strict"},
		{apply, "Service", "ProtectHome", "no"},
		{apply, "Service", "NoNewPrivileges", "yes"},
		{apply, "Service", "PrivateTmp", "yes"},
		{apply, "Service", "ReadOnlyPaths", applyReadOnly},
		{apply, "Service", "RuntimeDirectoryMode", "0755"},
		{apply, "Service", "RuntimeDirectoryPreserve", "yes"},
		{apply, "Unit", "ConditionPathExists", absent},
		{apply, "Install", "WantedBy", absent},

		{path, "Path", "TriggerLimitIntervalSec", "10s"},
		{path, "Path", "TriggerLimitBurst", "40"},
		{path, "Install", "WantedBy", "paths.target"},
		{timer, "Timer", "OnActiveSec", "1min"},
		{timer, "Timer", "OnBootSec", "1min"},
		{timer, "Timer", "OnUnitActiveSec", "60s"},
		{timer, "Timer", "AccuracySec", "1s"},
		{timer, "Install", "WantedBy", "timers.target"},
	}
	for _, r := range rows {
		units, err := ReadUnit(r.unit)
		if err != nil {
			t.Fatal(err)
		}
		// Every line of the key is read, since a list key may repeat and a line past the first can widen it.
		got := absent
		if lines := Values(units, r.section, r.key); len(lines) > 0 {
			got = strings.Join(lines, "\n")
		}
		if got != r.want {
			t.Errorf("%s [%s] %s = %q, want %q", r.unit, r.section, r.key, got, r.want)
		}
	}

	// Sync's keys are a closed set, so that a key which runs a command as root, keeps it from running as its own user
	// or makes it a different user cannot be added without this row failing.
	syncServiceKeys := slices.Sorted(slices.Values([]string{
		"Type", "ExecStart", "Restart", "RestartSec", "RestartPreventExitStatus", "SuccessExitStatus", "User", "Group", "Environment", "ProtectSystem", "ProtectHome", "PrivateTmp",
		"PrivateDevices", "NoNewPrivileges", "CapabilityBoundingSet", "SystemCallFilter", "SystemCallFilter", "RestrictAddressFamilies", "MemoryMax",
		"ReadWritePaths", "InaccessiblePaths", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
		"ProtectControlGroups", "RestrictNamespaces", "LockPersonality", "MemoryDenyWriteExecute", "RestrictSUIDSGID", "ProtectProc",
	}))
	units, err := ReadUnit(syncd)
	if err != nil {
		t.Fatal(err)
	}
	var syncKeys []string
	for _, d := range units {
		if d.Section == "Service" {
			syncKeys = append(syncKeys, d.Key)
		}
	}
	slices.Sort(syncKeys)
	if !slices.Equal(syncKeys, syncServiceKeys) {
		t.Errorf("%s [Service] holds %v, want exactly %v", syncd, syncKeys, syncServiceKeys)
	}

	all, err := fs.ReadDir(Units(), ".")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range all {
		names = append(names, e.Name())
	}
	if want := slices.Sorted(slices.Values([]string{apply, path, timer, syncd, routineCA})); !slices.Equal(names, want) {
		t.Errorf("systemd/ holds %v, want exactly %v", names, want)
	}
}

func TestParseUnitRefusesALineThatHidesOrOverridesADirective(t *testing.T) {
	for _, tc := range []struct {
		name, unit string
		want       error
	}{
		{"a trailing backslash", "[Service]\n# a comment that continues \\\nProtectSystem=strict\n", errContinuation},
		{"a key before any section", "Type=oneshot\n[Service]\n", errNoSection},
		{"a repeated key", "[Service]\nIPAddressDeny=any\nIPAddressDeny=\n", errRepeatedKey},
		{"a list key reset by an empty value", "[Service]\nSystemCallFilter=@system-service\nSystemCallFilter=\n", errListReset},
		{"a line that is none of the forms", "[Service]\nNoNewPrivileges\n", errSyntax},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseUnit([]byte(tc.unit)); !errors.Is(err, tc.want) {
				t.Errorf("ParseUnit error = %v, want %v", err, tc.want)
			}
		})
	}
}
