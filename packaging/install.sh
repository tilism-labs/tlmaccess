#!/bin/sh
# install.sh installs the Tilism Access host service from the release directory that it sits in:
# tlmaccess-apply (root, no network), tlmaccess-syncd (its own account), the sync account, the spool, and what starts
# them. Under systemd that is the 4 units of apply and sync, which `tlmaccess-apply install-units` writes from the binary
# with the routine CA's unit, which it does not enable. Under sysvinit on Debian it is cron's file, which runs apply every
# minute, and sync's init script. It also places tlmaccess-ca, the routine CA, which apply runs only while the server's
# applied document names its key pair. It needs root, takes no arguments, changes no sshd configuration and does not enrol.
# A second run changes nothing that is already as it should be.
#
# Its own check is for damage in transit and no more: release.pub sits in the same directory as SHA256SUMS, so a forged
# release carries a key that vouches for it. The checks that can tell a forged release from a good one sit outside the
# release and run before anything of it does. A first install is verified by the owner's device under the key of its
# tlmaccess (`tlmaccess host add`), or by the pinned installer (packaging/installer.sh) under the key that it carries, and an
# upgrade's starter runs `tlmaccess-apply verify-release DIR` of the installed binary, whose key was pinned at its build.
# That is why this script never runs verify-release, and why it has no switch that skips a check (the test
# TestInstallScriptVerifiesInTheReleaseNamespace ties NAMESPACE to Go's).
#
# The order, where each step runs only after the one before it has succeeded:
#   1. the checks of this host and of the release, the files staged and hashed, and every file, directory and destination
#      that the later steps write checked to be there, and not to be a link or a wrong type, so that a refusal leaves no
#      account and no layout
#   2. the sync account
#   3. what is installed stopped, so that nothing runs while a README is replaced or the lock is wanted: under systemd
#      the units, and under sysvinit cron's file (paused, and a run that has started waited for) and sync
#   4. the directories
#   5. the READMEs and state/readme-inode
#   6. the 3 binaries renamed into place
#   7. apply armed and run once: `tlmaccess-apply install-units` under systemd, and under sysvinit sync's init script and
#      `tlmaccess-apply run`
#   8. sync enabled and restarted
#   9. sync checked to stay up, and under sysvinit cron's file put back and in place, which is what runs apply from then on
# Step 4 comes before step 8 because sync's unit has InaccessiblePaths=-/etc/tlmaccess, and systemd skips a missing path
# for the life of the process, so a sync that started first would see /etc/tlmaccess for good.
set -eu

# This runs as root, and the caller's environment is not ours to trust: LD_PRELOAD or SYSTEMD_* would reach useradd,
# systemctl and mv. So the script starts itself once more under env -i, with a fixed PATH, the locale and a marker, and
# nothing else. A caller that sets the marker has chosen to skip that, and only that: the locale and the unset below run
# every time. The shell and env that make the switch start before it, which no script can avoid. The row "the caller's
# environment does not reach what install.sh runs" of e2e/install checks what a child of the script gets.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if [ "${TLMACCESS_ENV_CLEAN-}" != 1 ]; then
	exec env -i PATH="$PATH" LC_ALL=C TLMACCESS_ENV_CLEAN=1 /bin/sh -- "$0" "$@"
fi
unset TLMACCESS_ENV_CLEAN ENV BASH_ENV CDPATH IFS TMPDIR
export LC_ALL=C
umask 022

NAMESPACE=tlmaccess-release
ACCOUNT=tlmaccess
ETC=/etc/tlmaccess
BASE=/var/lib/tlmaccess
# SBIN is packaging.LinuxSbin, which a unit test holds the scripts and the ExecStart lines to
# (TestScriptsInstallWhereTheUnitsRun).
SBIN=/usr/sbin
# The directories that apply looks for a program in, in its order (runner.LinuxToolDirs, which
# TestInstallScriptLooksForToolsWhereApplyDoes holds this to).
TOOL_DIRS="/usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin"
APPLY_DEST=$SBIN/tlmaccess-apply
SYNC_DEST=$SBIN/tlmaccess-syncd
# The routine CA's binary is placed and nothing more here. Apply makes the CA's account and key pair when the server enrols
# (`tlmaccess-ca --keygen`), and starts the CA's unit while the applied document names that pair (`tlmaccess-ca --start`).
CA_DEST=$SBIN/tlmaccess-ca
# Sysvinit's 2 files, which the release lists under the names of packaging/linux and packaging/cron
# (TestScriptsNameTheFilesOfASysvinitHostAlike).
INIT_RELEASE=tlmaccess-syncd.sysvinit
INIT_DEST=/etc/init.d/tlmaccess-syncd
CRON_RELEASE=tlmaccess.cron
CRON_DEST=/etc/cron.d/tlmaccess
# CRON_PAUSED is where an installed cron file waits while apply must not start: cron skips a name with a dot.
CRON_PAUSED=/etc/cron.d/.tlmaccess.paused

# The longest a first run of apply may take on sysvinit, in seconds: cmd.RunTimeout, the limit that the apply unit has
# (TestSysvinitInstallBoundsItsFirstRunByTheUnitsTimeout).
RUN_TIMEOUT=2400
# How long sysvinit_stop_units waits for a run of apply that cron started, in seconds. A run is bounded by RUN_TIMEOUT, and
# an install that finds one still going stops and says so, so that it is run again when the host is quiet.
RUN_WAIT=30
# The largest each file that this script reads may be. SHA256SUMS, its signature and release.pub have the caps of
# internal/release; a binary has release.MaxFile.
MAX_SCRIPT=1048576
MAX_SUMS=65536
MAX_SIG=8192
MAX_PUB=8192
MAX_BINARY=268435456

README_ETC="written by tlmaccess-apply: this server's Tilism Access configuration and owner-signed trust anchor; read by tlmaccess-apply. Change access with Tilism Access on an owner device, not here."
README_INBOX="written by tlmaccess-syncd: fetched bytes, unverified until tlmaccess-apply checks them"
README_OUTBOX="written by tlmaccess-apply: reports it signed; read by tlmaccess-syncd"

# INIT is the init that check_host finds, systemd or sysvinit, and names the functions that differ between them.
INIT=
STAGE=
STOPPED=
# REASON is what die said, which cleanup says again as the last line on stderr.
REASON=
# The sync account's ids, which ensure_account sets. The preflight runs before it, and layout gives it these empty.
SYNC_UID=
SYNC_GID=

say() { printf 'install.sh: %s\n' "$*"; }
die() {
	REASON=$*
	printf 'install.sh: %s\n' "$*" >&2
	exit 1
}

# cleanup removes the staging directory and, when a step after sync was stopped has failed, starts what was stopped again.
# That start can write its own error to stderr, and `tlmaccess host add` quotes the last line of stderr, so the reason comes last.
cleanup() {
	status=$?
	trap - EXIT
	if [ -n "$STAGE" ]; then
		rm -rf -- "$STAGE"
	fi
	if [ -n "$STOPPED" ] && [ "$status" -ne 0 ]; then
		say "failed, so starting what was stopped"
		"${INIT}_start_units"
		[ -z "$REASON" ] || printf 'install.sh: %s\n' "$REASON" >&2
	fi
	exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# field N ENTRY prints the Nth colon-separated field of a passwd or group entry.
field() { printf '%s\n' "$2" | cut -d: -f"$1"; }

# root_alone PATH succeeds when PATH is not a link, is owned by root, and cannot be written by its group or others. This is
# the rule of verify-release's rootAlone (internal/host/cmd/release.go).
root_alone() {
	[ ! -L "$1" ] || return 1
	_stat=$(stat -c '%u %a' -- "$1") || return 1
	case $_stat in
	"0 "*) ;;
	*) return 1 ;;
	esac
	# The last 2 digits of the mode are the group's and the other's, and write is 2, 3, 6 or 7.
	case ${_stat#0 } in
	*[2367][0-7] | *[0-7][2367]) return 1 ;;
	esac
}

# trusted_file PATH MAX refuses a PATH that is not a regular file that root_alone accepts, or is over MAX bytes.
trusted_file() {
	[ -f "$1" ] && [ ! -L "$1" ] || die "$1 is missing, or is not a regular file"
	root_alone "$1" || die "$1 is not owned by root, or its group or others can write it"
	[ "$(stat -c %s -- "$1")" -le "$2" ] || die "$1 is over $2 bytes"
}

# check_install_dir refuses an install directory that is missing or is a link, and one that root_alone refuses, or any
# directory above it that root_alone refuses: whoever can write one of them can replace the binaries that the units run as
# root. It is the rule that rootowned.Problem applies to every program that the runner starts. It runs before the staging
# directory is made, which is made in the install directory. Debian makes /usr/local/sbin root:staff 2775, which is why
# the binaries go in /usr/sbin; the row "an install path that others can write is refused" of
# e2e/install makes a parent group-writable.
check_install_dir() {
	[ -d "$SBIN" ] && [ ! -L "$SBIN" ] || die "$SBIN is missing, or is a link"
	_dir=$SBIN
	while :; do
		root_alone "$_dir" || die "$_dir is not owned by root, or its group or others can write it, so they could replace the binaries that the units run as root. Run chown root:root $_dir && chmod go-w $_dir, then run this again"
		[ "$_dir" != / ] || break
		_dir=$(dirname -- "$_dir")
	done
}

# in_tool_dirs NAME succeeds when an executable regular file NAME is in a directory of TOOL_DIRS, which is where apply looks
# for a program and takes the first usable copy. PATH is not that list: it has no /usr/local, so a root-owned
# /usr/local/sbin/rc-service would class the host as OpenRC for apply and not for this script. It does not judge who owns the
# file, as apply's resolver does (runner.resolve, rootowned), so a copy that apply would skip as unsafe still counts here.
# For rc-service that fails closed: this script refuses a host that apply would not take for OpenRC. For service it accepts a
# copy that apply, which checks the owner, then refuses.
in_tool_dirs() {
	for _dir in $TOOL_DIRS; do
		if [ -f "$_dir/$1" ] && [ -x "$_dir/$1" ]; then
			return 0
		fi
	done
	return 1
}

# detect_init sets INIT to systemd when it runs, and to sysvinit when PID 1 is a /sbin/init that is not systemd: the running
# init is what starts sync at boot, so a sysvinit that is installed and not running does not count. It is the third
# decider of the init, beside Facts.Systemd (install-units, which sysvinit never reaches) and the platform's initSystem
# (linux.go:121-143), which apply uses to reload sshd, and it refuses every host that initSystem would class otherwise:
# one with rc-service is OpenRC to it (Alpine, which comes with tilism/access#358), and one with no `service` or no
# /etc/init.d/ssh has no init to reload sshd with.
detect_init() {
	if [ -d /run/systemd/system ]; then
		INIT=systemd
		return 0
	fi
	_init=$(readlink -f /sbin/init 2>/dev/null) || _init=
	if [ -z "$_init" ] || [ "$(readlink -f /proc/1/exe 2>/dev/null)" != "$_init" ]; then
		die "this server runs no init that this script installs under: systemd is not running, and PID 1 is not the sysvinit of /sbin/init. OpenRC comes with tilism/access#358"
	fi
	[ "${_init##*/}" != systemd ] || die "PID 1 is systemd, but /run/systemd/system is missing, so this script cannot tell what it manages"
	if in_tool_dirs rc-service; then
		die "rc-service is installed, so apply takes this server for OpenRC, which comes with tilism/access#358"
	fi
	in_tool_dirs service || die "service is not installed, and apply reloads sshd with it under sysvinit"
	[ -e /etc/init.d/ssh ] || die "/etc/init.d/ssh is missing, and apply reloads sshd with service ssh reload under sysvinit"
	INIT=sysvinit
}

# check_host refuses a host that this script does not install on, naming what is missing.
check_host() {
	[ "$#" -eq 0 ] || die "it takes no arguments: it installs the release directory that it sits in"
	[ "$(id -u)" -eq 0 ] || die "run it as root"
	case $(uname -s) in
	Linux) ;;
	FreeBSD) die "FreeBSD is not installed by this script yet" ;;
	*) die "it installs on Linux only" ;;
	esac
	for _tool in awk cat chmod chown cmp cut dirname env getent head id install mkdir mktemp mv readlink rm sha256sum sleep ssh-keygen stat timeout tr; do
		command -v "$_tool" >/dev/null 2>&1 || die "$_tool is not installed, and this script needs it"
	done
	detect_init
	case $INIT in
	systemd) _tools=systemctl ;;
	sysvinit) _tools="start-stop-daemon update-rc.d pidof" ;;
	esac
	for _tool in $_tools; do
		command -v "$_tool" >/dev/null 2>&1 || die "$_tool is not installed, and this script needs it under $INIT"
	done
	if [ "$INIT" = sysvinit ]; then
		# The cron line pipes into /usr/bin/logger, and apply never runs where cron is not installed.
		[ -d /etc/cron.d ] || die "cron is not installed: /etc/cron.d is missing, and cron is what runs apply here"
		[ -d /etc/init.d ] || die "/etc/init.d is missing, and sync's init script goes there"
		[ -x /usr/bin/logger ] || die "/usr/bin/logger is missing, and the cron line and the init script send the logs through it"
		# Off systemd, logger drops what it cannot send without an error, so a host with no syslog would log nowhere.
		[ -S /dev/log ] || die "no syslog is running: /dev/log is missing, and the cron line and the init script log there. Install and start a syslog daemon, and run this again"
	fi
	check_install_dir
	case $(uname -m) in
	x86_64) ARCH=amd64 ;;
	aarch64) ARCH=arm64 ;;
	*) die "this release has no build for $(uname -m)" ;;
	esac
}

# check_release trusts nothing in the release until every file that it reads, and the directory, is root's alone, and
# SHA256SUMS is signed by a key of release.pub. It copies those files into the staging directory first and checks the
# copies, so that the bytes checked are the bytes read.
check_release() {
	HERE=$(cd -P -- "$(dirname -- "$0")" && pwd -P)
	[ -d "$HERE" ] || die "$HERE is not a directory"
	root_alone "$HERE" || die "$HERE is not owned by root, or its group or others can write it"
	trusted_file "$0" "$MAX_SCRIPT"
	trusted_file "$HERE/release.pub" "$MAX_PUB"
	trusted_file "$HERE/SHA256SUMS" "$MAX_SUMS"
	trusted_file "$HERE/SHA256SUMS.sig" "$MAX_SIG"

	STAGE=$(mktemp -d "$SBIN/.tlmaccess-install.XXXXXX")
	for _name in release.pub SHA256SUMS SHA256SUMS.sig; do
		install -m 0600 -o root -g root -- "$HERE/$_name" "$STAGE/$_name"
	done

	_keys=0
	while read -r _type _blob _comment || [ -n "$_type" ]; do
		case $_type in
		'' | '#'*) continue ;;
		ssh-* | sk-ssh-* | ecdsa-sha2-*) ;;
		*) die "release.pub has a line that is not a key: it starts with $(printf '%s' "$_type" | tr -cd '[:print:]' | cut -c1-40)" ;;
		esac
		case $_blob in
		'' | *[!A-Za-z0-9+/=]*) die "release.pub has a $_type key with no valid key text" ;;
		esac
		printf '%s namespaces="%s" %s %s\n' "$NAMESPACE" "$NAMESPACE" "$_type" "$_blob" >>"$STAGE/signers"
		_keys=$((_keys + 1))
	done <"$STAGE/release.pub"
	[ "$_keys" -ge 1 ] || die "release.pub holds no key"

	if ! _why=$(timeout 60 ssh-keygen -Y verify -f "$STAGE/signers" -I "$NAMESPACE" -n "$NAMESPACE" -s "$STAGE/SHA256SUMS.sig" <"$STAGE/SHA256SUMS" 2>&1); then
		die "SHA256SUMS.sig is not a signature of SHA256SUMS in the namespace $NAMESPACE by a key of release.pub (ssh-keygen says: $(printf '%s' "$_why" | head -n 1 | tr -cd '[:print:]' | cut -c1-120))"
	fi
	say "SHA256SUMS is signed by a key of release.pub, which catches damage in transit only"
}

# stage_signed NAME MODE MAX copies HERE/NAME to the staging directory with that mode and refuses it unless the copy has the
# SHA-256 that SHA256SUMS lists for NAME, and is no more than MAX bytes. The hash is of the copy, which is the file that
# place renames into position, and place gives the file in position the staged copy's mode.
stage_signed() {
	trusted_file "$HERE/$1" "$3"
	_want=$(awk -v name="$1" '$2 == name { print $1 }' "$STAGE/SHA256SUMS")
	case $_want in
	'' | *[!0-9a-f]*) die "SHA256SUMS does not list $1 exactly once with a SHA-256" ;;
	esac
	# A name that the list repeats makes _want 2 hashes long.
	[ "${#_want}" -eq 64 ] || die "SHA256SUMS does not list $1 exactly once with a SHA-256"
	install -m "$2" -o root -g root -- "$HERE/$1" "$STAGE/$1"
	_got=$(sha256sum -- "$STAGE/$1" | cut -d' ' -f1)
	[ "$_got" = "$_want" ] || die "$1 is not the file that SHA256SUMS lists: its SHA-256 is $_got, and the list has $_want"
	say "staged $1"
}

# account_problem prints why the existing account is not the one that this script would make, and nothing when it is. It
# is the rule of the design: a system uid, its own group with no other members and no supplementary group, no
# login shell and no home.
account_problem() {
	_entry=$(getent passwd "$ACCOUNT") || {
		echo "the account is not there"
		return 0
	}
	_uid=$(field 3 "$_entry")
	_gid=$(field 4 "$_entry")
	case $_uid$_gid in
	'' | *[!0-9]*)
		echo "its uid or gid is not a number"
		return 0
		;;
	esac
	if [ "$_uid" -lt 1 ] || [ "$_uid" -ge 1000 ]; then
		echo "its uid is $_uid, and a system account's is from 1 to 999"
		return 0
	fi
	_group=$(getent group "$_gid") || {
		echo "its group $_gid is not there"
		return 0
	}
	# The group's member list holds supplementary members only, so an account that has the group as its primary one, or
	# shares the uid, is found in the passwd entries. A list that cannot be read is refused, since it proves nothing.
	_all=$(getent passwd) || {
		echo "the passwd entries cannot be listed"
		return 0
	}
	_sharers=$(printf '%s\n' "$_all" | awk -F: -v me="$ACCOUNT" -v uid="$_uid" -v gid="$_gid" '$1 != me && ($3 == uid || $4 == gid) { print $1 }' | head -n 5 | tr '\n' ' ' | tr -cd '[:print:]' | cut -c1-100)
	if [ "$(field 1 "$_group")" != "$ACCOUNT" ]; then
		echo "its primary group is $(field 1 "$_group"), and it must be $ACCOUNT"
	elif [ "$(id -G -- "$ACCOUNT")" != "$_gid" ]; then
		echo "it is also in the groups $(id -Gn -- "$ACCOUNT"), and it must be in its own only"
	elif [ -n "$(field 4 "$_group")" ]; then
		echo "its group $ACCOUNT lists other members: $(field 4 "$_group")"
	elif [ -n "$_sharers" ]; then
		echo "other accounts share its uid or have its group as their primary one: $_sharers"
	elif [ "$(field 7 "$_entry")" != /usr/sbin/nologin ] && [ "$(field 7 "$_entry")" != /sbin/nologin ]; then
		echo "its shell is $(field 7 "$_entry"), and it must be nologin"
	elif [ "$(field 6 "$_entry")" != /nonexistent ]; then
		echo "its home is $(field 6 "$_entry"), and it must be /nonexistent"
	fi
}

# ensure_account makes the account when it is missing, and refuses one that account_problem faults. It never modifies an
# account that exists. An account that this run made and then refused is removed again, so that
# the refusal is the last change: it is the one refusal that comes after a change, and the account that stayed would be
# refused by every later run.
ensure_account() {
	_made=
	if ! getent passwd "$ACCOUNT" >/dev/null; then
		command -v useradd >/dev/null 2>&1 || die "useradd is not installed, and the account $ACCOUNT is missing"
		say "making the account $ACCOUNT"
		useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "Tilism Access sync (no login)" "$ACCOUNT"
		_made=1
	fi
	_problem=$(account_problem)
	if [ -n "$_problem" ]; then
		_next="It never changes an account that exists. Remove the account with userdel $ACCOUNT, or make it so, and run this again"
		if [ -n "$_made" ]; then
			say "removing the account $ACCOUNT, which this run made and refuses"
			userdel "$ACCOUNT" || say "could not remove the account $ACCOUNT; remove it with userdel $ACCOUNT"
			# userdel keeps a group that another account has as its primary one, and that group goes when it is free.
			if getent group "$ACCOUNT" >/dev/null; then
				groupdel "$ACCOUNT" || say "could not remove the group $ACCOUNT; remove it with groupdel $ACCOUNT"
			fi
			_next="This run made it and removed it again. Fix what made it so (useradd's defaults, and the accounts that share its ids), and run this again"
		fi
		die "the account $ACCOUNT is not a system account that this script would make: $_problem. $_next"
	fi
	SYNC_UID=$(id -u -- "$ACCOUNT")
	SYNC_GID=$(id -g -- "$ACCOUNT")
}

# systemd_stop_units stops the units that are installed, apply's triggers first, so that nothing starts apply again.
systemd_stop_units() {
	for _unit in tlmaccess-apply.path tlmaccess-apply.timer tlmaccess-syncd.service tlmaccess-apply.service; do
		if systemctl cat "$_unit" >/dev/null 2>&1; then
			say "stopping $_unit"
			STOPPED=1
			systemctl stop "$_unit"
		fi
	done
}

systemd_start_units() {
	systemctl start tlmaccess-syncd.service tlmaccess-apply.path tlmaccess-apply.timer || say "could not start them; see systemctl status tlmaccess-apply.timer"
}

# sysvinit_stop_units stops what an install must not race with, as systemd_stop_units does. Cron's file waits under a name that
# cron skips, so that no run of apply starts, and a run that has started is waited for, so that none holds the state lock
# or removes a README while one is replaced. Then sync is stopped, when its init script is installed.
sysvinit_stop_units() {
	if [ -f "$CRON_DEST" ]; then
		say "pausing $CRON_DEST"
		STOPPED=1
		mv -f -- "$CRON_DEST" "$CRON_PAUSED"
	fi
	_waited=0
	while pidof tlmaccess-apply >/dev/null 2>&1; do
		[ "$_waited" -lt "$RUN_WAIT" ] || die "tlmaccess-apply is still running after $RUN_WAIT seconds, so the install stops before it changes more. Run this again when the run has ended"
		sleep 1
		_waited=$((_waited + 1))
	done
	if [ -x "$INIT_DEST" ]; then
		say "stopping tlmaccess-syncd"
		STOPPED=1
		"$INIT_DEST" stop
	fi
}

# sysvinit_start_units puts cron's file back and starts sync, after a step that followed sysvinit_stop_units has failed.
sysvinit_start_units() {
	if [ -f "$CRON_PAUSED" ]; then
		mv -f -- "$CRON_PAUSED" "$CRON_DEST" || say "could not put $CRON_DEST back; it waits as $CRON_PAUSED"
	fi
	if [ -x "$INIT_DEST" ]; then
		"$INIT_DEST" start || say "could not start sync; see $INIT_DEST status"
	fi
}

# check_dir PATH refuses a link, because chown and chmod would follow it, and an existing PATH that is not a directory. Its
# other arguments are ignored, so that it can stand in for ensure_dir in layout.
check_dir() {
	[ ! -L "$1" ] || die "$1 is a link, and this script does not follow links"
	[ ! -e "$1" ] || [ -d "$1" ] || die "$1 exists and is not a directory"
}

# check_dest PATH refuses a link or a directory where a file goes, because place replaces only a file.
check_dest() {
	if [ -L "$1" ] || [ -d "$1" ]; then
		die "$1 is a link or a directory, and this script replaces only a file"
	fi
}

# check_place NAME DEST refuses a NAME that was not staged, and a DEST that place cannot replace. The preflight asks it for
# every file before the first change, and place asks it again when it acts.
check_place() {
	[ -f "$STAGE/$1" ] || die "$1 was not staged, so there is nothing to install as $2"
	check_dest "$2"
}

# layout CMD calls CMD with the path, owner uid, owner gid and mode of each directory of the spool. The
# preflight calls it with check_dir before the account exists, so SYNC_UID and SYNC_GID are empty then, and ensure_dir
# calls it after.
layout() {
	"$1" "$ETC" 0 0 755
	"$1" "$BASE" 0 0 755
	"$1" "$BASE/state" 0 0 700
	"$1" "$BASE/etc" 0 0 755
	"$1" "$BASE/outbox" 0 "$SYNC_GID" 750
	"$1" "$BASE/inbox" 0 "$SYNC_GID" 1730
	"$1" "$BASE/sync" "$SYNC_UID" "$SYNC_GID" 700
}

# preflight runs every check that would refuse a path before the first change, so that a refused install leaves no account and
# no layout. ensure_dir and place check again at the moment that they act.
preflight() {
	layout check_dir
	check_place "tlmaccess-apply-linux-$ARCH" "$APPLY_DEST"
	check_place "tlmaccess-syncd-linux-$ARCH" "$SYNC_DEST"
	check_place "tlmaccess-ca-linux-$ARCH" "$CA_DEST"
	if [ "$INIT" = sysvinit ]; then
		check_place "$INIT_RELEASE" "$INIT_DEST"
		check_place "$CRON_RELEASE" "$CRON_DEST"
	fi
}

# ensure_dir PATH UID GID MODE makes PATH a directory with that owner and mode: a missing one is made, and an existing one is given
# its owner and mode.
ensure_dir() {
	check_dir "$1"
	if [ ! -e "$1" ]; then
		mkdir -m 0700 -- "$1"
	fi
	chown "$2:$3" -- "$1"
	chmod "$4" -- "$1"
	[ "$(stat -c '%u:%g:%a' -- "$1")" = "$2:$3:$4" ] || die "$1 is not owned by $2:$3 with mode $4 after chown and chmod"
}

# file_current PATH MODE TEXT succeeds when PATH is a regular file of root's with 1 link, that mode and exactly TEXT and a newline.
file_current() {
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	[ "$(stat -c '%u %h %a %s' -- "$1")" = "0 1 $2 $((${#3} + 1))" ] || return 1
	[ "$(cat -- "$1")" = "$3" ]
}

# ensure_file PATH MODE TEXT keeps PATH when file_current accepts it, and otherwise removes whatever is there (sync can
# leave a directory in a README's place) and makes it again. The file is made under noclobber, so that a link left since the
# removal is never followed.
ensure_file() {
	if file_current "$1" "$2" "$3"; then
		return 0
	fi
	rm -rf -- "$1"
	(
		umask 077
		set -C
		printf '%s\n' "$3" >"$1"
	)
	chmod "$2" -- "$1"
	say "wrote $1"
}

# ensure_readmes writes the 3 READMEs and state/readme-inode, which holds "DEV INO" of the inbox README (the format of
# spool.go's readmeInode). The inbox README is kept only when it is the file that the record names, because apply removes
# every other entry of the inbox.
ensure_readmes() {
	_inbox=$BASE/inbox/README
	_record=$BASE/state/readme-inode
	ensure_file "$ETC/README" 644 "$README_ETC"
	ensure_file "$BASE/outbox/README" 644 "$README_OUTBOX"
	if [ -e "$_inbox" ] || [ -L "$_inbox" ]; then
		[ "$(stat -c '%d %i' -- "$_inbox")" = "$(head -c 64 -- "$_record" 2>/dev/null || true)" ] || rm -rf -- "$_inbox"
	fi
	ensure_file "$_inbox" 644 "$README_INBOX"
	ensure_file "$_record" 600 "$(stat -c '%d %i' -- "$_inbox")"
}

# place NAME DEST renames the staged NAME to DEST, and leaves a DEST that holds the same bytes alone, so that its inode stays.
# DEST then has the staged copy's mode. The staging directory is in SBIN, so a DEST on another file system (/etc, when /usr is
# its own) is copied by mv and not renamed, which for the 2 small files that go there leaves a moment in which cron or init
# could read half of one: cron skips a line that it cannot parse, and the next minute reads the whole file.
place() {
	_dest=$2
	check_place "$1" "$_dest"
	_mode=$(stat -c %a -- "$STAGE/$1")
	if [ -f "$_dest" ] && cmp -s -- "$STAGE/$1" "$_dest"; then
		chown 0:0 -- "$_dest"
		chmod "$_mode" -- "$_dest"
		say "$_dest is current"
	else
		mv -f -- "$STAGE/$1" "$_dest"
		say "installed $_dest"
	fi
}

# no_coordinator is whether enrol put etc/no-coordinator in the spool, for an owner who runs with no coordinator. Sync has
# nothing to fetch there and stops once it has made its key, so an upgrade leaves it stopped and says so.
no_coordinator() {
	[ -f "$BASE/etc/no-coordinator" ] || return 1
	say "this server has no coordinator, so tlmaccess-syncd stays stopped"
}

# systemd_activate has install-units write the units that the binary carries and arm apply's triggers, which starts apply once,
# and then restarts the CA when one runs, enables sync and restarts it, so that an upgrade runs the new build, and checks that
# sync stays up.
systemd_activate() {
	say "installing the units"
	"$APPLY_DEST" install-units || die "tlmaccess-apply install-units failed; its first run's log is journalctl -u tlmaccess-apply.service"

	# A CA that runs keeps the binary that it started from, and the upgrade has replaced that file. try-restart leaves a CA that
	# is stopped alone.
	say "restarting tlmaccess-ca, if it runs"
	systemctl try-restart tlmaccess-ca.service || die "tlmaccess-ca did not restart on the new binary; its log is journalctl -u tlmaccess-ca.service"

	if no_coordinator; then
		return
	fi
	systemctl enable tlmaccess-syncd.service
	systemctl restart tlmaccess-syncd.service
	# Past RestartSec=5 of the unit: a sync that crashes at start has been restarted by then.
	sleep 7
	if ! systemctl is-active --quiet tlmaccess-syncd.service || [ "$(systemctl show -p NRestarts --value tlmaccess-syncd.service)" != 0 ]; then
		die "tlmaccess-syncd is not staying up; its log is journalctl -u tlmaccess-syncd.service"
	fi
}

# sysvinit_activate installs sync's init script and has it start at boot, runs apply once, restarts sync and checks that it
# runs, and last puts cron's file back and in place, so that cron runs apply from then on. The paused file goes back first, so
# that place keeps its inode when the release's file holds the same bytes. Sysvinit's script does not restart a sync that
# dies, and its start does not report a failure, so the check asks the script for sync's status.
sysvinit_activate() {
	place "$INIT_RELEASE" "$INIT_DEST"
	update-rc.d tlmaccess-syncd defaults
	say "running tlmaccess-apply once"
	timeout "$RUN_TIMEOUT" "$APPLY_DEST" run || die "tlmaccess-apply run failed; its output is above, and cron's runs log to syslog under the tag tlmaccess-apply"
	if ! no_coordinator; then
		"$INIT_DEST" restart
		sleep 3
		"$INIT_DEST" status >/dev/null 2>&1 || die "tlmaccess-syncd is not staying up; its log is in syslog under the tag tlmaccess-syncd"
	fi
	if [ -f "$CRON_PAUSED" ]; then
		mv -f -- "$CRON_PAUSED" "$CRON_DEST"
	fi
	place "$CRON_RELEASE" "$CRON_DEST"
}

check_host "$@"
check_release
stage_signed "tlmaccess-apply-linux-$ARCH" 0755 "$MAX_BINARY"
stage_signed "tlmaccess-syncd-linux-$ARCH" 0755 "$MAX_BINARY"
stage_signed "tlmaccess-ca-linux-$ARCH" 0755 "$MAX_BINARY"
if [ "$INIT" = sysvinit ]; then
	stage_signed "$INIT_RELEASE" 0755 "$MAX_SCRIPT"
	stage_signed "$CRON_RELEASE" 0644 "$MAX_SCRIPT"
fi

preflight
ensure_account
"${INIT}_stop_units"

layout ensure_dir

ensure_readmes

place "tlmaccess-apply-linux-$ARCH" "$APPLY_DEST"
place "tlmaccess-syncd-linux-$ARCH" "$SYNC_DEST"
place "tlmaccess-ca-linux-$ARCH" "$CA_DEST"

"${INIT}_activate"

STOPPED=
say "installed tlmaccess-apply and tlmaccess-syncd, with the spool at $BASE, and tlmaccess-ca, which runs only while your policy names this server as your routine CA"
