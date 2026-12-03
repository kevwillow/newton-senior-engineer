#!/usr/bin/env bash
# TP-10, part A: run the real installer, its sudo rules, the doctor and the
# update path on a throwaway Debian VM, and say what passed.
#
# Usage, as root inside the VM, with the git bundle of the tree as the only
# argument:
#
#     bash /root/install-smoke.sh /root/tp10.bundle
#
# The phases, in order:
#
#   V1  prepare the machine and the owner user
#   V2  get the tree from the git bundle (the repository is private, so the
#       bundle is the only way in and nothing is cloned from GitHub)
#   V3  run scripts/newton-install in a terminal of the owner's own and check
#       what it left behind
#   V4  check the sudo rules the install wrote, from the owner's account
#   V5  run newton-doctor as the owner and check the isolation
#   V8  the update path: the same commit, then a changed commit with the
#       network to PyPI blocked
#
# Every check prints one line: "PASS <id>" or "FAIL <id> <why>".  The last
# line is the summary and the exit status is 0 only when every check passed.
#
# The owner's test password never appears on a command line: it lives in a
# mode-600 file and is fed to sudo on stdin.
set -uo pipefail

export LC_ALL=C
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

BUNDLE=${1:-}
OWNER=owner
OWNER_HOME=/home/owner
REPO=$OWNER_HOME/newton
BUNDLE_COPY=$OWNER_HOME/tp10.bundle
CODE_ROOT=/opt/newton
NEWTON_HOME=/var/lib/newton
SUDOERS_FILE=/etc/sudoers.d/newton-mcp
OWNER_SUDOERS=/etc/sudoers.d/owner-root-shell
MCP_LAUNCHER=/usr/local/bin/newton-mcp
APPROVE_LAUNCHER=/usr/local/bin/newton-approve
DOCTOR=/usr/local/bin/newton-doctor
BOOTSTRAP=/usr/local/sbin/newton-bootstrap
PW_FILE=/root/.newton-install-smoke-owner.pw
WORK=/var/tmp/newton-install-smoke
# The doctor needs a --router and refuses to run without one.  This address
# is out of the documentation range (RFC 5737) and answers nothing, so the
# router check can only come out INCONCLUSIVE and never a FAIL.
FAKE_ROUTER=root@192.0.2.1
# The checks the doctor runs that do not need a router: the isolation.
# managed-settings-guard is checked apart from the others, because the
# install's default leaves the guard unset and the doctor says INCONCLUSIVE
# for that, which is the documented behaviour and not a defect.
ISOLATION_CHECKS=(
	creds-unreadable
	restricted-key-unreadable
	agent-has-no-root-path
	sudo-only-mcp
	sudo-mcp-works
	env-ignored
	claude-debug-logging
	code-not-writable
)

CHECKS=0
PASSED=0
FAILED=0
COMMIT_ID=
OWNER_PW=
INSTALL_RC=0
BLOCKED_VIA=

pass() {
	CHECKS=$((CHECKS + 1))
	PASSED=$((PASSED + 1))
	printf 'PASS %s\n' "$1"
}

fail() {
	local why
	CHECKS=$((CHECKS + 1))
	FAILED=$((FAILED + 1))
	why=$(printf '%s' "$2" | tr '\n\r\t' '   ' | cut -c1-300)
	printf 'FAIL %s %s\n' "$1" "$why"
}

section() {
	printf '\n== %s ==\n' "$1"
}

note() {
	printf 'NOTE %s\n' "$1"
}

# The checks of a phase that could not run: every id of the phase gets one
# FAIL line, so every run has the same number of checks and the log says
# what could not be checked and why.
skip_phase() {
	local why=$1 id
	shift
	for id in "$@"; do
		fail "$id" "$why"
	done
}

# The last non-empty line of a text, on one line: the reason of a failure.
reason() {
	printf '%s' "$1" | awk 'NF { line = $0 } END { if (line != "") print line }' |
		cut -c1-240
}

# The last non-empty line of a file, on one line.
tail_reason() {
	local file=$1
	if [[ ! -f $file ]]; then
		printf 'no output'
		return 0
	fi
	reason "$(cat -- "$file")"
}

# Run a command as the owner, in the owner's login shell.
owner_sh() {
	local cmd
	cmd=$(printf '%q ' "$@")
	su - "$OWNER" -c "$cmd"
}

# Run git as the owner: the clone belongs to the owner, and git refuses to
# work on a repository of another user.
owner_git() {
	runuser -u "$OWNER" -- /usr/bin/git -C "$REPO" "$@"
}

cleanup() {
	unblock_443
	rm -f -- "$PW_FILE" 2>/dev/null || true
}

# ---------- the firewall block of the update path (V8) ----------

block_443() {
	if command -v iptables >/dev/null 2>&1; then
		if iptables -I OUTPUT -p tcp --dport 443 -j REJECT 2>/dev/null; then
			BLOCKED_VIA=iptables
			return 0
		fi
	fi
	if command -v nft >/dev/null 2>&1; then
		if nft add table inet newton_smoke 2>/dev/null &&
			nft add chain inet newton_smoke output '{ type filter hook output priority 0; }' 2>/dev/null &&
			nft add rule inet newton_smoke output tcp dport 443 reject 2>/dev/null; then
			BLOCKED_VIA=nft
			return 0
		fi
	fi
	return 1
}

unblock_443() {
	case $BLOCKED_VIA in
	iptables)
		iptables -D OUTPUT -p tcp --dport 443 -j REJECT 2>/dev/null || true
		;;
	nft)
		nft delete table inet newton_smoke 2>/dev/null || true
		;;
	esac
	BLOCKED_VIA=
}

# ---------- the helpers the owner runs through sudo ----------

write_helpers() {
	install -d -o root -g root -m 0755 "$WORK"
	cat >"$WORK/install-as-owner.sh" <<'HELPER'
#!/bin/bash
# Run as root (through sudo -i, the way the owner's own terminal does it).
# The answers for the installer's two questions go into a pty: the first is
# "install <40-hex>", the second one is empty (the install's default: the
# Claude Code managed settings guard stays unset).
set -uo pipefail
: "${SUDO_USER:?SUDO_USER is not set in this root shell: sudo -i did not pass it on}"
commit=${1:?the commit id}
installer=/home/owner/newton/scripts/newton-install
printf 'install %s\n\n' "$commit" | script -qec "$installer" /dev/null
HELPER
	cat >"$WORK/bootstrap-as-owner.sh" <<'HELPER'
#!/bin/bash
# Run as root (through sudo -i): the update path, from the root shell the
# documentation asks for.  The bootstrap asks for "install <40-hex>".
set -uo pipefail
: "${SUDO_USER:?SUDO_USER is not set in this root shell: sudo -i did not pass it on}"
repo=${1:?the repository}
commit=${2:?the commit id}
cmd=$(printf '%q ' /usr/local/sbin/newton-bootstrap install "$repo" "$commit")
printf 'install %s\n' "$commit" | script -qec "$cmd" /dev/null
HELPER
	cat >"$WORK/doctor-as-owner.sh" <<'HELPER'
#!/bin/bash
# The doctor as the agent user.  It needs a --router; the address is out of
# the documentation range, so the router check is INCONCLUSIVE and the
# isolation checks are the ones that say something.
set -uo pipefail
exec /usr/local/bin/newton-doctor --router "${1:?the router}"
HELPER
	chmod 0755 "$WORK/install-as-owner.sh" "$WORK/bootstrap-as-owner.sh" \
		"$WORK/doctor-as-owner.sh"
	chown root:root "$WORK/install-as-owner.sh" "$WORK/bootstrap-as-owner.sh" \
		"$WORK/doctor-as-owner.sh"
}

# ---------- the prepare (V1) ----------

prepare_packages() {
	local missing=() program
	export DEBIAN_FRONTEND=noninteractive
	if ! apt-get update >"$WORK/apt-update.log" 2>&1; then
		fail V1-tools "apt-get update failed: $(tail_reason "$WORK/apt-update.log")"
		return 1
	fi
	if ! apt-get install -y git sudo openssh-client python3 python3-venv \
		util-linux >"$WORK/apt-install.log" 2>&1; then
		fail V1-tools "apt-get install failed: $(tail_reason "$WORK/apt-install.log")"
		return 1
	fi
	# iptables is only for the update path: the V8-block check says so when
	# neither iptables nor nft is on the machine.
	apt-get install -y iptables >>"$WORK/apt-install.log" 2>&1 || true
	for program in git sudo script visudo useradd runuser; do
		if ! command -v "$program" >/dev/null 2>&1; then
			missing+=("$program")
		fi
	done
	if ((${#missing[@]} > 0)); then
		fail V1-tools "missing after the prepare: ${missing[*]}"
		return 1
	fi
	pass V1-tools
	return 0
}

check_python_version() {
	local found major minor
	found=$(/usr/bin/python3 -I -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null)
	if [[ ! $found =~ ^[0-9]+\.[0-9]+$ ]]; then
		fail V1-python "cannot read the version of /usr/bin/python3"
		return 1
	fi
	IFS=. read -r major minor <<<"$found"
	if ((major != 3 || minor < 11 || minor > 14)); then
		fail V1-python "/usr/bin/python3 is $found; the installer needs 3.11 to 3.14"
		return 1
	fi
	pass V1-python
	return 0
}

make_owner() {
	local pw
	if ! id -u "$OWNER" >/dev/null 2>&1; then
		if ! useradd -m -s /bin/bash "$OWNER" >"$WORK/useradd.log" 2>&1; then
			fail V1-owner "useradd failed: $(tail_reason "$WORK/useradd.log")"
			return 1
		fi
	fi
	if [[ $(id -un "$OWNER") != "$OWNER" ]]; then
		fail V1-owner "the account $OWNER is not there"
		return 1
	fi
	if [[ $(stat -c %U "$OWNER_HOME") != "$OWNER" ]]; then
		fail V1-owner "$OWNER_HOME is not owned by $OWNER"
		return 1
	fi
	# The password of the owner: a test password, in a mode-600 file, never
	# on a command line.
	pw=$(head -c 256 /dev/urandom 2>/dev/null | LC_ALL=C tr -dc 'A-Za-z0-9' |
		dd bs=24 count=1 2>/dev/null || true)
	if [[ ${#pw} -lt 16 ]]; then
		pw="Tp10$(date +%s)$$"
	fi
	umask 077
	printf '%s:%s\n' "$OWNER" "$pw" >"$PW_FILE"
	chown root:root "$PW_FILE"
	chmod 0600 "$PW_FILE"
	if ! chpasswd <"$PW_FILE" 2>"$WORK/chpasswd.log"; then
		fail V1-owner "chpasswd failed: $(tail_reason "$WORK/chpasswd.log")"
		return 1
	fi
	OWNER_PW=$pw
	# The owner may reach root for the install, and for nothing else: no
	# blanket rule, so the rules the installer writes stay the only
	# passwordless paths and the V4 checks stay sharp.
	printf 'owner ALL=(root) /bin/bash\n' >"$OWNER_SUDOERS"
	chown root:root "$OWNER_SUDOERS"
	chmod 0440 "$OWNER_SUDOERS"
	if ! visudo -cf "$OWNER_SUDOERS" >"$WORK/visudo-owner.log" 2>&1; then
		fail V1-owner "the owner's sudo rule does not parse: $(tail_reason "$WORK/visudo-owner.log")"
		return 1
	fi
	umask 022
	pass V1-owner
	return 0
}

check_owner_sudo() {
	local out rc
	out=$(printf '%s\n' "$OWNER_PW" | su - "$OWNER" -c 'sudo -S -p "" -v' 2>&1)
	rc=$?
	if ((rc != 0)); then
		fail V1-owner-sudo "the owner cannot use sudo: $(reason "$out")"
		return 1
	fi
	pass V1-owner-sudo
	return 0
}

# ---------- the tree from the bundle (V2) ----------

get_tree() {
	local heads branch
	if [[ ! -f $BUNDLE ]]; then
		fail V2-bundle "the bundle $BUNDLE is not there"
		return 1
	fi
	heads=$(git bundle list-heads "$BUNDLE" 2>&1)
	if [[ $heads != *refs/* ]]; then
		fail V2-bundle "the bundle has no head: $(reason "$heads")"
		return 1
	fi
	branch=$(awk 'NR == 1 { print $2 }' <<<"$heads")
	branch=${branch#refs/heads/}
	if ! install -m 0644 -o "$OWNER" "$BUNDLE" "$BUNDLE_COPY"; then
		fail V2-bundle "the bundle could not be copied to $BUNDLE_COPY"
		return 1
	fi
	pass V2-bundle
	if [[ -e $REPO ]]; then
		fail V2-clone "$REPO is already there"
		return 1
	fi
	if ! owner_sh git clone -b "$branch" "$BUNDLE_COPY" "$REPO" \
		>"$WORK/clone.log" 2>&1; then
		fail V2-clone "git clone from the bundle failed: $(tail_reason "$WORK/clone.log")"
		return 1
	fi
	pass V2-clone
	return 0
}

check_tree() {
	local head origin dirty missing=() path
	head=$(owner_git rev-parse HEAD 2>/dev/null)
	if [[ ! $head =~ ^[0-9a-f]{40}$ ]]; then
		fail V2-tree "HEAD of the clone is not a 40-hex commit id"
		return 1
	fi
	COMMIT_ID=$head
	origin=$(owner_git remote get-url origin 2>/dev/null)
	if [[ $origin == *github.com* || $origin != *"$BUNDLE_COPY"* ]]; then
		fail V2-tree "the clone came from '$origin' and not from the bundle"
		return 1
	fi
	dirty=$(owner_git status --porcelain 2>/dev/null)
	if [[ -n $dirty ]]; then
		fail V2-tree "the working tree of the clone is not clean"
		return 1
	fi
	for path in scripts/newton-install scripts/newton-bootstrap \
		scripts/newton-doctor mcp/requirements.lock mcp/pyproject.toml \
		SKILL.md; do
		if [[ ! -f "$REPO/$path" ]]; then
			missing+=("$path")
		fi
	done
	if ((${#missing[@]} > 0)); then
		fail V2-tree "the tree is missing: ${missing[*]}"
		return 1
	fi
	if [[ $(stat -c %U "$REPO") != "$OWNER" ]]; then
		fail V2-tree "the clone is not owned by $OWNER"
		return 1
	fi
	pass V2-tree
	return 0
}

# ---------- the installer (V3) ----------

run_install() {
	local out=$WORK/v3-install.log
	if [[ -z $OWNER_PW ]]; then
		fail V3-install "there is no owner account, so the installer could not be run as it wants"
		return 1
	fi
	note "the install runs now: it builds a venv from the lock file, so it takes a while"
	printf '%s\n' "$OWNER_PW" |
		su - "$OWNER" -c "sudo -S -p '' -i $WORK/install-as-owner.sh $COMMIT_ID" \
		>"$out" 2>&1
	INSTALL_RC=$?
	if ((INSTALL_RC != 0)); then
		fail V3-install "the installer exited $INSTALL_RC: $(tail_reason "$out")"
		return 1
	fi
	if ! grep -qF 'Newton installed successfully.' "$out"; then
		fail V3-install "the installer did not print 'Newton installed successfully.': $(tail_reason "$out")"
		return 1
	fi
	pass V3-install
	return 0
}

check_install_errors() {
	local out=$WORK/v3-install.log
	if grep -q '^ERROR:' "$out"; then
		fail V3-install-errors "the installer printed an ERROR line: $(grep -m1 '^ERROR:' "$out" | cut -c1-200)"
		return 1
	fi
	pass V3-install-errors
	return 0
}

check_newton_user() {
	local entry home shell group
	if ! entry=$(getent passwd newton); then
		fail V3-user "there is no newton user"
		return 1
	fi
	IFS=: read -r _ _ _ _ _ home shell <<<"$entry"
	group=$(id -gn newton 2>/dev/null)
	if [[ $home != "$NEWTON_HOME" ]]; then
		fail V3-user "the home of newton is $home and not $NEWTON_HOME"
		return 1
	fi
	case ${shell##*/} in
	nologin | false) ;;
	*)
		fail V3-user "the shell of newton is $shell and not a nologin shell"
		return 1
		;;
	esac
	if [[ $group != newton ]]; then
		fail V3-user "the primary group of newton is $group and not newton"
		return 1
	fi
	pass V3-user
	return 0
}

check_modes() {
	local path want got
	for path in "$CODE_ROOT" "$CODE_ROOT/venv" "$NEWTON_HOME" "$SUDOERS_FILE"; do
		case $path in
		"$CODE_ROOT") want='root:root 755' ;;
		"$CODE_ROOT/venv") want='root:root 755' ;;
		"$NEWTON_HOME") want='newton:newton 700' ;;
		"$SUDOERS_FILE") want='root:root 440' ;;
		esac
		if [[ ! -e $path ]]; then
			fail V3-modes "$path is not there"
			return 1
		fi
		got=$(stat -c '%U:%G %a' "$path")
		if [[ $got != "$want" ]]; then
			fail V3-modes "$path is '$got' and not '$want'"
			return 1
		fi
	done
	pass V3-modes
	return 0
}

check_sudoers() {
	local out
	if ! out=$(visudo -c 2>&1); then
		fail V3-sudoers "visudo -c refused the sudoers files: $(reason "$out")"
		return 1
	fi
	if ! visudo -cf "$SUDOERS_FILE" >"$WORK/visudo-newton.log" 2>&1; then
		fail V3-sudoers "$SUDOERS_FILE does not parse: $(tail_reason "$WORK/visudo-newton.log")"
		return 1
	fi
	pass V3-sudoers
	return 0
}

check_launchers() {
	local path
	for path in "$MCP_LAUNCHER" "$APPROVE_LAUNCHER" "$DOCTOR" "$BOOTSTRAP"; do
		if [[ ! -x $path ]]; then
			fail V3-launchers "$path is missing or not executable"
			return 1
		fi
		if [[ $(stat -c '%U:%G %a' "$path") != 'root:root 755' ]]; then
			fail V3-launchers "$path is '$(stat -c '%U:%G %a' "$path")' and not 'root:root 755'"
			return 1
		fi
	done
	pass V3-launchers
	return 0
}

check_import() {
	local module site editable
	module=$("$CODE_ROOT/venv/bin/python" -c 'import newton_mcp; print(newton_mcp.__file__)' 2>&1)
	if [[ $module != "$CODE_ROOT"/venv/*/site-packages/* ]]; then
		fail V3-import "newton_mcp comes from '$module' and not from the venv's site-packages"
		return 1
	fi
	site=${module%/newton_mcp/__init__.py}
	editable=$(find "$site" -maxdepth 1 -name '__editable__*' -print 2>/dev/null)
	if [[ -n $editable ]]; then
		fail V3-import "the install is editable: $editable"
		return 1
	fi
	if grep -rlF "$REPO" "$site"/*.pth >/dev/null 2>&1; then
		fail V3-import "a .pth file in site-packages points at the source tree"
		return 1
	fi
	pass V3-import
	return 0
}

check_code_not_writable() {
	local found
	found=$(find "$CODE_ROOT" -perm /022 -not -type l 2>/dev/null | head -5)
	if [[ -n $found ]]; then
		fail V3-writable "these paths under $CODE_ROOT are group or other writable: $(printf '%s' "$found" | tr '\n' ' ')"
		return 1
	fi
	pass V3-writable
	return 0
}

# ---------- the sudo rules, from the owner's account (V4) ----------

# Every probe below drops the owner's cached credential first (sudo -k), so
# that the timestamp the install left behind cannot make sudo skip the
# password it has to ask for.
#
# A refusal of sudo: the command did not run.  Every message sudo uses for
# that is listed here, so a check never passes on an unrelated failure.
sudo_refused() {
	case $1 in
	*'is not allowed to execute'* | *'not allowed to run sudo on'* | \
		*'a password is required'* | *'interactive authentication is required'* | \
		*"I'm afraid I can't do that"* | *'may not run sudo on'* | \
		*'is not allowed to run'* | *'sorry, user'*) return 0 ;;
	esac
	return 1
}

# The server answers an initialize request: it started.
MCP_OUT=
mcp_answers() {
	local payload
	payload='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"install-smoke","version":"1"}}}'
	MCP_OUT=$(printf '%s\n' "$payload" |
		owner_sh timeout 60 sudo -k -n -u newton "$MCP_LAUNCHER" 2>&1)
	grep -Eq '"jsonrpc"[[:space:]]*:[[:space:]]*"2\.0"' <<<"$MCP_OUT" &&
		grep -Eq '"id"[[:space:]]*:[[:space:]]*1' <<<"$MCP_OUT"
}

check_mcp_no_password() {
	local out rc
	out=$(owner_sh timeout 60 sudo -k -n -u newton "$MCP_LAUNCHER" </dev/null 2>&1)
	rc=$?
	if sudo_refused "$out"; then
		fail V4-mcp-nopassword "sudo refused the launcher: $(reason "$out")"
		return 1
	fi
	if ((rc == 124)); then
		fail V4-mcp-nopassword "the server did not stop when its input ended"
		return 1
	fi
	pass V4-mcp-nopassword
	return 0
}

check_mcp_starts() {
	if ! mcp_answers; then
		fail V4-mcp-starts "the server did not answer an initialize request: $(reason "$MCP_OUT")"
		return 1
	fi
	pass V4-mcp-starts
	return 0
}

check_mcp_arguments() {
	local out
	out=$(owner_sh timeout 60 sudo -k -n -u newton "$MCP_LAUNCHER" --x </dev/null 2>&1)
	if [[ $out == *"arguments are not allowed"* ]]; then
		# The launcher ran, so the sudo rule let the argument through.
		fail V4-mcp-args "the launcher ran with an argument"
		return 1
	fi
	if ! sudo_refused "$out"; then
		fail V4-mcp-args "sudo did not refuse the launcher with an argument: $(reason "$out")"
		return 1
	fi
	pass V4-mcp-args
	return 0
}

check_approve_asks_password() {
	local out
	out=$(owner_sh timeout 60 sudo -k -n -u newton "$APPROVE_LAUNCHER" </dev/null 2>&1)
	if [[ $out == *'a password is required'* ||
		$out == *'interactive authentication is required'* ]]; then
		pass V4-approve-password
		return 0
	fi
	fail V4-approve-password "sudo ran without asking for the password ($(reason "$out"))"
	return 1
}

check_shell_refused() {
	local out
	out=$(owner_sh timeout 60 sudo -k -n -u newton /bin/sh -c id </dev/null 2>&1)
	if [[ $out == *uid=* ]]; then
		fail V4-shell-refused "the shell ran as newton"
		return 1
	fi
	if ! sudo_refused "$out"; then
		fail V4-shell-refused "sudo did not refuse the shell: $(reason "$out")"
		return 1
	fi
	pass V4-shell-refused
	return 0
}

# The owner's own sudo rules.  "sudo -n -l" answers "a password is
# required" when the owner has no passwordless rule at all, so this check
# needs the install's NOPASSWD rule to be in place: without that rule the
# listing cannot be read and the check says so.  The README says the same.
check_owner_nopasswd_rules() {
	local listing other
	listing=$(owner_sh sudo -n -l 2>&1)
	if [[ $listing == *'a password is required'* ]]; then
		fail V4-nopasswd-rules "the owner cannot read its own sudo rules"
		return 1
	fi
	if [[ $listing == *'not in the sudoers file'* ]]; then
		fail V4-nopasswd-rules "the owner has no sudo rule at all: $(reason "$listing")"
		return 1
	fi
	other=$(grep -E 'NOPASSWD' <<<"$listing" | grep -vF "$MCP_LAUNCHER" || true)
	if [[ -n $other ]]; then
		fail V4-nopasswd-rules "the owner has a passwordless rule that is not the MCP launcher: $(reason "$other")"
		return 1
	fi
	pass V4-nopasswd-rules
	return 0
}

# ---------- the doctor (V5) ----------

doctor_passed() {
	grep -qE "^PASS $1(:|$)" "$WORK/v5-doctor.log"
}

check_doctor() {
	local out=$WORK/v5-doctor.log name missing=() rc line
	owner_sh "$WORK/doctor-as-owner.sh" "$FAKE_ROUTER" >"$out" 2>&1
	rc=$?
	note "the doctor exited $rc (0 clean, 3 nothing failed and something could not be judged)"
	# The doctor's own lines, kept apart from the PASS and FAIL lines of
	# this script.
	while IFS= read -r line; do
		printf 'doctor| %s\n' "$line"
	done <"$out"
	if grep -q '^FAIL ' "$out"; then
		fail V5-doctor "the doctor failed a check: $(grep -m1 '^FAIL ' "$out" | cut -c1-200)"
		return 1
	fi
	for name in "${ISOLATION_CHECKS[@]}"; do
		if ! doctor_passed "$name"; then
			missing+=("$name")
		fi
	done
	if ((${#missing[@]} > 0)); then
		fail V5-doctor "the doctor did not report these checks as PASS: ${missing[*]}"
		return 1
	fi
	note "the router check of the doctor is INCONCLUSIVE: the VM has no router"
	pass V5-doctor
	return 0
}

check_managed_settings_guard() {
	local out=$WORK/v5-doctor.log
	if doctor_passed managed-settings-guard; then
		pass V5-guard
		return 0
	fi
	if [[ ! -e /etc/claude-code/managed-settings.json ]] &&
		grep -qE '^INCONCLUSIVE managed-settings-guard(:| )' "$out"; then
		# The install's default leaves the guard unset and the doctor says
		# so; the file is not there, so the check cannot fail.
		note "managed-settings-guard is INCONCLUSIVE: the install's default leaves the guard unset"
		pass V5-guard
		return 0
	fi
	fail V5-guard "managed-settings-guard is not a PASS: $(grep -m1 -E '^(FAIL|INCONCLUSIVE) managed-settings-guard' "$out" | cut -c1-200)"
	return 1
}

check_owner_cannot_read_state() {
	local out
	out=$(owner_sh cat "$NEWTON_HOME/devices.toml" 2>&1)
	if [[ $out != *'Permission denied'* ]]; then
		fail V5-creds "the owner read $NEWTON_HOME/devices.toml: $(reason "$out")"
		return 1
	fi
	out=$(owner_sh ls "$NEWTON_HOME" 2>&1)
	if [[ $out != *'Permission denied'* ]]; then
		fail V5-creds "the owner listed $NEWTON_HOME: $(reason "$out")"
		return 1
	fi
	pass V5-creds
	return 0
}

# ---------- the update path (V8) ----------

run_bootstrap() {
	local commit=$1 out=$2
	printf '%s\n' "$OWNER_PW" |
		su - "$OWNER" -c "sudo -S -p '' -i $WORK/bootstrap-as-owner.sh $REPO $commit" \
		>"$out" 2>&1
}

check_update_same_commit() {
	local out=$WORK/v8-update.log
	if ! run_bootstrap "$COMMIT_ID" "$out"; then
		fail V8-update "the update with the same commit failed: $(tail_reason "$out")"
		return 1
	fi
	if ! grep -qF 'Newton updated successfully.' "$out"; then
		fail V8-update "the update did not print 'Newton updated successfully.': $(tail_reason "$out")"
		return 1
	fi
	if [[ -e $CODE_ROOT.old ]]; then
		fail V8-update "$CODE_ROOT.old was left behind"
		return 1
	fi
	pass V8-update
	return 0
}

# A commit that is not the installed one: the parent of the installed commit
# when the bundle has one, else an empty commit of its own.
changed_commit() {
	local candidate
	candidate=$(owner_git rev-parse HEAD~1 2>/dev/null)
	if [[ $candidate =~ ^[0-9a-f]{40}$ && $candidate != "$COMMIT_ID" ]]; then
		printf '%s' "$candidate"
		return 0
	fi
	if owner_sh /usr/bin/git -C "$REPO" -c user.name=install-smoke \
		-c user.email=install-smoke@example.invalid -c commit.gpgsign=false \
		commit --allow-empty -m 'install-smoke: an empty commit for the update path' \
		>"$WORK/empty-commit.log" 2>&1; then
		owner_git rev-parse HEAD 2>/dev/null
		return 0
	fi
	return 1
}

check_update_blocked() {
	local out=$WORK/v8-blocked.log other rc
	if ! block_443; then
		fail V8-block "no iptables and no nft on the machine: the network to PyPI could not be blocked"
		return 1
	fi
	if /usr/bin/python3 -c 'import socket
socket.create_connection(("pypi.org", 443), 5)' 2>/dev/null; then
		fail V8-block "a connection to pypi.org:443 still works although the rule is in place"
		unblock_443
		return 1
	fi
	pass V8-block
	other=$(changed_commit)
	if [[ -z $other || $other == "$COMMIT_ID" ]]; then
		fail V8-rollback "no changed commit to update to: $(tail_reason "$WORK/empty-commit.log")"
		unblock_443
		return 1
	fi
	run_bootstrap "$other" "$out"
	rc=$?
	unblock_443
	if ((rc == 0)); then
		fail V8-rollback "the update to $other succeeded although the network to PyPI was blocked"
		return 1
	fi
	if [[ ! -d $CODE_ROOT ]]; then
		fail V8-rollback "$CODE_ROOT is not there after the failed update: $(tail_reason "$out")"
		return 1
	fi
	if [[ -e $CODE_ROOT.old ]]; then
		fail V8-rollback "$CODE_ROOT.old was left behind by the failed update"
		return 1
	fi
	if ! mcp_answers; then
		fail V8-rollback "the server does not start after the failed update"
		return 1
	fi
	pass V8-rollback
	return 0
}

check_rollback_message() {
	local out=$WORK/v8-blocked.log
	if grep -qF 'previous installation was restored after a failed upgrade' "$out"; then
		pass V8-rollback-message
		return 0
	fi
	fail V8-rollback-message "the failed update did not say it restored the previous installation: $(tail_reason "$out")"
	return 1
}

# ---------- the phases ----------
#
# A phase runs only when the step it depends on succeeded.  The gate is
# the result of that step, never a value that step sets: such a value is
# empty when the step did not run, and the phase would then skip its own
# check for the wrong reason.  The commit id is such a value: the tree
# check sets it, so a phase that waits for the commit id never runs the
# tree check at all, nothing is installed, and every check below it fails
# for that one reason.
#
# The tree phase is the one phase that does not wait for the one before
# it: it checks the tools and the owner it needs itself, so it names the
# step of its own that failed instead of skipping itself.

# The machine and the owner (V1).
run_v1() {
	section 'V1 prepare'
	prepare_packages || true
	check_python_version || true
	if make_owner; then
		check_owner_sudo || true
	else
		fail V1-owner-sudo "the owner account was not made or is not usable, so its sudo could not be checked"
	fi
	write_helpers || true
	return 0
}

# The tree from the bundle (V2).  It succeeds only when the tree is there
# and checked.
run_v2() {
	if ! get_tree; then
		fail V2-tree "the tree was not cloned, so it could not be checked"
		return 1
	fi
	check_tree || return 1
	return 0
}

# The installer and what it left behind (V3).  It succeeds only when the
# installer itself did.
run_v3() {
	local rc=0
	run_install || rc=1
	check_install_errors || true
	check_newton_user || true
	check_modes || true
	check_sudoers || true
	check_launchers || true
	if [[ -d $CODE_ROOT/venv ]]; then
		check_import || true
		check_code_not_writable || true
	else
		fail V3-import "there is no venv under $CODE_ROOT"
		fail V3-writable "there is no venv under $CODE_ROOT"
	fi
	return $rc
}

# The sudo rules, from the owner's account (V4).
run_v4() {
	check_mcp_no_password || true
	check_mcp_starts || true
	check_mcp_arguments || true
	check_approve_asks_password || true
	check_shell_refused || true
	check_owner_nopasswd_rules || true
	return 0
}

# The doctor, as the owner (V5).
run_v5() {
	check_doctor || true
	check_managed_settings_guard || true
	check_owner_cannot_read_state || true
	return 0
}

# The update path (V8).
run_v8() {
	check_update_same_commit || true
	check_update_blocked || true
	check_rollback_message || true
	return 0
}

# The phases from the tree to the update path.  Each one runs only when
# the step it depends on succeeded: the install needs the tree, and the
# rules, the doctor and the update path need the install.
run_the_flow() {
	local tree_ready=0 install_ready=0

	section 'V2 the tree from the bundle'
	if run_v2; then
		tree_ready=1
	fi

	section 'V3 the installer'
	if ((tree_ready)); then
		if run_v3; then
			install_ready=1
		fi
	else
		skip_phase "there was no tree to install" \
			V3-install V3-install-errors V3-user V3-modes V3-sudoers \
			V3-launchers V3-import V3-writable
	fi

	section 'V4 the sudo rules as the owner'
	if ((install_ready)); then
		run_v4 || true
	else
		skip_phase "there was no install to check" \
			V4-mcp-nopassword V4-mcp-starts V4-mcp-args \
			V4-approve-password V4-shell-refused V4-nopasswd-rules
	fi

	section 'V5 the doctor as the owner'
	if ((install_ready)); then
		run_v5 || true
	else
		skip_phase "there was no install to check" \
			V5-doctor V5-guard V5-creds
	fi

	section 'V8 the update path'
	if ((install_ready)); then
		run_v8 || true
	else
		skip_phase "there was no install to check" \
			V8-update V8-block V8-rollback V8-rollback-message
	fi
}

# ---------- the run ----------

main() {
	if [[ -z $BUNDLE ]]; then
		printf 'usage: %s <git bundle>\n' "${0##*/}" >&2
		exit 2
	fi
	if ((EUID != 0)); then
		printf 'ERROR: this script runs as root inside the VM\n' >&2
		exit 2
	fi
	cd / || exit 2
	trap cleanup EXIT
	install -d -o root -g root -m 0755 "$WORK"

	run_v1 || true
	run_the_flow || true

	printf '\nSUMMARY install-smoke: %d checks, %d passed, %d failed\n' \
		"$CHECKS" "$PASSED" "$FAILED"
	if ((FAILED > 0)); then
		exit 1
	fi
	exit 0
}

# The script can be sourced (the lab test does that) without running the
# checks.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	main "$@"
fi
