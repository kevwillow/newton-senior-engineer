#!/usr/bin/env bash
# TP-11, part A: run the Samba write helper's real undo timer, its sweep
# timer and its units on a throwaway Samba domain controller, and say what
# passed.
#
# Usage, as root inside the VM, with the git bundle of the tree as the only
# argument:
#
#     bash /root/samba-helper-smoke.sh /root/tp11.bundle
#
# and, after the machine has been rebooted, the one phase that needs a
# boot of its own:
#
#     bash /root/samba-helper-smoke.sh --after-reboot
#
# The phases, in order:
#
#   S1   the packages and the tools
#   S2   the tree from the git bundle
#   S3   the wheel of the MCP package in a venv
#   S4   the name of the machine and the realm
#   S5   the throwaway domain and the samba-ad-dc service
#   S6   the Samba write setup of the domain, run as root
#   S7   the sweep service and the sweep timer of the setup
#   S8   one read request on stdin to the installed helper
#   S9   the owner and the mode of the paths of the install
#   S10  an apply that arms the undo of the helper, with the shortest
#        window the helper accepts
#   S11  the undo of that apply: the value is back
#   S12  the sweep timer after a reboot (the --after-reboot run)
#
# Every check prints one line: "PASS <id>" or "FAIL <id> <why>".  The last
# line is the summary and the exit status is 0 only when every check passed.
#
# One secret lives in this run and it never reaches a command line: the
# approval passphrase of the write setup.  It lives in a mode-600 file of
# the work directory and it is fed on stdin.  The admin password of the
# throwaway domain is not a secret of this run: samba-tool picks one of
# its own and says so in its log, and nobody needs that one, because the
# domain controller is thrown away with the machine.
set -uo pipefail

export LC_ALL=C
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

# ---- the arguments ----------------------------------------------------------

BUNDLE=
MODE=full

# ---- the throwaway domain ---------------------------------------------------

#: The realm of the throwaway domain.
REALM=LAB.TEST
#: The netbios name of the throwaway domain.
NETBIOS=LAB
#: The DNS name of the throwaway domain.
DOMAIN=lab.test
#: The name of the machine.  It must differ from the netbios name of the
#: domain: samba-tool refuses to provision a machine whose short name is
#: the netbios name of the domain.
HOST=dc1
#: The name the helper binds to: the short name of the machine and the
#: domain.
FQDN=dc1.lab.test
#: The inventory name of the device that stands for the domain: the name
#: the helper answers to, and the salt of the approval key.
DEVICE=lab-samba
#: The inventory name of this controller.
DC_DEVICE=lab-samba-dc
#: The delegated location of the domain: the throwaway user lives in it.
OU='OU=Newton,DC=lab,DC=test'
#: The local account of the setup: the only one that may run the helper.
LOGIN=newton-ops-ssh
#: The domain account of the helper.
OPS=newton-ops
#: The user the apply runs on.
THROWAWAY=throwaway

# ---- the paths --------------------------------------------------------------

WORK=/var/tmp/newton-samba-helper-smoke
VENV=/opt/newton-smoke-venv
REPO=/root/newton
HELPER=/usr/local/sbin/newton-ad-samba-write
CONFIG_DIR=/etc/newton-ad
TX_DIR=/var/lib/newton-ad/tx
RUN_DIR=/run/newton-ad
SMB_CONF=/etc/samba/smb.conf
SMB_CONF_PKG=/etc/samba/smb.conf.pkg-default
SWEEP_SERVICE=/etc/systemd/system/newton-ad-sweep.service
SWEEP_TIMER=/etc/systemd/system/newton-ad-sweep.timer
AFTER_UNIT=/etc/systemd/system/newton-samba-helper-smoke.service
PY=/usr/bin/python3
VENV_PY=$VENV/bin/python

#: The undo window of the apply: the shortest the helper accepts
#: (newton-ad-samba-write:205, WINDOW_MIN_S).
UNDO_WINDOW=120

#: The counters.
CHECKS=0
PASSED=0
FAILED=0

#: The state of the run.
TXID=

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

# The last non-empty line of a text, on one line.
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

# The last non-empty line of a text, without the line that may hold a
# secret.  A password, a passphrase or a token never reaches the log.
safe_reason() {
	printf '%s' "$1" |
		grep -ivE 'password|passphrase|secret|token|key:' |
		awk 'NF { line = $0 } END { if (line != "") print line }' |
		cut -c1-240
}

# The last non-empty line of a file, without the line that may hold a
# secret.
safe_tail_reason() {
	local file=$1
	if [[ ! -f $file ]]; then
		printf 'no output'
		return 0
	fi
	safe_reason "$(cat -- "$file")"
}

# ---- the helpers ------------------------------------------------------------

# One value of a JSON document.
json_value() {
	local file=$1 path=$2
	"$PY" - "$file" "$path" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    value = json.load(handle)
for part in sys.argv[2].split("."):
    if part.isdigit():
        value = value[int(part)]
    else:
        value = value[part]
if isinstance(value, (dict, list)):
    print(json.dumps(value, sort_keys=True, separators=(",", ":")))
else:
    print(value)
PY
}

# The state of the record of one transaction.
record_state() {
	local file=$1
	if [[ ! -f $file ]]; then
		printf ''
		return 0
	fi
	"$PY" - "$file" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        print(json.load(handle).get("state", ""))
except Exception:
    print("")
PY
}

# Run one command as the local account of the write login: the helper
# refuses a request that does not come from that login.
run_as_login() {
	local cmd
	cmd=$(printf '%q ' "$@")
	su - "$LOGIN" -c "$cmd"
}

# One request on stdin to the installed helper, as the write login.  The
# answer goes to a file: the JSON of the helper is the only thing that
# goes to stdout.
helper_request() {
	local request=$1 answer=$2
	printf '%s' "$request" |
		run_as_login /usr/bin/sudo -n "$HELPER" >"$answer" 2>>"$WORK/helper-stderr.log"
}

# A random identifier of a transaction: 32 hexadecimal characters.
new_txid() {
	od -An -tx1 -N16 /dev/urandom | tr -d ' \n'
}

# A random secret of the run: printable ASCII, never shown.
random_secret() {
	local value
	value=$(head -c 256 /dev/urandom 2>/dev/null | LC_ALL=C tr -dc 'A-Za-z0-9' |
		dd bs=32 count=1 2>/dev/null || true)
	if [[ ${#value} -lt 16 ]]; then
		value="Tp11$(date +%s)$$$(od -An -tx1 -N8 /dev/urandom | tr -d ' \n')"
	fi
	printf '%s' "$value"
}

# The cleanup of the run: the secret goes, and the sweep timer runs again
# whatever the run did.
cleanup() {
	rm -f -- "$WORK/approval.passphrase" 2>/dev/null || true
	systemctl start newton-ad-sweep.timer >/dev/null 2>&1 || true
}

# ---- the packages and the tools (S1) ---------------------------------------

prepare_packages() {
	local missing=() program
	export DEBIAN_FRONTEND=noninteractive
	if ! apt-get update >"$WORK/apt-update.log" 2>&1; then
		fail S1-tools "apt-get update failed: $(tail_reason "$WORK/apt-update.log")"
		return 1
	fi
	if ! apt-get install -y samba samba-ad-dc python3-samba winbind krb5-user \
		ldb-tools python3-venv git openssh-client util-linux \
		>"$WORK/apt-install.log" 2>&1; then
		fail S1-tools "apt-get install failed: $(tail_reason "$WORK/apt-install.log")"
		return 1
	fi
	for program in samba-tool kinit klist systemctl systemd-analyze python3 \
		ssh-keygen setsid base64 sha256sum visudo ldbsearch ldbmodify ss \
		ip getent od tr install; do
		if ! command -v "$program" >/dev/null 2>&1; then
			missing+=("$program")
		fi
	done
	if ((${#missing[@]} > 0)); then
		fail S1-tools "missing after the prepare: ${missing[*]}"
		return 1
	fi
	pass S1-tools
	return 0
}

# ---- the tree from the bundle (S2) ----------------------------------------

get_tree() {
	local heads branch
	if [[ ! -f $BUNDLE ]]; then
		fail S2-tree "the bundle $BUNDLE is not there"
		return 1
	fi
	heads=$(git bundle list-heads "$BUNDLE" 2>&1)
	if [[ $heads != *refs/* ]]; then
		fail S2-tree "the bundle has no head: $(reason "$heads")"
		return 1
	fi
	branch=$(awk 'NR == 1 { print $2 }' <<<"$heads")
	branch=${branch#refs/heads/}
	if [[ -e $REPO ]]; then
		rm -rf -- "$REPO"
	fi
	if ! git clone -q -b "$branch" "$BUNDLE" "$REPO" >"$WORK/clone.log" 2>&1; then
		fail S2-tree "git clone from the bundle failed: $(tail_reason "$WORK/clone.log")"
		return 1
	fi
	if [[ ! -f $REPO/mcp/pyproject.toml ]]; then
		fail S2-tree "the clone holds no mcp/pyproject.toml"
		return 1
	fi
	if [[ ! -f $REPO/mcp/newton_mcp/ad/collector/newton-ad-samba-write ]]; then
		fail S2-tree "the clone holds no write helper"
		return 1
	fi
	pass S2-tree
	return 0
}

# ---- the wheel of the MCP package in a venv (S3) ----------------------------

install_wheel() {
	if [[ ! -x $VENV_PY ]]; then
		if ! python3 -m venv "$VENV" >"$WORK/venv.log" 2>&1; then
			fail S3-wheel "the venv could not be made: $(tail_reason "$WORK/venv.log")"
			return 1
		fi
	fi
	if ! "$VENV/bin/pip" install --disable-pip-version-check "$REPO/mcp" \
		>"$WORK/pip.log" 2>&1; then
		# The install of the dependencies failed: the setup needs the
		# package and the two modules it imports, nothing else.
		if ! "$VENV/bin/pip" install --disable-pip-version-check --no-deps \
			"$REPO/mcp" >>"$WORK/pip.log" 2>&1; then
			fail S3-wheel "the wheel could not be built: $(tail_reason "$WORK/pip.log")"
			return 1
		fi
		if ! "$VENV/bin/pip" install --disable-pip-version-check \
			'pydantic>=2' 'dnspython>=2.6,<3' >>"$WORK/pip.log" 2>&1; then
			fail S3-wheel "the wheel was built but its modules were not: $(tail_reason "$WORK/pip.log")"
			return 1
		fi
	fi
	if ! "$VENV_PY" -c 'import newton_mcp.ad.setupgen_write, newton_mcp.ad.write.request' \
		>>"$WORK/pip.log" 2>&1; then
		fail S3-wheel "the venv cannot import the setup and the request: $(tail_reason "$WORK/pip.log")"
		return 1
	fi
	# The wheel must carry the write helper: the setup script of the
	# domain embeds it.
	if ! "$VENV_PY" -c 'import newton_mcp.ad.setupgen_write as s, sys; sys.exit(0 if s.SAMBA_WRITE_HELPER_PATH.is_file() else 1)' \
		>>"$WORK/pip.log" 2>&1; then
		fail S3-wheel "the wheel carries no write helper: $(tail_reason "$WORK/pip.log")"
		return 1
	fi
	pass S3-wheel
	return 0
}

# ---- the name of the machine and the realm (S4) -----------------------------

# The address of the machine that the names of the domain point at.
machine_address() {
	local found
	found=$(ip -4 -o addr show scope global 2>/dev/null | awk '{ print $4 }' |
		cut -d/ -f1 | head -n 1)
	if [[ -z $found ]]; then
		found=127.0.0.1
	fi
	printf '%s' "$found"
}

set_hostname() {
	local address
	if command -v hostnamectl >/dev/null 2>&1; then
		hostnamectl set-hostname "$HOST" >"$WORK/hostname.log" 2>&1 || true
	else
		hostname "$HOST" >>"$WORK/hostname.log" 2>&1 || true
	fi
	if [[ $(hostname) != "$HOST" ]]; then
		fail S4-host "the name of the machine is $(hostname) and not $HOST"
		return 1
	fi
	# The names of the controller point at the address of the machine:
	# the helper binds to ldap://<FQDN> and kinit looks for the KDC of
	# the realm at that name.
	address=$(machine_address)
	{
		printf '127.0.0.1\tlocalhost\n'
		printf '%s\t%s %s\n' "$address" "$HOST" "$FQDN"
	} >/etc/hosts
	if ! getent hosts "$FQDN" | grep -qF "$address"; then
		fail S4-host "$FQDN does not resolve to $address"
		return 1
	fi
	# The realm of the KDC: the helper takes a ticket of the keytab of
	# the DC, and kinit has to find the KDC of the realm.
	cat >/etc/krb5.conf <<KRB
[libdefaults]
	default_realm = ${REALM}
	dns_lookup_realm = false
	dns_lookup_kdc = false

[realms]
	${REALM} = {
		kdc = ${FQDN}
		admin_server = ${FQDN}
	}
KRB
	chmod 0644 /etc/krb5.conf
	pass S4-host
	return 0
}

# ---- the throwaway domain (S5) --------------------------------------------

# The domain answers when its own database can be read.
domain_is_up() {
	samba-tool domain info 127.0.0.1 >/dev/null 2>&1
}

# Wait for a port of the machine to answer.
wait_for_port() {
	local port=$1 limit=$2 waited=0
	while ((waited < limit)); do
		if ss -ltn 2>/dev/null | awk '{ print $4 }' | grep -qE ":${port}\$"; then
			return 0
		fi
		sleep 5
		waited=$((waited + 5))
	done
	return 1
}

# The samba package starts smbd, nmbd and winbind, and it ships an
# smb.conf whose server role is 'standalone server': samba-tool refuses
# to provision a domain over that one.  The three services are stopped
# and disabled, and the smb.conf of the package goes aside under a name
# of its own, so that the provision writes one of its own.
prepare_for_provision() {
	systemctl stop smbd nmbd winbind >/dev/null 2>&1 || true
	systemctl disable smbd nmbd winbind >/dev/null 2>&1 || true
	if [[ -f $SMB_CONF ]]; then
		mv -f -- "$SMB_CONF" "$SMB_CONF_PKG"
	fi
}

provision_domain() {
	local cmd=(samba-tool domain provision "--realm=$REALM" "--domain=$NETBIOS"
		--server-role=dc)
	# The samba package starts smbd, nmbd and winbind, and it ships an
	# smb.conf whose server role is 'standalone server': a provision
	# refuses that one.  The three services are stopped and disabled,
	# and the smb.conf of the package goes aside.
	prepare_for_provision
	# samba-tool ignores the password on stdin and sets the admin
	# password of the domain at random, so no password is passed at
	# all: the domain is thrown away and nobody needs that one.
	if timeout 1800 setsid --wait "${cmd[@]}" </dev/null \
		>"$WORK/provision.log" 2>&1; then
		return 0
	fi
	if domain_is_up; then
		return 0
	fi
	# A provision that failed leaves an smb.conf of its own: the
	# retry reads that one, so it goes away first.
	rm -f -- "$SMB_CONF"
	if timeout 1800 setsid --wait "${cmd[@]}" </dev/null \
		>>"$WORK/provision.log" 2>&1; then
		return 0
	fi
	if domain_is_up; then
		return 0
	fi
	fail S5-domain "the domain was not provisioned: $(safe_tail_reason "$WORK/provision.log")"
	return 1
}

start_domain() {
	if ! systemctl enable --now samba-ad-dc.service >"$WORK/samba.log" 2>&1; then
		fail S5-domain "samba-ad-dc did not start: $(tail_reason "$WORK/samba.log")"
		return 1
	fi
	if ! wait_for_port 88 300; then
		fail S5-domain "the KDC of the domain did not answer on port 88"
		return 1
	fi
	if ! wait_for_port 389 300; then
		fail S5-domain "the LDAP of the domain did not answer on port 389"
		return 1
	fi
	if ! samba-tool domain info 127.0.0.1 >"$WORK/domain-info.log" 2>&1; then
		fail S5-domain "the domain cannot be read: $(tail_reason "$WORK/domain-info.log")"
		return 1
	fi
	return 0
}

make_ou_and_user() {
	local ou_dn=$1
	if ! samba-tool ou create "$ou_dn" >"$WORK/ou.log" 2>&1; then
		if ! samba-tool ou list 2>/dev/null | grep -qiF "$ou_dn"; then
			fail S5-domain "the delegated location was not created: $(tail_reason "$WORK/ou.log")"
			return 1
		fi
	fi
	if ! samba-tool user create "$THROWAWAY" --random-password \
		"--userou=OU=Newton" >"$WORK/user.log" 2>&1; then
		if ! samba-tool user create "$THROWAWAY" --random-password \
			"--full-dn=CN=$THROWAWAY,$ou_dn" >>"$WORK/user.log" 2>&1; then
			fail S5-domain "the throwaway user was not created: $(tail_reason "$WORK/user.log")"
			return 1
		fi
	fi
	return 0
}

# ---- the Samba write setup (S6) -------------------------------------------

render_setup() {
	if ! "$VENV_PY" -m newton_mcp.ad.setupgen_write write samba \
		"--domain=$DOMAIN" "--pubkey=$WORK/write_key.pub" \
		"--device=$DC_DEVICE" "--domain-device=$DEVICE" \
		"--host=$FQDN" "--ou=$OU" >"$WORK/setup.sh" 2>"$WORK/setup-render.log"; then
		fail S6-setup "the setup script could not be rendered: $(tail_reason "$WORK/setup-render.log")"
		return 1
	fi
	if [[ ! -s $WORK/setup.sh ]]; then
		fail S6-setup "the setup script is empty"
		return 1
	fi
	return 0
}

run_setup() {
	# The approval passphrase is asked twice by the setup, on a terminal.
	# The run has no terminal at all: setsid gives the setup a session of
	# its own, so getpass reads the passphrase from stdin, and the file of
	# the work directory holds the two lines it asks for.  The passphrase
	# is never echoed and never reaches a command line.
	if ! timeout 1200 setsid --wait bash "$WORK/setup.sh" \
		<"$WORK/approval.passphrase" >"$WORK/setup.log" 2>&1; then
		fail S6-setup "the setup did not finish: $(safe_tail_reason "$WORK/setup.log")"
		return 1
	fi
	if ! grep -qF 'Step 7: the inventory entry' "$WORK/setup.log"; then
		fail S6-setup "the setup did not reach its last step: $(safe_tail_reason "$WORK/setup.log")"
		return 1
	fi
	return 0
}

check_setup_files() {
	local path
	for path in "$HELPER" "$CONFIG_DIR/approval.key" "$CONFIG_DIR/device.txt" \
		"$CONFIG_DIR/ops.keytab"; do
		if [[ ! -f $path ]]; then
			fail S6-setup "$path is not there"
			return 1
		fi
		if [[ $(stat -c %U "$path") != root ]]; then
			fail S6-setup "$path is not owned by root"
			return 1
		fi
	done
	if [[ $(stat -c %U "$CONFIG_DIR") != root ]]; then
		fail S6-setup "$CONFIG_DIR is not owned by root"
		return 1
	fi
	if [[ $(stat -c %U "$TX_DIR") != root ]]; then
		fail S6-setup "$TX_DIR is not owned by root"
		return 1
	fi
	if [[ $(stat -c %a "$CONFIG_DIR/approval.key") != 600 ]]; then
		fail S6-setup "the approval key is not mode 600"
		return 1
	fi
	if [[ $(stat -c %a "$CONFIG_DIR/ops.keytab") != 600 ]]; then
		fail S6-setup "the keytab is not mode 600"
		return 1
	fi
	if [[ $(stat -c %a "$HELPER") != 755 ]]; then
		fail S6-setup "the helper is not mode 755"
		return 1
	fi
	if ! samba-tool user show "$OPS" >/dev/null 2>&1; then
		fail S6-setup "the domain account $OPS is not there"
		return 1
	fi
	return 0
}

# ---- the sweep service and the sweep timer (S7) ---------------------------

check_units() {
	local out rc
	out=$(systemd-analyze verify "$SWEEP_SERVICE" "$SWEEP_TIMER" 2>&1)
	rc=$?
	if ((rc != 0)); then
		fail S7-units "systemd-analyze verify refused the units: $(safe_reason "$out")"
		return 1
	fi
	while IFS= read -r line; do
		printf 'units| %s\n' "$line"
	done <<<"$out"
	if ! systemctl is-enabled newton-ad-sweep.timer >/dev/null 2>&1; then
		fail S7-units "the sweep timer is not enabled"
		return 1
	fi
	if ! systemctl list-timers newton-ad-sweep.timer 2>/dev/null |
		grep -qF 'newton-ad-sweep.timer'; then
		fail S7-units "the sweep timer is not listed"
		return 1
	fi
	# The timer is a unit of the installation, not a transient one: it
	# has to survive the reboot.
	if [[ ! -f $SWEEP_TIMER || ! -f $SWEEP_SERVICE ]]; then
		fail S7-units "the units of the sweep are not on the disk"
		return 1
	fi
	pass S7-units
	return 0
}

# ---- one read request (S8) ------------------------------------------------

read_request() {
	"$PY" - "$DEVICE" "$THROWAWAY" >"$WORK/read-request.json" <<'PY'
import json
import sys

print(json.dumps(
    {
        "v": 1,
        "mode": "read",
        "device": sys.argv[1],
        "verb": "disable",
        "target": {"sam": sys.argv[2]},
    },
    sort_keys=True,
    separators=(",", ":"),
))
PY
}

check_read() {
	local code
	read_request
	if ! helper_request "$(cat -- "$WORK/read-request.json")" "$WORK/read-answer.json"; then
		fail S8-read "the helper refused the read: $(safe_tail_reason "$WORK/helper-stderr.log")"
		return 1
	fi
	if [[ ! -s $WORK/read-answer.json ]]; then
		fail S8-read "the helper answered nothing"
		return 1
	fi
	code=$(json_value "$WORK/read-answer.json" code 2>/dev/null || printf '')
	if [[ $code != ok ]]; then
		fail S8-read "the answer of the helper is '$code' and not 'ok': $(safe_tail_reason "$WORK/helper-stderr.log")"
		return 1
	fi
	pass S8-read
	return 0
}

# ---- the owner and the mode of the paths (S9) -----------------------------

check_modes() {
	local path want got
	for path in "$TX_DIR" "$CONFIG_DIR" "$RUN_DIR"; do
		case $path in
		"$TX_DIR") want='root:root 700' ;;
		"$CONFIG_DIR") want='root:root 755' ;;
		"$RUN_DIR") want='root:root 700' ;;
		esac
		if [[ ! -d $path ]]; then
			fail S9-modes "$path is not there"
			return 1
		fi
		got=$(stat -c '%U:%G %a' "$path")
		if [[ $got != "$want" ]]; then
			fail S9-modes "$path is '$got' and not '$want'"
			return 1
		fi
	done
	pass S9-modes
	return 0
}

# ---- the apply that arms the undo (S10) ----------------------------------

# The apply request, with the token of the key the setup made.  The digest
# and the token are the ones of the request contract
# (newton_mcp.ad.write.request), the way the vector of the contract builds
# them (mcp/tests/ad/write/make_vector.py), and the helper's own digest is
# compared with them, so the two never drift.
build_apply() {
	TXID=$(new_txid)
	"$VENV_PY" - "$DEVICE" "$TXID" "$UNDO_WINDOW" "$HELPER" \
		"$WORK/read-answer.json" "$WORK/apply-request.json" \
		"$CONFIG_DIR/approval.key" \
		>"$WORK/apply-build.log" 2>&1 <<'PY'
import importlib.machinery
import importlib.util
import json
import sys
import time

from newton_mcp.ad.write import request

device, txid, window, helper_path, answer_path, out_path, key_path = sys.argv[1:8]

with open(answer_path, encoding="utf-8") as handle:
    answer = json.load(handle)
ids = answer["ids"]
live = int(answer["live"]["uac"])

# The helper itself, loaded as a module the way its own test loads it
# (mcp/tests/ad/test_samba_write_helper.py): the risk it derives and its
# own digest are the ones of the code that runs on the controller.
loader = importlib.machinery.SourceFileLoader("newton_ad_samba_write", helper_path)
spec = importlib.util.spec_from_loader(loader.name, loader)
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)

now = int(time.time())
payload = {
    "v": 1,
    "mode": "apply",
    "device": device,
    "txid": txid,
    "verb": "disable",
    "target": {
        "guid": ids["guid"],
        "sid": ids["sid"],
        "sam": ids["sam"],
    },
    "before": {"uac": live},
    "after": {"uac": live | 2},
    "window": int(window),
    "risk": helper.derive_risk("disable", answer["facts"]),
    "nbf": now - 60,
    "exp": now + 600,
}
if helper.digest(payload) != request.digest(payload):
    sys.stderr.write("the helper and the request contract do not agree on the digest\n")
    raise SystemExit(1)
with open(key_path, encoding="ascii") as handle:
    key = handle.read().strip()
payload["token"] = request.token(
    key, request.digest(payload), int(payload["nbf"]), int(payload["exp"])
)
with open(out_path, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(payload, sort_keys=True, separators=(",", ":")))
PY
}

check_apply() {
	local code state now undo_at window_sent
	build_apply
	if [[ ! -s $WORK/apply-request.json ]]; then
		fail S10-apply "the apply request was not built: $(safe_tail_reason "$WORK/apply-build.log")"
		return 1
	fi
	# The sweep timer is stopped for the undo of this transaction: the
	# undo that is proved here is the one of the one-shot timer of the
	# helper, not the one of the sweep.
	systemctl stop newton-ad-sweep.timer >/dev/null 2>&1 || true
	if ! helper_request "$(cat -- "$WORK/apply-request.json")" "$WORK/apply-answer.json"; then
		fail S10-apply "the helper refused the apply: $(safe_tail_reason "$WORK/helper-stderr.log")"
		return 1
	fi
	code=$(json_value "$WORK/apply-answer.json" code 2>/dev/null || printf '')
	if [[ $code != ok ]]; then
		fail S10-apply "the answer of the apply is '$code' and not 'ok': $(safe_tail_reason "$WORK/helper-stderr.log")"
		return 1
	fi
	# The window of the undo is the shortest the helper accepts: the
	# helper refuses a window outside its range, so an accepted apply
	# with that window is an apply with the shortest one.
	window_sent=$(json_value "$WORK/apply-request.json" window 2>/dev/null || printf '')
	if [[ $window_sent != "$UNDO_WINDOW" ]]; then
		fail S10-apply "the apply asked for a window of '$window_sent' and not for $UNDO_WINDOW"
		return 1
	fi
	# The deadline of the undo is about that window away, and not the
	# longest one the helper accepts.
	now=$(date +%s)
	undo_at=$(json_value "$WORK/apply-answer.json" undo_at 2>/dev/null || printf '')
	if [[ -z $undo_at ]]; then
		fail S10-apply "the answer of the apply holds no deadline"
		return 1
	fi
	if ((undo_at - now < 100 || undo_at - now > 200)); then
		fail S10-apply "the undo of the transaction is armed for $((undo_at - now)) seconds and not for about $UNDO_WINDOW"
		return 1
	fi
	# The timer of the undo is armed: it is in the list of the timers.
	if ! systemctl list-timers "newton-ad-undo-$TXID.timer" 2>/dev/null |
		grep -qF "newton-ad-undo-$TXID.timer"; then
		fail S10-apply "the timer of the undo is not listed"
		return 1
	fi
	state=$(record_state "$TX_DIR/$TXID.json")
	if [[ $state != armed ]]; then
		fail S10-apply "the record of the transaction reads '$state' and not 'armed'"
		return 1
	fi
	pass S10-apply
	return 0
}

# ---- the undo of the apply (S11) -----------------------------------------

check_undo() {
	local waited=0 state='' journal='' before='' after=''
	while ((waited < 300)); do
		state=$(record_state "$TX_DIR/$TXID.json")
		if [[ $state == undone || $state == undo_failed ]]; then
			break
		fi
		sleep 5
		waited=$((waited + 5))
	done
	if [[ $state != undone ]]; then
		fail S11-undo "the record of the transaction reads '$state' and not 'undone'"
		return 1
	fi
	# The one-shot timer of the helper ran the undo.
	journal=$(journalctl -u "newton-ad-undo-$TXID.service" -b --no-pager 2>/dev/null)
	if [[ -z ${journal//[[:space:]]/} ]]; then
		fail S11-undo "the undo unit of the transaction did not run"
		return 1
	fi
	# The value of the user is back.
	if ! helper_request "$(cat -- "$WORK/read-request.json")" "$WORK/read-answer-2.json"; then
		fail S11-undo "the helper refused the read after the undo: $(safe_tail_reason "$WORK/helper-stderr.log")"
		return 1
	fi
	before=$(json_value "$WORK/read-answer.json" live.uac 2>/dev/null || printf '')
	after=$(json_value "$WORK/read-answer-2.json" live.uac 2>/dev/null || printf '')
	if [[ -z $before || $before != "$after" ]]; then
		fail S11-undo "the value of the user is '$after' and not '$before'"
		return 1
	fi
	systemctl start newton-ad-sweep.timer >/dev/null 2>&1 || true
	pass S11-undo
	return 0
}

# ---- the sweep timer after a reboot (S12) --------------------------------

check_sweep_after_boot() {
	local waited=0 out='' status=''
	while ((waited < 300)); do
		out=$(journalctl -u newton-ad-sweep.service -b --no-pager 2>/dev/null)
		if [[ -n ${out//[[:space:]]/} ]]; then
			break
		fi
		sleep 10
		waited=$((waited + 10))
	done
	if [[ -z ${out//[[:space:]]/} ]]; then
		fail S12-sweep "the sweep service did not run in this boot"
		return 1
	fi
	while IFS= read -r line; do
		printf 'sweep| %s\n' "$line"
	done <<<"$out"
	status=$(systemctl show newton-ad-sweep.service -p ExecMainStatus --value 2>/dev/null)
	if [[ $status != 0 ]]; then
		fail S12-sweep "the sweep service exited with '$status'"
		return 1
	fi
	if ! systemctl list-timers newton-ad-sweep.timer 2>/dev/null |
		grep -qF 'newton-ad-sweep.timer'; then
		fail S12-sweep "the sweep timer is not listed after the boot"
		return 1
	fi
	pass S12-sweep
	return 0
}

# ---- the phases -------------------------------------------------------------

run_s1() {
	section 'S1 the packages and the tools'
	prepare_packages || return 1
	return 0
}

run_s2() {
	section 'S2 the tree from the bundle'
	get_tree || return 1
	return 0
}

run_s3() {
	section 'S3 the wheel in a venv'
	install_wheel || return 1
	return 0
}

run_s4() {
	section 'S4 the name of the machine and the realm'
	set_hostname || return 1
	return 0
}

run_s5() {
	section 'S5 the throwaway domain'
	provision_domain || return 1
	start_domain || return 1
	make_ou_and_user "$OU" || return 1
	pass S5-domain
	return 0
}

run_s6() {
	section 'S6 the Samba write setup'
	render_setup || return 1
	run_setup || return 1
	check_setup_files || return 1
	pass S6-setup
	return 0
}

run_s7() {
	section 'S7 the units of the sweep'
	check_units || return 1
	return 0
}

run_s8() {
	section 'S8 one read request'
	check_read || return 1
	return 0
}

run_s9() {
	section 'S9 the owner and the mode of the paths'
	check_modes || return 1
	return 0
}

run_s10() {
	section 'S10 the apply that arms the undo'
	check_apply || return 1
	return 0
}

run_s11() {
	section 'S11 the undo of the apply'
	check_undo || return 1
	return 0
}

run_s12() {
	section 'S12 the sweep timer after the boot'
	check_sweep_after_boot || return 1
	return 0
}

# The phases run in order and each one runs only when the step it depends
# on succeeded.  The gate is the result of that step, never a value that
# step sets: a value is empty when the step did not run, and the phase
# would then skip its own check for the wrong reason.
run_the_flow() {
	local ready=1

	section 'S1 the packages and the tools'
	if run_s1; then ready=1; else ready=0; fi

	section 'S2 the tree from the bundle'
	if ((ready)); then
		if run_s2; then ready=1; else ready=0; fi
	else
		skip_phase 'there were no tools to clone the tree with' S2-tree
	fi

	section 'S3 the wheel in a venv'
	if ((ready)); then
		if run_s3; then ready=1; else ready=0; fi
	else
		skip_phase 'there was no tree to build the wheel from' S3-wheel
	fi

	section 'S4 the name of the machine and the realm'
	if ((ready)); then
		if run_s4; then ready=1; else ready=0; fi
	else
		skip_phase 'there was no wheel to run the setup with' S4-host
	fi

	section 'S5 the throwaway domain'
	if ((ready)); then
		if run_s5; then ready=1; else ready=0; fi
	else
		skip_phase 'the machine was not ready for the domain' S5-domain
	fi

	section 'S6 the Samba write setup'
	if ((ready)); then
		if run_s6; then ready=1; else ready=0; fi
	else
		skip_phase 'there was no domain to set the write path up on' S6-setup
	fi

	section 'S7 the units of the sweep'
	if ((ready)); then
		if run_s7; then ready=1; else ready=0; fi
	else
		skip_phase 'the write setup did not run' S7-units
	fi

	section 'S8 one read request'
	if ((ready)); then
		if run_s8; then ready=1; else ready=0; fi
	else
		skip_phase 'the helper is not installed' S8-read
	fi

	section 'S9 the owner and the mode of the paths'
	if ((ready)); then
		if run_s9; then ready=1; else ready=0; fi
	else
		skip_phase 'the helper did not answer a read' S9-modes
	fi

	section 'S10 the apply that arms the undo'
	if ((ready)); then
		if run_s10; then ready=1; else ready=0; fi
	else
		skip_phase 'the install of the helper was not checked' S10-apply
	fi

	section 'S11 the undo of the apply'
	if ((ready)); then
		if run_s11; then ready=1; else ready=0; fi
	else
		skip_phase 'no apply was armed' S11-undo
	fi
}

# The unit that runs the phase of the boot, so that the evidence of the
# sweep is in the journal even when nobody runs the script again.
install_after_reboot_unit() {
	local self=$1
	cat >"$AFTER_UNIT" <<UNIT
[Unit]
Description=Newton TP-11: the sweep of the armed changes after the boot
After=network.target

[Service]
Type=oneshot
TimeoutStartSec=900
ExecStart=$self --after-reboot

[Install]
WantedBy=multi-user.target
UNIT
	chmod 0644 "$AFTER_UNIT"
	systemctl daemon-reload >/dev/null 2>&1 || true
	systemctl enable newton-samba-helper-smoke.service >/dev/null 2>&1 || true
	return 0
}

# ---- the run ----------------------------------------------------------------

usage() {
	printf 'usage: %s <git bundle>\n' "${0##*/}" >&2
	printf '       %s --after-reboot\n' "${0##*/}" >&2
}

summary() {
	printf '\nSUMMARY samba-helper-smoke: %d checks, %d passed, %d failed\n' \
		"$CHECKS" "$PASSED" "$FAILED"
}

main() {
	local self phrase
	case ${1:-} in
	--after-reboot)
		MODE=after
		;;
	'')
		usage
		exit 2
		;;
	-*)
		usage
		exit 2
		;;
	*)
		BUNDLE=$1
		;;
	esac
	if ((EUID != 0)); then
		printf 'ERROR: this script runs as root inside the VM\n' >&2
		exit 2
	fi
	cd / || exit 2
	trap cleanup EXIT
	install -d -o root -g root -m 0700 "$WORK"

	if [[ $MODE == after ]]; then
		run_s12 || true
		summary
		if ((FAILED > 0)); then
			exit 1
		fi
		exit 0
	fi

	# The secret of the run: the approval passphrase of the write setup.
	# It is never on a command line.
	umask 077
	# The setup asks for the approval passphrase twice: the file holds the
	# two lines it reads, and both of them are the same passphrase.
	phrase=$(random_secret)
	printf '%s\n%s\n' "$phrase" "$phrase" >"$WORK/approval.passphrase"
	umask 022

	# The key of the write login: the setup installs it as the authorized
	# key of the account, and the smoke never uses it over ssh.
	ssh-keygen -q -t ed25519 -N '' -C 'tp11-smoke' -f "$WORK/write_key" \
		>"$WORK/keygen.log" 2>&1 || true

	run_the_flow || true

	self=$(readlink -f "${BASH_SOURCE[0]}")
	install_after_reboot_unit "$self"

	note 'the sweep of the persistent timer needs a boot of its own: reboot the machine and run this script again with --after-reboot'
	summary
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
