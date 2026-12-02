#!/bin/bash
# CIS + security-posture audit for Red Hat family Linux (CentOS, Rocky, AlmaLinux, RHEL, Oracle Linux, ...)
#
#   sudo bash centos-cis-check.sh                       # interactive: pick the OS, HTML report is written
#   sudo bash centos-cis-check.sh --os rocky --yes      # non-interactive
#   sudo bash centos-cis-check.sh --help
#
TOOL_VERSION="2.0.0"
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

usage() {
cat <<USAGE
CIS Benchmark & security posture audit - Red Hat family  (v$TOOL_VERSION)

Usage: sudo bash $(basename "$0") [options]

  --os <name>          OS profile: centos | centos-stream | rocky | alma | rhel | oracle | other | auto
                       (omit for an interactive menu; 'auto' trusts /etc/os-release)
  --os-version <N>     Major version to audit against (default: detected)
  --modules <list>     Comma list of: legacy,eol,updates,antimalware,firewall   (default: all)
  --skip <list>        Modules to skip (same names)
  --report <file>      HTML report path   (default: ./cis-report-<host>-<date>.html)
  --json <file>        Also write the results as JSON
  --no-report          Console output only
  --eol-date <date>    Override the end-of-life date (YYYY-MM-DD) for unknown/custom distributions
  --yes, -y            Never prompt (use detected OS when --os is not given)
  --no-color           Disable colours
  --os-release-file F  Read OS identity from F instead of /etc/os-release (testing)
  -h, --help           This help

Modules
  legacy       ~230 CIS benchmark controls (test/ directory)
  eol          Operating-system end-of-life / vendor support status
  updates      Pending security errata, patch age, reboot required, auto-update, subscription
  antimalware  AV / EDR / ClamAV / rkhunter presence, running state, signature age, scheduled scan
  firewall     firewalld / nftables / iptables: active, boot, default-deny, risky exposure, open ports
USAGE
}

# ------------------------------------------------------------------ options
OS_CHOICE=""; OS_VERSION_OVERRIDE=""; MODULES="legacy,eol,updates,antimalware,firewall"; SKIP=""
REPORT=""; JSON=""; NO_REPORT=0; ASSUME_YES=0; NOCOLOR=0; OSREL=/etc/os-release; EOL_OVERRIDE=""
while [ $# -gt 0 ]; do
	case "$1" in
		--os) OS_CHOICE=${2:-}; shift;;
		--os-version) OS_VERSION_OVERRIDE=${2:-}; shift;;
		--modules) MODULES=${2:-}; shift;;
		--skip) SKIP=${2:-}; shift;;
		--report) REPORT=${2:-}; shift;;
		--json) JSON=${2:-}; shift;;
		--no-report) NO_REPORT=1;;
		--eol-date) EOL_OVERRIDE=${2:-}; shift;;
		--yes|-y) ASSUME_YES=1;;
		--no-color) NOCOLOR=1;;
		--os-release-file) OSREL=${2:-}; shift;;
		-h|--help) usage; exit 0;;
		*) echo "Unknown option: $1" >&2; usage >&2; exit 2;;
	esac
	shift
done

if [ "$(id -u)" -ne 0 ]; then echo "You must run this script as root"; exit 1; fi

if [ "$NOCOLOR" = 0 ] && [ -t 1 ]; then
	RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
else RED=''; GREEN=''; YELLOW=''; NC=''; fi

WORK=$(mktemp -d /tmp/cisaudit.XXXXXX) || exit 1
trap 'rm -rf "$WORK"' EXIT

# shellcheck source=lib/core.sh
. "$SCRIPT_DIR/lib/core.sh"
. "$SCRIPT_DIR/lib/report.sh"
for m in eol updates antimalware firewall; do . "$SCRIPT_DIR/modules/$m.sh"; done

# ------------------------------------------------------------------ OS identity
DET_ID=""; DET_NAME=""; DET_VER=""; DET_LIKE=""
if [ -r "$OSREL" ]; then
	DET_ID=$(. "$OSREL"; echo "${ID:-}")
	DET_NAME=$(. "$OSREL"; echo "${NAME:-}")
	DET_VER=$(. "$OSREL"; echo "${VERSION_ID:-}")
	DET_LIKE=$(. "$OSREL"; echo "${ID_LIKE:-}")
elif [ -r /etc/redhat-release ]; then
	DET_NAME=$(cat /etc/redhat-release); DET_ID=$(echo "$DET_NAME" | awk '{print tolower($1)}')
	DET_VER=$(grep -oE '[0-9]+(\.[0-9]+)*' /etc/redhat-release | head -1)
fi
DET_ID=$(echo "$DET_ID" | tr 'A-Z' 'a-z')
case "$DET_NAME" in *Stream*) DET_STREAM=1;; *) DET_STREAM=0;; esac
RHEL_LIKE=0
case " $DET_ID $DET_LIKE " in *" rhel "*|*" centos "*|*" fedora "*|*" rocky "*|*" almalinux "*|*" ol "*|*" amzn "*) RHEL_LIKE=1;; esac
[ -f /etc/redhat-release ] && [ "$OSREL" = /etc/os-release ] && RHEL_LIKE=1

# ------------------------------------------------------------------ OS selection (interactive)
if [ -z "$OS_CHOICE" ] && [ "$ASSUME_YES" = 0 ] && [ -t 0 ] && [ -t 1 ]; then
	echo "CIS Benchmark & security posture audit (v$TOOL_VERSION)"
	echo "Detected system: ${DET_NAME:-unknown} ${DET_VER}"
	echo
	echo "Select the operating system profile to audit against:"
	echo "  1) CentOS (Linux 7/8, Stream 8/9)"
	echo "  2) Rocky Linux"
	echo "  3) AlmaLinux"
	echo "  4) Red Hat Enterprise Linux (RHEL)"
	echo "  5) Oracle Linux"
	echo "  6) Other Red Hat based (Fedora, Amazon Linux, EuroLinux, ...)"
	echo "  7) Auto-detect from /etc/os-release  [default]"
	printf "Choice [7]: "
	read -r ans
	case "${ans:-7}" in
		1) OS_CHOICE=centos;; 2) OS_CHOICE=rocky;; 3) OS_CHOICE=alma;; 4) OS_CHOICE=rhel;;
		5) OS_CHOICE=oracle;; 6) OS_CHOICE=other;; *) OS_CHOICE=auto;;
	esac
fi
[ -z "$OS_CHOICE" ] && OS_CHOICE=auto
OS_CHOICE=$(echo "$OS_CHOICE" | tr 'A-Z' 'a-z')
if [ "$OS_CHOICE" = auto ]; then
	case "$DET_ID" in
		centos) [ "$DET_STREAM" = 1 ] && OS_CHOICE=centos-stream || OS_CHOICE=centos;;
		rocky) OS_CHOICE=rocky;; almalinux) OS_CHOICE=alma;; rhel) OS_CHOICE=rhel;; ol) OS_CHOICE=oracle;;
		*) OS_CHOICE=other;;
	esac
fi

MAJOR=${OS_VERSION_OVERRIDE:-${DET_VER%%.*}}
case "$MAJOR" in ''|*[!0-9]*) MAJOR=7;; esac
case "$OS_CHOICE" in
	centos)        PROFILE_OS=centos; PROFILE_LABEL="CentOS Linux $MAJOR"; EOL_ID=centos
	               BENCH_LABEL="CIS CentOS Linux $MAJOR Benchmark"; BENCH_SHORT="CentOS $MAJOR";;
	centos-stream) PROFILE_OS=centos; PROFILE_LABEL="CentOS Stream $MAJOR"; EOL_ID=centosstream
	               BENCH_LABEL="CIS CentOS Stream $MAJOR Benchmark"; BENCH_SHORT="CentOS Stream $MAJOR";;
	rocky)         PROFILE_OS=rocky; PROFILE_LABEL="Rocky Linux $MAJOR"; EOL_ID=rocky
	               BENCH_LABEL="CIS Rocky Linux $MAJOR Benchmark"; BENCH_SHORT="Rocky $MAJOR";;
	alma|almalinux) PROFILE_OS=alma; PROFILE_LABEL="AlmaLinux $MAJOR"; EOL_ID=almalinux
	               BENCH_LABEL="CIS AlmaLinux OS $MAJOR Benchmark"; BENCH_SHORT="AlmaLinux $MAJOR";;
	rhel|redhat)   PROFILE_OS=rhel; PROFILE_LABEL="Red Hat Enterprise Linux $MAJOR"; EOL_ID=rhel
	               BENCH_LABEL="CIS Red Hat Enterprise Linux $MAJOR Benchmark"; BENCH_SHORT="RHEL $MAJOR";;
	oracle|ol)     PROFILE_OS=oracle; PROFILE_LABEL="Oracle Linux $MAJOR"; EOL_ID=ol
	               BENCH_LABEL="CIS Oracle Linux $MAJOR Benchmark"; BENCH_SHORT="Oracle Linux $MAJOR";;
	other|*)       PROFILE_OS=other; PROFILE_LABEL="Other Red Hat based (${DET_NAME:-unknown} $MAJOR)"; EOL_ID=${DET_ID:-other}
	               BENCH_LABEL="CIS Red Hat Enterprise Linux $MAJOR Benchmark (closest match)"; BENCH_SHORT="RHEL $MAJOR";;
esac
[ "$OS_CHOICE" = other ] && [ "$DET_ID" = centos ] && [ "$DET_STREAM" = 1 ] && EOL_ID=centosstream

# enabled modules
mod_on() {
	case ",$MODULES," in *",$1,"*) ;; *) return 1;; esac
	case ",$SKIP," in *",$1,"*) return 1;; esac
	return 0
}

HOST=$(hostname)
echo "CIS Benchmark & security posture audit v$TOOL_VERSION"
echo
echo "hostname  : $HOST"
echo "time      : $(date)"
echo "detected  : ${DET_NAME:-unknown} ${DET_VER:-?}"
echo "profile   : $PROFILE_LABEL  ->  $BENCH_LABEL"
echo "modules   : $MODULES${SKIP:+  (skipping: $SKIP)}"
if [ "$RHEL_LIKE" = 0 ]; then
	echo
	echo "WARNING: this system does not look Red Hat based (ID=${DET_ID:-?}). Package, service and"
	echo "         path checks are written for the RHEL family and many results will be meaningless."
fi
if [ -n "$DET_ID" ] && [ "$RHEL_LIKE" = 1 ]; then
	case "$OS_CHOICE:$DET_ID" in
		centos:centos|centos-stream:centos|rocky:rocky|alma:almalinux|rhel:rhel|oracle:ol|other:*) ;;
		*) echo; echo "NOTE: you selected '$OS_CHOICE' but /etc/os-release reports '$DET_ID'. The selected profile is used for"
		   echo "      benchmark labelling and end-of-life lookup; checks still run against the real system.";;
	esac
fi
echo =================================================================================

# ------------------------------------------------------------------ legacy CIS controls
test_wrapper() {
	local ref=$1 msg=$2 score=$3 server=$4 workstation=$5
	local sev; sev=$(legacy_severity "$ref" "$score")
	local cat; cat="CIS $(echo "$ref" | awk -F. '{print $1}') - $(case ${ref%%.*} in 1) echo "Initial Setup";; 2) echo "Services";; 3) echo "Network Configuration";; 4) echo "Logging and Auditing";; 5) echo "Access, Authentication and Authorization";; 6) echo "System Maintenance";; esac)"
	local poc; poc=$(legacy_poc "$ref")
	local rem; rem=$(legacy_remediation "$ref" "$msg")
	local reference="$BENCH_LABEL, section $ref ($(case "$score" in Yes) echo Scored;; *) echo Not Scored;; esac); profile: $server / $workstation"
	local na; na=$(legacy_na_reason "$ref")

	if [ -n "$na" ]; then
		record "$ref" "$msg" "N/A" "$sev" "$cat" "$reference" "" "" "" "$na"
		return
	fi
	if [ ! -f "$SCRIPT_DIR/test/${ref}.sh" ]; then
		record "$ref" "$msg" "REVIEW" "$sev" "$cat" "$reference" "" "No automated test shipped for this control: verify manually." "$rem" "No automated test available."
		return
	fi

	# totals for the baseline scores
	local pre; [ "$score" = Yes ] && pre=score || pre=noscore
	[ "$server" = Server1 ] && bump "${pre}_server1_total"
	[ "$server" = Server1 ] || [ "$server" = Server2 ] && bump "${pre}_server2_total"
	[ "$workstation" = Workstation1 ] && bump "${pre}_workstation1_total"
	[ "$workstation" = Workstation1 ] || [ "$workstation" = Workstation2 ] && bump "${pre}_workstation2_total"

	# Write the whole trace to a file so the test always runs to completion (a "| head -c" pipe would
	# close early and kill the test with SIGPIPE, turning a pass into exit 141); keep only a prefix.
	local trace rc tf="$WORK/trace.$$"
	( cd "$SCRIPT_DIR" && LC_ALL=C PS4='+ ' timeout 300 bash -x "./test/${ref}.sh" >"$tf" 2>&1 )
	rc=$?
	trace=$(head -c 4000 "$tf" | tr -d '\000-\010\013-\037')
	rm -f "$tf"
	local out="" cmd=""
	if [ -n "$poc" ]; then capture "$poc" 60; out=$CAP_OUT; cmd=$poc
	else cmd="bash -x ./test/${ref}.sh; echo \"exit=\$?\""; out="$trace
exit=$rc"; fi

	if [ "$rc" -eq 0 ]; then
		[ "$server" = Server1 ] && bump "${pre}_server1_ok"
		[ "$server" = Server1 ] || [ "$server" = Server2 ] && bump "${pre}_server2_ok"
		[ "$workstation" = Workstation1 ] && bump "${pre}_workstation1_ok"
		[ "$workstation" = Workstation1 ] || [ "$workstation" = Workstation2 ] && bump "${pre}_workstation2_ok"
		record "$ref" "$msg" PASS "$sev" "$cat" "$reference" "$cmd" "$out" "$rem" "Control satisfied (test/${ref}.sh exit 0)."
	elif legacy_is_manual "$ref"; then
		record "$ref" "$msg" REVIEW "$sev" "$cat" "$reference" "$cmd" "$out" "$rem" "Site-specific control: the automated test cannot decide, review the evidence manually."
	else
		record "$ref" "$msg" FAIL "$sev" "$cat" "$reference" "$cmd" "$out" "$rem" "Control NOT satisfied (test/${ref}.sh exit $rc)."
	fi
}

if mod_on legacy; then
	echo; echo "== Module: CIS benchmark controls =="
	# the control list is kept identical to the original tool; extracted from the previous script revision
	. "$SCRIPT_DIR/lib/controls.sh"
fi
mod_on eol         && run_module_eol
mod_on updates     && run_module_updates
mod_on antimalware && run_module_antimalware
mod_on firewall    && run_module_firewall

# ------------------------------------------------------------------ summary
echo
echo "================================ Results ================================"
printf "Passed %s | Failed %s | Review %s | N/A %s\n" "$N_PASS" "$N_FAIL" "$N_REVIEW" "$N_NA"
printf "Failed by severity: critical %s | high %s | medium %s | low %s\n" "$F_critical" "$F_high" "$F_medium" "$F_low"
if mod_on legacy; then
	echo
	echo "Scored (Server)";            echo "  Server 1      = ${score_server1_ok:-0} / ${score_server1_total:-0}";  echo "  Server 2      = ${score_server2_ok:-0} / ${score_server2_total:-0}"
	echo "Scored (Workstation)";       echo "  Workstation 1 = ${score_workstation1_ok:-0} / ${score_workstation1_total:-0}"; echo "  Workstation 2 = ${score_workstation2_ok:-0} / ${score_workstation2_total:-0}"
	echo "Not Scored (Server)";        echo "  Server 1      = ${noscore_server1_ok:-0} / ${noscore_server1_total:-0}";  echo "  Server 2      = ${noscore_server2_ok:-0} / ${noscore_server2_total:-0}"
	echo "Not Scored (Workstation)";   echo "  Workstation 1 = ${noscore_workstation1_ok:-0} / ${noscore_workstation1_total:-0}"; echo "  Workstation 2 = ${noscore_workstation2_ok:-0} / ${noscore_workstation2_total:-0}"
fi

if [ "$NO_REPORT" = 0 ]; then
	[ -n "$REPORT" ] || REPORT="$PWD/cis-report-${HOST}-$(date +%Y%m%d-%H%M%S).html"
	write_html "$REPORT" && { chmod 600 "$REPORT" 2>/dev/null; echo; echo "HTML report : $REPORT"; }
fi
if [ -n "$JSON" ]; then write_json "$JSON" && { chmod 600 "$JSON" 2>/dev/null; echo "JSON report : $JSON"; }; fi
exit 0
