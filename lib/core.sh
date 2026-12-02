# shellcheck shell=bash
# Core helpers: result recording, evidence capture, severity mapping.
# Sourced by centos-cis-check.sh - not meant to be executed directly.

SEQ=0
N_PASS=0; N_FAIL=0; N_REVIEW=0; N_NA=0
F_critical=0; F_high=0; F_medium=0; F_low=0; F_info=0
CAP_OUT=""

have() { command -v "$1" >/dev/null 2>&1; }
bump() { eval "$1=\$(( \${$1:-0} + 1 ))"; }

# capture "<shell command>" [timeout-seconds]  -> sets CAP_OUT (max ~6 KB, ANSI/control stripped)
capture() {
	CAP_OUT=$(LC_ALL=C timeout "${2:-120}" bash -c "$1" 2>&1 | head -c 6000 | tr -d '\000-\010\013-\037')
	[ "${#CAP_OUT}" -ge 5990 ] && CAP_OUT="${CAP_OUT}"$'\n'"... [output truncated]"
	return 0
}

# record ID TITLE STATUS SEVERITY CATEGORY REFERENCE POC_CMD EVIDENCE REMEDIATION [FINDING]
# STATUS: PASS | FAIL | REVIEW | N/A
record() {
	local id=$1 title=$2 status=$3 sev=$4 cat=$5 ref=$6 cmd=$7 out=$8 rem=$9 note=${10:-}
	SEQ=$((SEQ+1))
	local d="$WORK/$SEQ"
	mkdir -p "$d"
	printf '%s' "$id"     >"$d/id"
	printf '%s' "$title"  >"$d/title"
	printf '%s' "$status" >"$d/status"
	printf '%s' "$sev"    >"$d/sev"
	printf '%s' "$cat"    >"$d/cat"
	printf '%s' "$ref"    >"$d/ref"
	printf '%s' "$cmd"    >"$d/cmd"
	printf '%s' "$out"    >"$d/out"
	printf '%s' "$rem"    >"$d/rem"
	printf '%s' "$note"   >"$d/note"
	case "$status" in
		PASS)   bump N_PASS ;;
		FAIL)   bump N_FAIL; bump "F_$sev" ;;
		REVIEW) bump N_REVIEW ;;
		*)      bump N_NA ;;
	esac
	local colour="$NC"
	case "$status" in PASS) colour=$GREEN;; FAIL) colour=$RED;; REVIEW|N/A) colour=$YELLOW;; esac
	printf '%b%-6s%b - %-8s - %s - %s\n' "$colour" "$status" "$NC" "$sev" "$id" "$title"
}

# newcheck ID TITLE SEVERITY CATEGORY REFERENCE POC_CMD REMEDIATION TEST_FUNCTION
# TEST_FUNCTION returns 0=PASS 1=FAIL 2=REVIEW 3=not-applicable (nothing recorded).
# It may set: NOTE (one-line finding), EVID (evidence text; otherwise POC_CMD is executed),
#             SEV_OVERRIDE (dynamic severity).
newcheck() {
	local id=$1 title=$2 sev=$3 cat=$4 ref=$5 poc=$6 rem=$7 fn=$8
	NOTE=""; EVID=""; SEV_OVERRIDE=""
	"$fn"; local rc=$?
	[ $rc -eq 3 ] && return 0
	[ -n "$SEV_OVERRIDE" ] && sev=$SEV_OVERRIDE
	local out=$EVID
	if [ -z "$out" ]; then capture "$poc"; out=$CAP_OUT; fi
	local status=PASS
	case $rc in 1) status=FAIL;; 2) status=REVIEW;; esac
	record "$id" "$title" "$status" "$sev" "$cat" "$ref" "$poc" "$out" "$rem" "$NOTE"
}

# ---------- legacy (test/<ref>.sh) metadata ----------

# Controls that are inherently site-specific; a failing result needs a human decision.
legacy_is_manual() {
	case "$1" in 1.2.1|3.4.2|3.4.3|3.6.4|5.5) return 0;; esac
	return 1
}

# Controls that do not exist / are superseded on EL8+ (CIS RHEL 8/9, Rocky, Alma, Oracle 8/9 benchmarks)
legacy_na_reason() {
	local ref=$1
	[ "${MAJOR:-7}" -ge 8 ] 2>/dev/null || return 1
	case "$ref" in
		2.2.1.2) echo "ntp was removed in EL8+; chrony is the only time daemon (see 2.2.1.3).";;
		3.4.*)   echo "TCP Wrappers were removed in EL8+; use firewalld/nftables rules (see FW-* checks).";;
		3.6.*)   echo "EL8+ uses firewalld/nftables instead of iptables-services; see FW-* checks.";;
		5.2.2)   echo "SSH protocol 1 was removed from OpenSSH; control no longer applies.";;
		*) return 1;;
	esac
}

# Severity model: critical = direct compromise / credential exposure; high = remote attack surface or
# missing core security control; medium = hardening gap; low = defence-in-depth / informational.
legacy_severity() {
	local ref=$1 scored=$2
	case "$ref" in
		6.2.1|6.2.5|5.2.9|6.1.3|6.1.5|2.2.17|2.2.18) echo critical; return;;
		1.2.3|1.6.1.2|1.8|2.2.7|2.2.9|2.2.12|2.2.14|2.2.16|2.2.19|3.6.2|3.6.5|4.1.2|5.2.8|5.2.11|\
		5.2.14|5.3.1|5.3.2|5.3.4|6.1.2|6.1.4|6.2.2|6.2.3|6.2.4|6.2.15|1.6.1.1|1.4.2|2.2.10|2.2.8|2.2.6|2.2.5|2.2.13) echo high; return;;
		1.7.*|1.1.18|1.1.19|1.1.20|4.3|6.1.13|6.1.14|2.1.1|2.1.2|2.1.3|2.1.4|2.1.5|2.2.21|2.3.*|3.3.*|3.5.*) echo low; return;;
	esac
	[ "$scored" = "No" ] && { echo low; return; }
	case "$ref" in 5.2.*|5.3.*|5.4.*|3.2.*|3.1.*|1.5.*|4.1.*|6.1.*|6.2.*) echo medium; return;; esac
	echo medium
}

# Read-only "proof of concept" command that displays the live configuration the control is about.
legacy_poc() {
	local ref=$1 fs svc
	case "$ref" in
		1.1.1.1) fs=cramfs;; 1.1.1.2) fs=freevxfs;; 1.1.1.3) fs=jffs2;; 1.1.1.4) fs=hfs;;
		1.1.1.5) fs=hfsplus;; 1.1.1.6) fs=squashfs;; 1.1.1.7) fs=udf;; 1.1.1.8) fs=vfat;;
		3.5.1) fs=dccp;; 3.5.2) fs=sctp;; 3.5.3) fs=rds;; 3.5.4) fs=tipc;;
	esac
	if [ -n "${fs:-}" ]; then
		echo "modprobe -n -v $fs 2>&1; echo '--- loaded modules:'; lsmod | grep -w $fs || echo '(not loaded)'"; return
	fi
	case "$ref" in
		1.1.2) echo "findmnt -n /tmp || echo '/tmp is NOT a separate mount point'";;
		1.1.3|1.1.4|1.1.5) echo "findmnt -n -o TARGET,SOURCE,OPTIONS /tmp || echo '/tmp is NOT a separate mount point'";;
		1.1.6) echo "findmnt -n /var || echo '/var is NOT a separate mount point'";;
		1.1.7) echo "findmnt -n /var/tmp || echo '/var/tmp is NOT a separate mount point'";;
		1.1.8|1.1.9|1.1.10) echo "findmnt -n -o TARGET,SOURCE,OPTIONS /var/tmp || echo '/var/tmp is NOT a separate mount point'";;
		1.1.11) echo "findmnt -n /var/log || echo '/var/log is NOT a separate mount point'";;
		1.1.12) echo "findmnt -n /var/log/audit || echo '/var/log/audit is NOT a separate mount point'";;
		1.1.13) echo "findmnt -n /home || echo '/home is NOT a separate mount point'";;
		1.1.14) echo "findmnt -n -o TARGET,SOURCE,OPTIONS /home || echo '/home is NOT a separate mount point'";;
		1.1.15|1.1.16|1.1.17) echo "findmnt -n -o TARGET,SOURCE,OPTIONS /dev/shm";;
		1.1.21) echo "df --local -P 2>/dev/null | awk 'NR>1{print \$6}' | xargs -I{} find {} -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null | head -20";;
		1.2.3) echo "grep -H '^gpgcheck' /etc/yum.conf /etc/dnf/dnf.conf /etc/yum.repos.d/* 2>/dev/null";;
		1.3.1) echo "rpm -q aide";;
		1.4.1) echo "stat -c '%n mode=%a owner=%U:%G' /boot/grub2/grub.cfg /boot/grub2/user.cfg /boot/efi/EFI/*/grub.cfg 2>&1";;
		1.5.1) echo "grep -RHE '^\s*\*\s+hard\s+core' /etc/security/limits.conf /etc/security/limits.d 2>&1; sysctl fs.suid_dumpable";;
		1.5.3) echo "sysctl kernel.randomize_va_space";;
		1.6.1.2) echo "getenforce 2>&1; sestatus 2>&1 | head -6";;
		1.6.2) echo "rpm -q libselinux";;
		1.7.1.5) echo "stat -c '%n mode=%a owner=%U:%G' /etc/issue";;
		1.8) echo "(dnf -q check-update --security || yum -q check-update --security) 2>&1 | tail -25";;
		2.2.3) svc="avahi-daemon";; 2.2.4) svc="cups";; 2.2.5) svc="dhcpd";; 2.2.6) svc="slapd";;
		2.2.7) svc="nfs-server rpcbind";; 2.2.8) svc="named";; 2.2.9) svc="vsftpd";; 2.2.10) svc="httpd";;
		2.2.11) svc="dovecot";; 2.2.12) svc="smb";; 2.2.13) svc="squid";; 2.2.14) svc="snmpd";;
		2.2.16) svc="ypserv";; 2.2.17) svc="rsh.socket rlogin.socket rexec.socket";; 2.2.18) svc="telnet.socket";;
		2.2.19) svc="tftp.socket";; 2.2.20) svc="rsyncd";; 2.2.21) svc="ntalk";; 2.1.7) svc="xinetd";;
		4.1.2) svc="auditd";; 4.2.1.1) svc="rsyslog";; 5.1.1) svc="crond";;
	esac
	if [ -n "${svc:-}" ]; then
		echo "for s in $svc; do echo \"\$s: enabled=\$(systemctl is-enabled \$s 2>&1) active=\$(systemctl is-active \$s 2>&1)\"; done"; return
	fi
	case "$ref" in
		2.3.1) echo "rpm -q ypbind";; 2.3.2) echo "rpm -q rsh";; 2.3.3) echo "rpm -q talk";;
		2.3.4) echo "rpm -q telnet";; 2.3.5) echo "rpm -q openldap-clients";;
		3.1.1) echo "sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding";;
		3.1.2) echo "sysctl net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects";;
		3.2.1) echo "sysctl net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route";;
		3.2.2) echo "sysctl net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects";;
		3.2.3) echo "sysctl net.ipv4.conf.all.secure_redirects net.ipv4.conf.default.secure_redirects";;
		3.2.4) echo "sysctl net.ipv4.conf.all.log_martians net.ipv4.conf.default.log_martians";;
		3.2.5) echo "sysctl net.ipv4.icmp_echo_ignore_broadcasts";;
		3.2.6) echo "sysctl net.ipv4.icmp_ignore_bogus_error_responses";;
		3.2.7) echo "sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter";;
		3.2.8) echo "sysctl net.ipv4.tcp_syncookies";;
		3.6.1) echo "rpm -q iptables";;
		3.6.2) echo "iptables -S 2>&1 | grep -E '^-P'";;
		5.1.2) echo "stat -c '%n mode=%a owner=%U:%G' /etc/crontab";;
		5.2.1) echo "stat -c '%n mode=%a owner=%U:%G' /etc/ssh/sshd_config";;
		5.2.2) echo "sshd -T 2>&1 | grep -i '^protocol' || echo 'protocol directive not present (OpenSSH >= 7.4 only speaks protocol 2)'";;
		5.2.3) echo "sshd -T 2>&1 | grep -Ei '^loglevel'";;
		5.2.4) echo "sshd -T 2>&1 | grep -Ei '^x11forwarding'";;
		5.2.5) echo "sshd -T 2>&1 | grep -Ei '^maxauthtries'";;
		5.2.6) echo "sshd -T 2>&1 | grep -Ei '^ignorerhosts'";;
		5.2.7) echo "sshd -T 2>&1 | grep -Ei '^hostbasedauthentication'";;
		5.2.8) echo "sshd -T 2>&1 | grep -Ei '^permitrootlogin'";;
		5.2.9) echo "sshd -T 2>&1 | grep -Ei '^permitemptypasswords'";;
		5.2.10) echo "sshd -T 2>&1 | grep -Ei '^permituserenvironment'";;
		5.2.11) echo "sshd -T 2>&1 | grep -Ei '^macs'";;
		5.2.12) echo "sshd -T 2>&1 | grep -Ei '^(clientaliveinterval|clientalivecountmax)'";;
		5.2.13) echo "sshd -T 2>&1 | grep -Ei '^logingracetime'";;
		5.2.14) echo "sshd -T 2>&1 | grep -Ei '^(allowusers|allowgroups|denyusers|denygroups)' || echo 'no AllowUsers/AllowGroups/DenyUsers/DenyGroups configured'";;
		5.2.15) echo "sshd -T 2>&1 | grep -Ei '^banner'";;
		5.3.4) echo "grep -HE 'sha512|yescrypt' /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/login.defs 2>&1";;
		5.4.1.1) echo "grep -H '^PASS_MAX_DAYS' /etc/login.defs";;
		5.4.1.2) echo "grep -H '^PASS_MIN_DAYS' /etc/login.defs";;
		5.4.1.3) echo "grep -H '^PASS_WARN_AGE' /etc/login.defs";;
		5.4.1.4) echo "useradd -D | grep INACTIVE";;
		5.4.3) echo "grep '^root:' /etc/passwd";;
		5.4.4) echo "grep -RHn 'umask' /etc/bashrc /etc/profile /etc/profile.d 2>/dev/null | head -20";;
		5.6) echo "grep -HE '^\s*auth\s+(required|requisite)\s+pam_wheel' /etc/pam.d/su || echo 'pam_wheel not enforced in /etc/pam.d/su'";;
		6.1.2) echo "stat -c '%n mode=%a owner=%U:%G' /etc/passwd";;
		6.1.3) echo "stat -c '%n mode=%a owner=%U:%G' /etc/shadow";;
		6.1.4) echo "stat -c '%n mode=%a owner=%U:%G' /etc/group";;
		6.1.5) echo "stat -c '%n mode=%a owner=%U:%G' /etc/gshadow";;
		6.1.6) echo "stat -c '%n mode=%a owner=%U:%G' /etc/passwd-";;
		6.1.7) echo "stat -c '%n mode=%a owner=%U:%G' /etc/shadow-";;
		6.1.8) echo "stat -c '%n mode=%a owner=%U:%G' /etc/group-";;
		6.1.9) echo "stat -c '%n mode=%a owner=%U:%G' /etc/gshadow-";;
		6.1.10) echo "df --local -P 2>/dev/null | awk 'NR>1{print \$6}' | xargs -I{} find {} -xdev -type f -perm -0002 2>/dev/null | head -20";;
		6.2.1) echo "awk -F: '(\$2==\"\"){print \$1\" has an EMPTY password field\"}' /etc/shadow";;
		6.2.5) echo "awk -F: '(\$3==0){print \$1\" uid=\"\$3}' /etc/passwd";;
		*) echo "";;
	esac
}

# Remediation text for a legacy control: shipped remediate/ script or a pointer to the benchmark.
legacy_remediation() {
	local ref=$1 title=$2 f="$SCRIPT_DIR/remediate/remediate_${ref}.sh"
	if [ -f "$f" ]; then
		grep -vE '^\s*(#!|# \*\* AUTO|# [0-9]+(\.[0-9]+)* - )' "$f" | sed '/./,$!d'
	else
		printf '# No automated remediation script is shipped for CIS %s.\n# Follow the "Remediation" section of that control in: %s\n# Control: %s\n' \
			"$ref" "${BENCH_LABEL:-the CIS benchmark for your OS}" "$title"
	fi
}
