# shellcheck shell=bash
# Module: System (host) firewall checks.
# Reference: CIS RHEL/CentOS/Rocky/Alma 8-9 Benchmark section 3.4 (Firewall configuration),
#            CIS CentOS 7 Benchmark section 3.6 (Firewall configuration), CIS Controls v8 4.4 & 4.5,
#            NIST SP 800-53 SC-7, SC-7(5) (deny by default), PCI-DSS 1.2/1.3.

FW_PRIMARY=none      # firewalld | nftables | iptables | none
FW_ZONES=""
FW_ALLOWED=""        # newline list of "port/proto" or "start-end/proto" opened by the firewall (firewalld)
FW_RULES_TXT=""      # raw ruleset text (nft/iptables)

fw_detect() {
	local ipt nft
	ipt=$(iptables -S 2>/dev/null); nft=$(nft list ruleset 2>/dev/null)
	if have firewall-cmd && systemctl is-active --quiet firewalld 2>/dev/null; then
		FW_PRIMARY=firewalld
		FW_ZONES=$(firewall-cmd --get-active-zones 2>/dev/null | grep -vE '^\s' )
	elif printf '%s' "$nft" | grep -q 'hook input'; then
		FW_PRIMARY=nftables; FW_RULES_TXT=$nft
	elif [ -n "$ipt" ] && { printf '%s' "$ipt" | grep -qE '^-A ' || ! printf '%s' "$ipt" | grep -q '^-P INPUT ACCEPT'; }; then
		FW_PRIMARY=iptables; FW_RULES_TXT=$ipt
	fi
}

# expand all services/ports opened in active zones -> FW_ALLOWED + FW_OPEN_TXT (human readable)
fw_expand_firewalld() {
	FW_ALLOWED=""; FW_OPEN_TXT=""
	local z svc ports
	for z in $FW_ZONES; do
		FW_OPEN_TXT="$FW_OPEN_TXT
zone $z: services=[$(firewall-cmd --zone="$z" --list-services 2>/dev/null)] ports=[$(firewall-cmd --zone="$z" --list-ports 2>/dev/null)]"
		for svc in $(firewall-cmd --zone="$z" --list-services 2>/dev/null); do
			ports=$(firewall-cmd --permanent --service="$svc" --get-ports 2>/dev/null || firewall-cmd --service="$svc" --get-ports 2>/dev/null)
			FW_ALLOWED="$FW_ALLOWED
$(printf '%s\n' $ports)"
		done
		FW_ALLOWED="$FW_ALLOWED
$(firewall-cmd --zone="$z" --list-ports 2>/dev/null | tr ' ' '\n')"
	done
}

fw_port_allowed() { # port proto
	local p=$1 pr=$2 line a b
	case $FW_PRIMARY in
		firewalld)
			while read -r line; do
				[ -z "$line" ] && continue
				[ "${line##*/}" = "$pr" ] || continue
				line=${line%/*}
				if [[ $line == *-* ]]; then a=${line%-*}; b=${line#*-}; [ "$p" -ge "$a" ] && [ "$p" -le "$b" ] && return 0
				elif [ "$line" = "$p" ]; then return 0; fi
			done <<<"$FW_ALLOWED"
			return 1;;
		nftables|iptables)
			printf '%s\n' "$FW_RULES_TXT" | grep -E "dports?[^a-z]*\b${p}\b" | grep -qiE 'accept' && return 0
			return 1;;
	esac
	return 1
}

t_fw_active() {
	EVID="detected active backend: $FW_PRIMARY
firewalld : $(systemctl is-active firewalld 2>&1) / $(systemctl is-enabled firewalld 2>&1)
nftables  : $(systemctl is-active nftables 2>&1) / $(systemctl is-enabled nftables 2>&1)
iptables  : $(systemctl is-active iptables 2>&1) / $(systemctl is-enabled iptables 2>&1)  (iptables-services)
$(have iptables && iptables -S 2>&1 | head -12)"
	if [ "$FW_PRIMARY" = none ]; then
		NOTE="No host firewall is active: no firewalld service and no loaded nftables/iptables filtering rules. All listening services are exposed."
		return 1
	fi
	NOTE="Active host firewall: $FW_PRIMARY"
	return 0
}

t_fw_boot() {
	[ "$FW_PRIMARY" = none ] && return 3
	local unit
	case $FW_PRIMARY in firewalld) unit=firewalld;; nftables) unit=nftables;; iptables) unit=iptables;; esac
	if systemctl is-enabled --quiet "$unit" 2>/dev/null; then NOTE="$unit.service is enabled at boot."; return 0; fi
	NOTE="$FW_PRIMARY rules are loaded but $unit.service is NOT enabled: the firewall is lost on reboot."
	return 1
}

t_fw_single() {
	local n=0 act=""
	systemctl is-active --quiet firewalld 2>/dev/null && { n=$((n+1)); act="$act firewalld"; }
	systemctl is-active --quiet nftables  2>/dev/null && { n=$((n+1)); act="$act nftables"; }
	systemctl is-active --quiet iptables  2>/dev/null && { n=$((n+1)); act="$act iptables-services"; }
	EVID="active firewall services:${act:- none}"
	[ "$n" -le 1 ] && { NOTE="At most one firewall configuration utility is active."; return 0; }
	NOTE="Multiple firewall utilities are active ($act ): their rule sets conflict and the effective policy is unpredictable."
	return 1
}

# Prints "chain <name>(policy accept) " for every nftables input-hook chain whose policy is accept and
# whose LAST rule is not an unconditional drop/reject. A drop rule that matches only a port/source
# (e.g. "tcp dport 23 drop") is conditional filtering, not default-deny.
nft_input_chains_without_default_deny() {
	printf '%s\n' "$1" | awk '
		/^[ \t]*table /            { t=$2 "/" $3; next }
		/^[ \t]*chain /            { c=t "/" $2; last[c]=""; next }
		/^[ \t]*type .*hook input/ { if ($0 ~ /policy accept/) acc[c]=1; next }
		/^[ \t]*type /             { next }
		/^[ \t]*}/                 { next }
		NF                         { last[c]=$0 }
		END {
			for (k in acc) {
				r=last[k]
				gsub(/^[ \t]+|[ \t]+$/, "", r)
				gsub(/counter( packets [0-9]+ bytes [0-9]+)?[ ]*/, "", r)
				gsub(/log( prefix "[^"]*")?( level [a-z]+)?[ ]*/, "", r)
				if (r !~ /^(drop|reject)( with .*)?$/) printf "chain %s(policy accept) ", k
			}
		}'
}

t_fw_default_deny() {
	[ "$FW_PRIMARY" = none ] && { NOTE="No firewall active, so no default-deny policy exists."; EVID="(no firewall)"; return 1; }
	local bad="" z t
	case $FW_PRIMARY in
	firewalld)
		EVID="default zone: $(firewall-cmd --get-default-zone 2>&1)
active zones:
$(firewall-cmd --get-active-zones 2>&1)"
		for z in $FW_ZONES; do
			t=$(firewall-cmd --permanent --zone="$z" --get-target 2>/dev/null)
			EVID="$EVID
zone $z target=$t"
			{ [ "$z" = trusted ] || [ "$t" = ACCEPT ]; } && bad="$bad $z(target=$t)"
		done
		[ "$(firewall-cmd --get-default-zone 2>/dev/null)" = trusted ] && bad="$bad default-zone=trusted";;
	nftables)
		EVID=$(printf '%s\n' "$FW_RULES_TXT" | grep -E 'hook (input|forward)')
		bad=$(nft_input_chains_without_default_deny "$FW_RULES_TXT");;
	iptables)
		EVID="$(iptables -S INPUT 2>&1)"
		local pol last
		pol=$(iptables -S INPUT 2>/dev/null | head -1)
		last=$(iptables -S INPUT 2>/dev/null | tail -1)
		case "$pol" in *DROP|*REJECT) ;; *) printf '%s' "$last" | grep -qE -- '-j (DROP|REJECT)$' || bad="INPUT chain policy is not DROP/REJECT: $pol";; esac;;
	esac
	if [ -n "$bad" ]; then NOTE="Inbound traffic is not denied by default:$bad"; return 1; fi
	NOTE="Inbound traffic is denied by default ($FW_PRIMARY)."
	return 0
}

FW_RISKY_RE='(^|[^0-9])(21|23|69|111|135|139|445|512|513|2049|3389|59[0-9][0-9])/(tcp|udp)'
t_fw_risky() {
	[ "$FW_PRIMARY" = none ] && return 3
	local hits=""
	case $FW_PRIMARY in
	firewalld)
		fw_expand_firewalld
		EVID="$FW_OPEN_TXT"
		local s
		for z in $FW_ZONES; do
			for s in $(firewall-cmd --zone="$z" --list-services 2>/dev/null); do
				case $s in telnet|ftp|tftp|nfs|nfs3|rpc-bind|mountd|samba|vnc-server|ms-wbt|rsyncd) hits="$hits $s(zone $z)";; esac
			done
		done
		hits="$hits $(printf '%s\n' "$FW_ALLOWED" | grep -E "^(21|23|69|111|135|139|445|512|513|2049|3389|59[0-9][0-9])/" | tr '\n' ' ')";;
	nftables|iptables)
		EVID=$(printf '%s\n' "$FW_RULES_TXT" | grep -E 'dports?' | grep -iE 'accept' | head -30)
		hits=$(printf '%s\n' "$FW_RULES_TXT" | grep -iE 'accept' | grep -E "dports?[^a-z]*\b(21|23|69|111|135|139|445|512|513|2049|3389|59[0-9][0-9])\b" | head -5 | tr '\n' ';');;
	esac
	hits=$(echo "$hits" | xargs)
	if [ -n "$hits" ]; then NOTE="Firewall exposes clear-text or high-risk services: $hits"; return 1; fi
	NOTE="No high-risk legacy services (telnet, ftp, tftp, rsh, NFS/RPC, SMB, RDP, VNC) are opened."
	return 0
}

t_fw_listening() {
	[ "$FW_PRIMARY" = none ] && return 3
	have ss || return 3
	[ "$FW_PRIMARY" = firewalld ] && fw_expand_firewalld
	local missing="" line proto addr port
	while read -r proto addr; do
		port=${addr##*:}
		case "$addr" in 127.*|\[::1\]*|::1*|"localhost"*) continue;; esac
		case "$port" in ''|*[!0-9]*) continue;; esac
		[ "$port" = 68 ] && continue    # dhcp client
		fw_port_allowed "$port" "$proto" || missing="$missing $port/$proto"
	done < <(ss -H -ltnu 2>/dev/null | awk '{p=($1=="tcp")?"tcp":"udp"; print p, $5}' | sort -u)
	EVID="\$ ss -H -ltnu (non-loopback)
$(ss -H -ltnu 2>/dev/null | awk '$5 !~ /^127\.|^\[::1\]|^::1/ {print $1, $5}' | sort -u | head -30)

ports opened by $FW_PRIMARY: $(printf '%s\n' "$FW_ALLOWED" | tr '\n' ' ')"
	missing=$(echo "$missing" | xargs)
	if [ -n "$missing" ]; then NOTE="Listening socket(s) with no explicit firewall rule: $missing (verify the service is meant to be reachable, otherwise stop it)."; return 1; fi
	NOTE="Every non-loopback listening port has an explicit firewall rule."
	return 0
}

t_fw_ipv6() {
	[ "$FW_PRIMARY" = iptables ] || return 3
	ip -6 addr show scope global 2>/dev/null | grep -q inet6 || return 3
	have ip6tables || { NOTE="IPv6 is active but ip6tables is not installed."; return 1; }
	EVID="$(ip6tables -S 2>&1 | head -15)"
	ip6tables -S INPUT 2>/dev/null | head -1 | grep -qE 'DROP|REJECT' && { NOTE="IPv6 default-deny policy present."; return 0; }
	NOTE="IPv6 is enabled but the ip6tables INPUT policy is ACCEPT: IPv6 traffic bypasses the IPv4 firewall."
	return 1
}

t_fw_logdenied() {
	[ "$FW_PRIMARY" = firewalld ] || return 3
	local v; v=$(firewall-cmd --get-log-denied 2>/dev/null)
	EVID="firewall-cmd --get-log-denied -> $v"
	[ "$v" != off ] && [ -n "$v" ] && { NOTE="Denied packets are logged ($v)."; return 0; }
	NOTE="Dropped/rejected packets are not logged, port scans and probing leave no trace."
	return 1
}

run_module_firewall() {
	echo; echo "== Module: System firewall =="
	fw_detect
	newcheck FW-01 "Host firewall is installed and active" high "Firewall" \
		"CIS ${BENCH_SHORT} 3.4 / 3.6 (Firewall Configuration); CIS Controls v8 4.4, 4.5; NIST SP 800-53 SC-7; PCI-DSS 1.4" \
		"systemctl is-active firewalld nftables iptables; firewall-cmd --state 2>&1; nft list ruleset 2>&1 | head -15; iptables -S 2>&1 | head" \
		"${PKG:-yum} install -y firewalld
systemctl unmask firewalld
systemctl enable --now firewalld
firewall-cmd --permanent --add-service=ssh      # keep your management access BEFORE tightening anything else
firewall-cmd --reload && firewall-cmd --list-all" t_fw_active
	newcheck FW-02 "Firewall is enabled at boot (persistent)" high "Firewall" \
		"CIS ${BENCH_SHORT} 3.4.1.x (service enabled); NIST SP 800-53 SC-7" \
		"systemctl is-enabled firewalld nftables iptables 2>&1" \
		"systemctl enable firewalld            # or: systemctl enable nftables / iptables
firewall-cmd --runtime-to-permanent    # persist rules created at runtime" t_fw_boot
	newcheck FW-03 "A single firewall configuration utility is in use" medium "Firewall" \
		"CIS RHEL 8/9 Benchmark 3.4.1.2 \"Ensure a single firewall configuration utility is in use\"" \
		"systemctl is-active firewalld nftables iptables ip6tables 2>&1" \
		"# keep firewalld, disable the competing ones
systemctl disable --now nftables iptables ip6tables 2>/dev/null
systemctl mask nftables iptables ip6tables
systemctl enable --now firewalld" t_fw_single
	newcheck FW-04 "Default policy denies inbound traffic (default deny)" high "Firewall" \
		"CIS ${BENCH_SHORT} 3.4 / 3.6.2 (default deny firewall policy); NIST SP 800-53 SC-7(5); PCI-DSS 1.3" \
		"firewall-cmd --get-default-zone; firewall-cmd --get-active-zones; for z in \$(firewall-cmd --get-zones); do echo \"\$z: \$(firewall-cmd --permanent --zone=\$z --get-target)\"; done 2>&1; iptables -S INPUT 2>&1 | head -3" \
		"# firewalld
firewall-cmd --set-default-zone=public
firewall-cmd --permanent --zone=public --set-target=default     # unmatched traffic is rejected
firewall-cmd --permanent --zone=public --add-service=ssh && firewall-cmd --reload
# iptables (allow SSH + established/loopback FIRST, or you lock yourself out):
#   iptables -A INPUT -i lo -j ACCEPT; iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
#   iptables -A INPUT -p tcp --dport 22 -j ACCEPT; iptables -P INPUT DROP; iptables -P FORWARD DROP
#   service iptables save
# nftables: 'chain input { type filter hook input priority 0; policy drop; ... }'" t_fw_default_deny
	newcheck FW-05 "Firewall does not expose clear-text / high-risk services" high "Firewall" \
		"CIS Controls v8 4.4, 4.5, 12.2; NIST SP 800-53 CM-7, SC-7; PCI-DSS 1.3, 2.2.5" \
		"for z in \$(firewall-cmd --get-active-zones | grep -v '^ '); do echo \"zone \$z: \$(firewall-cmd --zone=\$z --list-services) | ports: \$(firewall-cmd --zone=\$z --list-ports)\"; done 2>&1" \
		"# remove each exposed service / port (replace the examples):
firewall-cmd --permanent --remove-service=telnet
firewall-cmd --permanent --remove-service=ftp
firewall-cmd --permanent --remove-port=2049/tcp
firewall-cmd --reload
# prefer SSH/SFTP/HTTPS; restrict remaining admin ports with a source filter:
firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=10.0.0.0/8 service name=ssh accept'" t_fw_risky
	newcheck FW-06 "Firewall rules exist for all open (listening) ports" medium "Firewall" \
		"CIS ${BENCH_SHORT} 3.4 / 3.6.5 (firewall rules exist for all open ports); CIS Controls v8 4.4" \
		"ss -H -ltnu | awk '{print \$1, \$5}' | sort -u; firewall-cmd --list-all 2>&1 | grep -E 'services|ports'" \
		"# open only what is required, e.g. for HTTPS, or stop the unneeded service:
firewall-cmd --permanent --add-service=https && firewall-cmd --reload
systemctl disable --now <unneeded-service>
ss -tulpn          # identify which process owns the port" t_fw_listening
	newcheck FW-07 "IPv6 firewall policy matches IPv4 (default deny)" high "Firewall" \
		"CIS ${BENCH_SHORT} 3.6.x (ip6tables); CIS RHEL 3.4.x; NIST SP 800-53 SC-7" \
		"ip -6 addr show scope global; ip6tables -S 2>&1 | head" \
		"ip6tables -A INPUT -i lo -j ACCEPT
ip6tables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
ip6tables -A INPUT -p tcp --dport 22 -j ACCEPT
ip6tables -P INPUT DROP && ip6tables -P FORWARD DROP
service ip6tables save" t_fw_ipv6
	newcheck FW-08 "Firewall logs denied packets" low "Firewall" \
		"CIS Controls v8 8.2, 13.3; NIST SP 800-53 AU-2, SI-4" \
		"firewall-cmd --get-log-denied" \
		"firewall-cmd --set-log-denied=unicast     # or 'all'
journalctl -k | grep -i REJECT" t_fw_logdenied
}
