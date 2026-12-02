# shellcheck shell=bash
# Module: Security-update / patch status.
# Reference: CIS Benchmark 1.2.x/1.9 (updates, patches and additional security software),
#            CIS Controls v8 7.3/7.4 (Perform Automated Operating System / Application Patch Management),
#            NIST SP 800-40 Rev.4, NIST SP 800-53 SI-2.

upd_init() {
	PKG=""
	if have dnf; then PKG=dnf; elif have yum; then PKG=yum; fi
	SEC_RC=; SEC_OUT=; ALL_RC=; ALL_OUT=; ADV_OUT=
	[ -z "$PKG" ] && return
	echo "   (querying package metadata with $PKG - this can take a minute)"
	SEC_OUT=$(timeout 300 $PKG -q check-update --security 2>&1); SEC_RC=$?
	ADV_OUT=$(timeout 300 $PKG -q updateinfo list security 2>/dev/null)
	ALL_OUT=$(timeout 300 $PKG -q check-update 2>&1); ALL_RC=$?
}

t_upd_security() {
	[ -n "$PKG" ] || { NOTE="Neither dnf nor yum found: not a RPM/yum based system."; return 2; }
	local crit imp mod low
	crit=$(printf '%s\n' "$ADV_OUT" | grep -c 'Critical/Sec')
	imp=$(printf '%s\n' "$ADV_OUT" | grep -c 'Important/Sec')
	mod=$(printf '%s\n' "$ADV_OUT" | grep -c 'Moderate/Sec')
	low=$(printf '%s\n' "$ADV_OUT" | grep -c 'Low/Sec')
	EVID="\$ $PKG check-update --security   (exit code $SEC_RC; 100 = updates pending)
$SEC_OUT

\$ $PKG updateinfo list security   (advisories: critical=$crit important=$imp moderate=$mod low=$low)
$(printf '%s\n' "$ADV_OUT" | head -40)"
	case $SEC_RC in
		0)
			NOTE="No pending security advisories reported by $PKG."
			if [ -z "$ADV_OUT" ] && { [ "$EOL_ID" = centos ] || [ "$EOL_ID" = centosstream ]; }; then
				NOTE="$NOTE NOTE: CentOS does not publish errata metadata, so this query cannot see security fixes - rely on UPD-02."
			fi
			return 0;;
		100)
			if   [ "$crit" -gt 0 ]; then SEV_OVERRIDE=critical
			elif [ "$imp"  -gt 0 ]; then SEV_OVERRIDE=high
			else SEV_OVERRIDE=medium; fi
			local n; n=$(printf '%s\n' "$ADV_OUT" | grep -c '/Sec')
			NOTE="Security updates are pending: $crit critical, $imp important, $mod moderate, $low low advisories (${n} total)."
			return 1;;
		*)
			NOTE="Could not query update metadata (exit $SEC_RC): repository unreachable, no subscription or no network."
			return 2;;
	esac
}

t_upd_all() {
	[ -n "$PKG" ] || return 3
	EVID="\$ $PKG check-update   (exit code $ALL_RC)
$(printf '%s\n' "$ALL_OUT" | head -40)"
	case $ALL_RC in
		0) NOTE="All installed packages are up to date."; return 0;;
		100)
			local n; n=$(printf '%s\n' "$ALL_OUT" | grep -cE '^[A-Za-z0-9_.+-]+\.[A-Za-z0-9_]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+')
			NOTE="$n package(s) have updates available."
			[ "$n" -gt 50 ] && SEV_OVERRIDE=high
			return 1;;
		*) NOTE="Could not query update metadata (exit $ALL_RC)."; return 2;;
	esac
}

t_upd_reboot() {
	if have needs-restarting; then
		EVID=$(needs-restarting -r 2>&1); local rc=$?
		EVID="\$ needs-restarting -r   (exit code $rc; 1 = reboot required)
$EVID"
		if [ $rc -eq 1 ]; then NOTE="A reboot is required to activate installed updates (kernel/glibc/systemd)."; return 1; fi
		NOTE="No reboot required."; return 0
	fi
	local latest running; running=$(uname -r)
	latest=$(rpm -q kernel-core kernel --qf '%{INSTALLTIME} %{VERSION}-%{RELEASE}.%{ARCH}\n' 2>/dev/null | grep -E '^[0-9]+ ' | sort -n | tail -1 | awk '{print $2}')
	EVID="running kernel : $running
newest install: ${latest:-unknown}"
	[ -z "$latest" ] && { NOTE="Cannot determine installed kernels (install yum-utils/dnf-utils for needs-restarting)."; return 2; }
	if [ "$running" != "$latest" ]; then NOTE="Running kernel differs from the newest installed kernel: reboot required."; return 1; fi
	NOTE="Running kernel is the newest installed kernel."; return 0
}

t_upd_age() {
	have rpm || return 3
	local last now days
	last=$(rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -1)
	[ -n "$last" ] || { NOTE="rpm database not readable."; return 2; }
	now=$(date +%s); days=$(( (now - last) / 86400 ))
	if [ "$days" -gt 90 ]; then SEV_OVERRIDE=high; NOTE="Last package install/update was $days days ago."; return 1; fi
	if [ "$days" -gt 30 ]; then SEV_OVERRIDE=medium; NOTE="Last package install/update was $days days ago (policy: <= 30 days)."; return 1; fi
	NOTE="Last package install/update was $days days ago."; return 0
}

t_upd_auto() {
	[ -n "$PKG" ] || return 3
	local en
	en=$(systemctl is-enabled dnf-automatic-install.timer 2>/dev/null)
	if [ "$en" = enabled ]; then NOTE="dnf-automatic-install.timer is enabled."; return 0; fi
	if [ "$(systemctl is-enabled dnf-automatic.timer 2>/dev/null)" = enabled ] && grep -qiE '^\s*apply_updates\s*=\s*(yes|true|1|on)' /etc/dnf/automatic.conf 2>/dev/null; then
		NOTE="dnf-automatic.timer is enabled with apply_updates=yes."; return 0
	fi
	if [ "$(systemctl is-enabled yum-cron 2>/dev/null)" = enabled ] && grep -qiE '^\s*apply_updates\s*=\s*(yes|true|1|on)' /etc/yum/yum-cron.conf 2>/dev/null; then
		NOTE="yum-cron is enabled with apply_updates=yes."; return 0
	fi
	NOTE="No automatic security-update mechanism (dnf-automatic / yum-cron) is enabled. Acceptable only if a patch-management tool (Satellite, Ansible, Uyuni...) patches this host."
	return 1
}

t_upd_rhsub() {
	[ "$DET_ID" = rhel ] || return 3
	have subscription-manager || { NOTE="subscription-manager not installed."; return 1; }
	EVID=$(subscription-manager status 2>&1)
	if printf '%s' "$EVID" | grep -qi 'Overall Status: Current'; then NOTE="System is registered and entitled."; return 0; fi
	NOTE="System is not registered / entitlement is not current, it cannot receive RHEL updates."; return 1
}

run_module_updates() {
	echo; echo "== Module: Security update status =="
	upd_init
	local yq; yq=${PKG:-yum}
	newcheck UPD-01 "No pending security updates (errata)" high "Security Updates" \
		"CIS ${BENCH_SHORT} 1.9 / 1.8; CIS Controls v8 7.3, 7.4; NIST SP 800-53 SI-2" \
		"$yq -q updateinfo list security; $yq -q check-update --security; echo \"exit=\$? (100 = updates pending)\"" \
		"$yq -y update --security           # apply security errata only
# or apply everything:   $yq -y update
# then reboot if required (see UPD-03):   needs-restarting -r || reboot" t_upd_security
	newcheck UPD-02 "All installed packages are up to date" medium "Security Updates" \
		"CIS Controls v8 7.3; NIST SP 800-40r4" \
		"$yq -q check-update; echo \"exit=\$? (100 = updates pending)\"" \
		"$yq -y update" t_upd_all
	newcheck UPD-03 "No reboot pending after updates (running kernel/libraries are current)" medium "Security Updates" \
		"CIS Controls v8 7.3; NIST SP 800-53 SI-2" \
		"needs-restarting -r; uname -r; rpm -q kernel-core kernel 2>/dev/null | tail -3" \
		"$yq -y install yum-utils     # provides needs-restarting (dnf-utils on EL8+)
needs-restarting -s                 # list services to restart
systemctl reboot                    # schedule within the maintenance window" t_upd_reboot
	newcheck UPD-04 "System was patched in the last 30 days" medium "Security Updates" \
		"CIS Controls v8 7.4 (monthly patch cycle); NIST SP 800-40r4" \
		"rpm -qa --last | head -5; $yq history list 2>/dev/null | head -8" \
		"$yq -y update && systemctl reboot" t_upd_age
	newcheck UPD-05 "Automatic / unattended security updates are configured" low "Security Updates" \
		"CIS Controls v8 7.4; NIST SP 800-40r4" \
		"systemctl list-unit-files 'dnf-automatic*' 'yum-cron*' 2>&1; grep -H apply_updates /etc/dnf/automatic.conf /etc/yum/yum-cron.conf 2>/dev/null" \
		"# EL8/EL9:
dnf install -y dnf-automatic
sed -i 's/^apply_updates *=.*/apply_updates = yes/; s/^upgrade_type *=.*/upgrade_type = security/' /etc/dnf/automatic.conf
systemctl enable --now dnf-automatic-install.timer
# EL7:
# yum install -y yum-cron && sed -i 's/^apply_updates *=.*/apply_updates = yes/' /etc/yum/yum-cron.conf && systemctl enable --now yum-cron" t_upd_auto
	newcheck UPD-06 "RHEL system is registered and entitled to receive updates" high "Security Updates" \
		"Red Hat subscription lifecycle; CIS Controls v8 7.3" \
		"subscription-manager status" \
		"subscription-manager register --username <user> --auto-attach
subscription-manager refresh && subscription-manager status" t_upd_rhsub
}
