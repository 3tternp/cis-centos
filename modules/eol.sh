# shellcheck shell=bash
# Module: End-of-Life / support-status checks.
# Reference: CIS Controls v8 2.2 (Ensure Authorized Software is Currently Supported),
#            NIST SP 800-53 SA-22 (Unsupported System Components), ISO 27001 A.8.8.
#
# The dates below are vendor "end of maintenance / full support" dates for the OS major release.
# They are a point-in-time snapshot - verify against your vendor's lifecycle page, or override with
# --eol-date YYYY-MM-DD.

eol_lookup() {
	EOL_DATE=""
	if [ -n "${EOL_OVERRIDE:-}" ]; then EOL_DATE=$EOL_OVERRIDE; return; fi
	case "${EOL_ID}:${MAJOR}" in
		centos:6)  EOL_DATE=2020-11-30;;
		centos:7)  EOL_DATE=2024-06-30;;
		centos:8)  EOL_DATE=2021-12-31;;
		centosstream:8)  EOL_DATE=2024-05-31;;
		centosstream:9)  EOL_DATE=2027-05-31;;
		rhel:6)    EOL_DATE=2020-11-30;;   # ELS customers are supported longer
		rhel:7)    EOL_DATE=2024-06-30;;   # ELS add-on extends to 2028-06-30
		rhel:8)    EOL_DATE=2029-05-31;;
		rhel:9)    EOL_DATE=2032-05-31;;
		rhel:10)   EOL_DATE=2035-05-31;;
		rocky:8)   EOL_DATE=2029-05-31;;
		rocky:9)   EOL_DATE=2032-05-31;;
		rocky:10)  EOL_DATE=2035-05-31;;
		almalinux:8)  EOL_DATE=2029-03-01;;
		almalinux:9)  EOL_DATE=2032-05-31;;
		almalinux:10) EOL_DATE=2035-05-31;;
		ol:7)      EOL_DATE=2024-12-31;;
		ol:8)      EOL_DATE=2029-07-31;;
		ol:9)      EOL_DATE=2032-06-30;;
		amzn:2)    EOL_DATE=2026-06-30;;
	esac
	# Fedora: ~13 months of support per release, no static table is kept (always REVIEW).
}

t_eol_supported() {
	eol_lookup
	if [ -z "$EOL_DATE" ]; then
		NOTE="No end-of-life date known for '${DET_NAME:-$DET_ID} ${DET_VER}'. Check the vendor lifecycle page or re-run with --eol-date YYYY-MM-DD."
		return 2
	fi
	local now eol days
	now=$(date +%s); eol=$(date -d "$EOL_DATE" +%s 2>/dev/null) || { NOTE="Cannot parse EOL date $EOL_DATE"; return 2; }
	days=$(( (eol - now) / 86400 ))
	if [ "$days" -lt 0 ]; then
		NOTE="${DET_NAME:-$DET_ID} $DET_VER reached end of life on $EOL_DATE ($(( -days )) days ago). No security patches are published for it."
		SEV_OVERRIDE=critical; return 1
	elif [ "$days" -le 180 ]; then
		NOTE="${DET_NAME:-$DET_ID} $DET_VER reaches end of life on $EOL_DATE (in $days days). Plan the migration now."
		SEV_OVERRIDE=medium; return 1
	fi
	NOTE="${DET_NAME:-$DET_ID} $DET_VER is supported until $EOL_DATE ($days days remaining)."
	return 0
}

t_eol_vault() {
	[ "$EOL_ID" = centos ] || [ "$EOL_ID" = centosstream ] || return 3
	local hits
	hits=$(grep -RHE '^\s*(baseurl|mirrorlist|metalink)\s*=.*(vault\.centos\.org|archive\.kernel\.org/centos)' /etc/yum.repos.d/ 2>/dev/null)
	if [ -n "$hits" ]; then
		NOTE="Repositories point to a frozen archive (vault): the distribution receives no new updates."
		return 1
	fi
	NOTE="No repository points to a frozen CentOS vault/archive."
	return 0
}

t_eol_kernel() {
	local k; k=$(uname -r)
	# Kernel older than the newest installed => handled in UPD-03; here only look for obviously ancient series
	case "$k" in
		2.*|3.*) NOTE="Running kernel $k belongs to a long-unsupported upstream series."; return 1;;
		4.[0-9].*|4.1[0-8].*) [ "${MAJOR:-0}" -ge 8 ] 2>/dev/null && { NOTE="Kernel $k is older than the one shipped with EL$MAJOR."; return 1; };;
	esac
	NOTE="Running kernel: $k"
	return 0
}

run_module_eol() {
	echo; echo "== Module: End-of-Life / support status =="
	local migrate
	migrate='# Preferred: provision a NEW host on a supported release and migrate workloads.
# In-place alternatives (take a full backup / snapshot first, test in staging):
#   CentOS/RHEL/Rocky/Alma 7 -> 8 -> 9 :  Leapp / ELevate
yum install -y https://repo.almalinux.org/elevate/elevate-release-latest-el$(rpm --eval %rhel).noarch.rpm
yum install -y leapp-upgrade leapp-data-almalinux   # or leapp-data-rocky / leapp-data-centos / leapp-data-oraclelinux
leapp preupgrade        # review /var/log/leapp/leapp-report.txt and fix all inhibitors
leapp upgrade && reboot
#   CentOS Linux 8 / Stream -> Rocky : migrate2rocky.sh ; -> RHEL : convert2rhel ; -> Oracle Linux : centos2ol.sh
# If the upgrade cannot happen immediately, buy vendor extended support (e.g. RHEL ELS, TuxCare ELS) and
# isolate the host behind a segmented firewall zone until migrated.'
	newcheck EOL-01 "Operating system release is within its vendor support lifecycle" high "End of Life" \
		"CIS Controls v8 2.2; NIST SP 800-53 SA-22; ISO 27001 A.8.8" \
		"cat /etc/os-release | head -6; cat /etc/redhat-release 2>/dev/null; echo \"today: \$(date -u +%F)\"; uname -r" \
		"$migrate" t_eol_supported
	newcheck EOL-02 "Package repositories do not point to a frozen archive (vault)" high "End of Life" \
		"CIS Controls v8 2.2, 7.3" \
		"grep -RHE '^\s*(baseurl|mirrorlist|metalink)' /etc/yum.repos.d/ 2>/dev/null | head -20" \
		"$migrate" t_eol_vault
	newcheck EOL-03 "Running kernel belongs to a supported series" medium "End of Life" \
		"CIS Controls v8 7.3, 2.2" \
		"uname -r; rpm -q kernel kernel-core 2>/dev/null | head -5" \
		"# Install the vendor kernel of a supported release (see EOL-01) and reboot into it:
yum update -y kernel && reboot" t_eol_kernel
}
