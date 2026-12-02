# cis-rhel-audit (formerly centos-cis-benchmark)

CIS benchmark and security-posture audit for **Red Hat family Linux**: CentOS, Rocky Linux, AlmaLinux,
RHEL, Oracle Linux and other RHEL-based distributions. It runs read-only checks and writes an
**HTML report** (optionally JSON) in which every check has:

| Field | Meaning |
|---|---|
| ID / name | CIS section number or module check ID (`EOL-01`, `UPD-01`, `AV-01`, `FW-01` ...) |
| Status | `PASS`, `FAIL`, `REVIEW` (site-specific, decide manually) or `N/A` (control does not exist on that OS version) |
| Severity | `critical` / `high` / `medium` / `low` |
| Evidence / POC | the exact read-only command and its live output on your host, so the finding can be reproduced |
| Remediation | copy-paste commands (from the CIS benchmark / vendor best practice) |
| Reference | CIS benchmark section, CIS Controls v8, NIST SP 800-53, ISO 27001, PCI-DSS where relevant |

## How to run

```bash
git clone https://github.com/3tternp/cis-centos
cd cis-centos
sudo bash centos-cis-check.sh
```

Without options an interactive menu asks which OS profile to audit against (CentOS / Rocky / AlmaLinux /
RHEL / Oracle Linux / other RHEL-based / auto-detect). Everything can also be scripted:

```bash
sudo bash centos-cis-check.sh --os rocky --yes --report /root/audit.html --json /root/audit.json
sudo bash centos-cis-check.sh --os rhel --modules eol,updates,firewall   # only some modules
sudo bash centos-cis-check.sh --skip legacy                              # skip the long CIS control run
sudo bash centos-cis-check.sh --help
```

The report is written to `./cis-report-<host>-<timestamp>.html` (mode 600; it contains host configuration
details). It is a single self-contained file with search, status/severity/category filters and a copy button
for remediation commands. It works offline and prints cleanly.

## Modules (all optional: `--modules` / `--skip`)

| Module | What it checks |
|---|---|
| `legacy` | The original ~220 CIS controls (`test/*.sh`). Controls that do not exist on EL8+ (ntp, TCP Wrappers, iptables-services, SSH protocol) are reported `N/A` there |
| `eol` | OS release vs. vendor end-of-life date (`EOL-01`), frozen vault repositories (`EOL-02`), kernel series (`EOL-03`) |
| `updates` | Pending security errata by severity, pending package updates, reboot required, patch age, automatic updates, RHEL subscription |
| `antimalware` | AV / EDR present (ClamAV, maldet, rkhunter, CrowdStrike, SentinelOne, Defender, Sophos, Carbon Black, Trend Micro, Trellix, Symantec, Cortex XDR), running, signatures <= 7 days, scheduled scan, rootkit detection |
| `firewall` | firewalld / nftables / iptables: active, enabled at boot, single utility, default-deny, clear-text/high-risk services exposed, rules for every listening port, IPv6 parity, denied-packet logging |

### End-of-life dates
`modules/eol.sh` holds a point-in-time table of vendor end-of-maintenance dates (CentOS 6/7/8, Stream 8/9,
RHEL 6-10, Rocky 8-10, Alma 8-10, Oracle 7-9). Verify them against your vendor's lifecycle page and
update the table when new releases ship; use `--eol-date YYYY-MM-DD` for a distribution not in the table.
A RHEL system with an Extended Life-cycle Support subscription is still reported as past the standard date.

### Severity model
`critical` direct compromise or credential exposure (empty passwords, extra UID 0, EOL OS, critical errata
pending) - `high` remotely reachable exposure or missing core control (no firewall, no AV, root SSH login) -
`medium` hardening gap - `low` defence in depth / informational.

## Benchmark mapping and limitations
* The per-control scripts in `test/` and `remediate/` were written for the **CIS CentOS Linux 7** benchmark.
  On EL8/EL9 only the controls listed above are version-adjusted; other controls still run with the CentOS 7
  logic and the report labels the baseline as the benchmark of the profile you selected
  (e.g. *CIS Rocky Linux 9*). Treat EL8+ legacy results as a strong indicator, not a certified CIS result,
  and use the new modules (`firewall`, `updates`, ...) for the version-aware checks.
* This tool is not a CIS-CAT replacement and is not a CIS-certified assessment tool.
* The checks `1.2.1`, `3.4.2`, `3.4.3`, `3.6.4` and `5.5` depend on site configuration and are reported as `REVIEW`
  when the automatic test cannot pass them.
* Evidence is captured read-only. Selecting a profile that differs from `/etc/os-release` is allowed (a warning is shown).

## Remediation
Remediation commands are shown in the report and the original scripts are in `remediate/`. Use them at your own
risk: SSH, PAM and firewall changes can lock you out, so keep out-of-band access, test in staging and have a
rollback plan (snapshot/backup) before applying them.

## Layout
```
centos-cis-check.sh   entry point: options, OS profile, orchestration, console summary
lib/core.sh           result recording, evidence capture, severity + POC maps for the CIS controls
lib/controls.sh       the CIS control list (id, title, scored, profile)
lib/report.sh         HTML / JSON writers
modules/*.sh          eol, updates, antimalware, firewall
test/ remediate/      per-control audit and remediation scripts
```

## Acknowledgement
* https://github.com/haxorof/centos-bench-security
