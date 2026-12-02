# shellcheck shell=bash
# HTML + JSON report generation. Reads the per-check files written by record() in $WORK.

hesc() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'; }
hs()   { printf '%s' "$1" | hesc; }
jesc() { tr -d '\000-\010\013-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' | awk 'BEGIN{ORS="\\n"}{print}' | sed 's/\\n$//'; }
js()   { printf '%s' "$1" | jesc; }

srank() { case $1 in FAIL) echo 0;; REVIEW) echo 1;; PASS) echo 2;; *) echo 3;; esac; }
vrank() { case $1 in critical) echo 0;; high) echo 1;; medium) echo 2;; low) echo 3;; *) echo 4;; esac; }

sorted_checks() {
	local i
	for i in $(seq 1 "$SEQ"); do
		printf '%s %s %s\n' "$(srank "$(cat "$WORK/$i/status")")" "$(vrank "$(cat "$WORK/$i/sev")")" "$i"
	done | sort -n -k1,1 -k2,2 -k3,3 | awk '{print $3}'
}

write_json() {
	local out=$1 i first=1
	{
		printf '{\n  "tool": "cis-rhel-audit",\n  "version": "%s",\n' "$TOOL_VERSION"
		printf '  "host": "%s",\n  "generated": "%s",\n' "$(js "$HOST")" "$(date -u +%FT%TZ)"
		printf '  "os": {"id": "%s", "name": "%s", "version": "%s", "profile": "%s", "benchmark": "%s"},\n' \
			"$(js "$DET_ID")" "$(js "$DET_NAME")" "$(js "$DET_VER")" "$(js "$PROFILE_OS")" "$(js "$BENCH_LABEL")"
		printf '  "summary": {"pass": %s, "fail": %s, "review": %s, "not_applicable": %s, "failed_by_severity": {"critical": %s, "high": %s, "medium": %s, "low": %s}},\n' \
			"$N_PASS" "$N_FAIL" "$N_REVIEW" "$N_NA" "$F_critical" "$F_high" "$F_medium" "$F_low"
		printf '  "results": [\n'
		for i in $(sorted_checks); do
			[ $first = 1 ] || printf ',\n'; first=0
			printf '    {"id": "%s", "title": "%s", "status": "%s", "severity": "%s", "category": "%s", "reference": "%s", "finding": "%s", "poc_command": "%s", "evidence": "%s", "remediation": "%s"}' \
				"$(js "$(cat "$WORK/$i/id")")" "$(js "$(cat "$WORK/$i/title")")" "$(cat "$WORK/$i/status")" "$(cat "$WORK/$i/sev")" \
				"$(js "$(cat "$WORK/$i/cat")")" "$(js "$(cat "$WORK/$i/ref")")" "$(js "$(cat "$WORK/$i/note")")" \
				"$(js "$(cat "$WORK/$i/cmd")")" "$(js "$(cat "$WORK/$i/out")")" "$(js "$(cat "$WORK/$i/rem")")"
		done
		printf '\n  ]\n}\n'
	} >"$out"
}

write_html() {
	local out=$1 i total scored pct
	scored=$((N_PASS + N_FAIL)); total=$((scored + N_REVIEW + N_NA))
	pct=0; [ "$scored" -gt 0 ] && pct=$(( N_PASS * 100 / scored ))
	local cats; cats=$(for i in $(seq 1 "$SEQ"); do cat "$WORK/$i/cat"; echo; done | sort -u | sed '/^$/d')
	{
cat <<'HTMLHEAD'
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
HTMLHEAD
		printf '<title>CIS Audit Report - %s</title>\n' "$(hs "$HOST")"
cat <<'HTMLCSS'
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c2330;--muted:#5d6878;--line:#dfe3ea;--pass:#1a7f46;--fail:#c62828;--review:#b26a00;--na:#6b7280;
--critical:#8e1b1b;--high:#d84315;--medium:#b7791f;--low:#2b6cb0;--info:#6b7280;--code:#0f172a;--codefg:#d6e2f5;--accent:#2457c5}
@media (prefers-color-scheme:dark){:root{--bg:#10141b;--card:#181e28;--fg:#e6eaf1;--muted:#98a3b5;--line:#2a3342;--pass:#4cc38a;--fail:#ff6b6b;--review:#f0b24a;--na:#8a93a3;
--critical:#ff7b7b;--high:#ff9a62;--medium:#f0c060;--low:#6fa8ff;--info:#8a93a3;--code:#0a0d12;--codefg:#cfe0ff;--accent:#7aa2ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:20px 16px 60px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:26px 0 10px}
.sub{color:var(--muted);margin-bottom:16px}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.tile b{display:block;font-size:26px;line-height:1.1}.tile span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.t-pass b{color:var(--pass)}.t-fail b{color:var(--fail)}.t-review b{color:var(--review)}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
table.meta{border-collapse:collapse;width:100%}table.meta td{padding:4px 8px;border-bottom:1px solid var(--line);vertical-align:top}table.meta td:first-child{color:var(--muted);width:200px}
.bar{display:flex;height:14px;border-radius:7px;overflow:hidden;background:var(--line);margin:8px 0}
.bar i{display:block;height:100%}
.legend{display:flex;gap:14px;flex-wrap:wrap;color:var(--muted);font-size:12px}
.legend em{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;font-style:normal}
.controls{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:10px 0;position:sticky;top:0;background:var(--bg);padding:8px 0;z-index:5}
.controls input,.controls select,.controls button{font:inherit;padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg)}
.controls input{min-width:220px;flex:1}
.controls button.on{background:var(--accent);color:#fff;border-color:var(--accent)}
details.chk{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--na);border-radius:8px;margin:6px 0}
details.chk[data-status=FAIL]{border-left-color:var(--fail)}details.chk[data-status=PASS]{border-left-color:var(--pass)}details.chk[data-status=REVIEW]{border-left-color:var(--review)}
details.chk>summary{cursor:pointer;padding:9px 12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;list-style:none}
details.chk>summary::-webkit-details-marker{display:none}
.cid{font-family:ui-monospace,Menlo,Consolas,monospace;color:var(--muted);min-width:68px}
.ttl{flex:1;min-width:220px;font-weight:600}
.badge{font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;text-transform:uppercase;letter-spacing:.04em;border:1px solid currentColor}
.s-PASS{color:var(--pass)}.s-FAIL{color:var(--fail)}.s-REVIEW{color:var(--review)}.s-NA{color:var(--na)}
.v-critical{color:var(--critical);background:color-mix(in srgb,var(--critical) 14%,transparent)}.v-high{color:var(--high)}.v-medium{color:var(--medium)}.v-low{color:var(--low)}.v-info{color:var(--info)}
.cat{color:var(--muted);font-size:12px}
.body{padding:2px 14px 14px;border-top:1px solid var(--line)}
.body h4{margin:12px 0 4px;font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
pre{margin:0;background:var(--code);color:var(--codefg);padding:10px 12px;border-radius:8px;overflow:auto;font:12.5px/1.45 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
.find{margin:8px 0 0;padding:8px 10px;border-radius:8px;background:color-mix(in srgb,var(--fail) 9%,transparent)}
.find.ok{background:color-mix(in srgb,var(--pass) 10%,transparent)}
.warn{border:1px solid var(--review);border-radius:8px;padding:10px 12px;color:var(--fg);background:color-mix(in srgb,var(--review) 10%,transparent)}
.copy{float:right;font-size:11px;padding:2px 8px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg);cursor:pointer}
.hidden{display:none}footer{margin-top:30px;color:var(--muted);font-size:12px}
@media print{.controls{display:none}details.chk{break-inside:avoid}details.chk>.body{display:block}}
</style></head><body><div class="wrap">
HTMLCSS
		printf '<h1>CIS Benchmark &amp; Security Posture Audit</h1>\n<div class="sub">%s &middot; %s &middot; generated %s (tool v%s)</div>\n' \
			"$(hs "$HOST")" "$(hs "$BENCH_LABEL")" "$(date '+%F %T %Z')" "$TOOL_VERSION"
		printf '<div class="grid">'
		printf '<div class="tile"><b>%s%%</b><span>Compliance (pass / scored)</span></div>' "$pct"
		printf '<div class="tile t-pass"><b>%s</b><span>Passed</span></div>' "$N_PASS"
		printf '<div class="tile t-fail"><b>%s</b><span>Failed</span></div>' "$N_FAIL"
		printf '<div class="tile t-review"><b>%s</b><span>Manual review</span></div>' "$N_REVIEW"
		printf '<div class="tile"><b>%s</b><span>Not applicable</span></div>' "$N_NA"
		printf '<div class="tile"><b style="color:var(--critical)">%s</b><span>Critical failures</span></div>' "$F_critical"
		printf '<div class="tile"><b style="color:var(--high)">%s</b><span>High failures</span></div>' "$F_high"
		printf '</div>\n'
		# severity bar (failed findings)
		local ft=$((F_critical + F_high + F_medium + F_low)) w
		printf '<h2>Failed findings by severity</h2><div class="panel">'
		if [ "$ft" -eq 0 ]; then printf 'No failed checks.'; else
			printf '<div class="bar" role="img" aria-label="failed findings by severity">'
			for s in critical high medium low; do
				eval "w=\$F_$s"; [ "$w" -gt 0 ] && printf '<i style="width:%s%%;background:var(--%s)" title="%s: %s"></i>' "$(( w * 100 / ft ))" "$s" "$s" "$w"
			done
			printf '</div><div class="legend"><span><em style="background:var(--critical)"></em>Critical %s</span><span><em style="background:var(--high)"></em>High %s</span><span><em style="background:var(--medium)"></em>Medium %s</span><span><em style="background:var(--low)"></em>Low %s</span></div>' "$F_critical" "$F_high" "$F_medium" "$F_low"
		fi
		printf '</div>\n'
		printf '<h2>System</h2><div class="panel"><table class="meta">'
		printf '<tr><td>Hostname</td><td>%s</td></tr>' "$(hs "$HOST")"
		printf '<tr><td>Detected OS</td><td>%s %s (id=%s)</td></tr>' "$(hs "$DET_NAME")" "$(hs "$DET_VER")" "$(hs "$DET_ID")"
		printf '<tr><td>Audit profile selected</td><td>%s</td></tr>' "$(hs "$PROFILE_LABEL")"
		printf '<tr><td>Benchmark baseline</td><td>%s</td></tr>' "$(hs "$BENCH_LABEL")"
		printf '<tr><td>Kernel</td><td>%s</td></tr>' "$(hs "$(uname -r)")"
		printf '<tr><td>Modules run</td><td>%s</td></tr>' "$(hs "$MODULES")"
		printf '<tr><td>Legacy CIS scores</td><td>Server L1 %s/%s &middot; Server L2 %s/%s &middot; Workstation L1 %s/%s &middot; Workstation L2 %s/%s</td></tr>' \
			"${score_server1_ok:-0}" "${score_server1_total:-0}" "${score_server2_ok:-0}" "${score_server2_total:-0}" \
			"${score_workstation1_ok:-0}" "${score_workstation1_total:-0}" "${score_workstation2_ok:-0}" "${score_workstation2_total:-0}"
		printf '</table></div>\n'
		printf '<h2>Findings</h2><div class="warn"><b>Before remediating:</b> commands are shown as-is from the CIS benchmark and vendor best practice. Test in staging, keep console/out-of-band access (SSH, firewall and PAM changes can lock you out), and take a snapshot or backup first. The evidence was collected read-only at scan time and reflects that moment only.</div>\n'
		printf '<div class="controls"><input id="q" type="search" placeholder="Search id, title, evidence..." aria-label="Search">'
		printf '<button data-st="ALL" class="on">All (%s)</button><button data-st="FAIL">Failed (%s)</button><button data-st="PASS">Passed (%s)</button><button data-st="REVIEW">Review (%s)</button><button data-st="N/A">N/A (%s)</button>' "$total" "$N_FAIL" "$N_PASS" "$N_REVIEW" "$N_NA"
		printf '<select id="sev" aria-label="Severity"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select>'
		printf '<select id="cat" aria-label="Category"><option value="">All categories</option>'
		printf '%s\n' "$cats" | while IFS= read -r c; do printf '<option>%s</option>' "$(hs "$c")"; done
		printf '</select><button id="exp">Expand all</button></div>\n<div id="list">\n'
		local st sv
		for i in $(sorted_checks); do
			st=$(cat "$WORK/$i/status"); sv=$(cat "$WORK/$i/sev")
			printf '<details class="chk" data-status="%s" data-sev="%s" data-cat="%s">' "$st" "$sv" "$(hs "$(cat "$WORK/$i/cat")")"
			printf '<summary><span class="cid">%s</span><span class="ttl">%s</span><span class="cat">%s</span>' \
				"$(hs "$(cat "$WORK/$i/id")")" "$(hs "$(cat "$WORK/$i/title")")" "$(hs "$(cat "$WORK/$i/cat")")"
			printf '<span class="badge v-%s">%s</span><span class="badge s-%s">%s</span></summary>' "$sv" "$sv" "${st//\//}" "$( [ "$st" = FAIL ] && echo FAILED || { [ "$st" = PASS ] && echo PASSED || echo "$st"; } )"
			printf '<div class="body">'
			local note; note=$(cat "$WORK/$i/note")
			if [ -n "$note" ]; then printf '<div class="find%s"><b>Finding:</b> %s</div>' "$([ "$st" = PASS ] && echo ' ok')" "$(hs "$note")"; fi
			printf '<h4>Reference</h4><div>%s</div>' "$(hs "$(cat "$WORK/$i/ref")")"
			printf '<h4>Evidence / Proof of concept (read-only, run as root to reproduce)</h4>'
			if [ -s "$WORK/$i/cmd" ]; then printf '<pre>$ %s\n\n%s</pre>' "$(hs "$(cat "$WORK/$i/cmd")")" "$(hs "$( [ -s "$WORK/$i/out" ] && cat "$WORK/$i/out" || echo '(no output: the command printed nothing - the setting/package/tool is absent or the service is not present)')")"
			else printf '<pre>%s</pre>' "$(hs "$(cat "$WORK/$i/out")")"; fi
			if [ "$st" != PASS ] && [ "$st" != "N/A" ]; then
				printf '<h4>Remediation <button class="copy" type="button">copy</button></h4><pre class="rem">%s</pre>' "$(hs "$(cat "$WORK/$i/rem")")"
			elif [ "$st" = PASS ]; then
				printf '<h4>Remediation (only needed if the setting drifts)</h4><pre class="rem">%s</pre>' "$(hs "$(cat "$WORK/$i/rem")")"
			fi
			printf '</div></details>\n'
		done
		printf '</div>\n<footer>Standards used: CIS Benchmarks (CentOS 7/8, RHEL 7-9, Rocky, AlmaLinux, Oracle Linux), CIS Critical Security Controls v8, NIST SP 800-53 / 800-40r4, ISO/IEC 27001:2022 Annex A, PCI-DSS v4. Severity: critical = direct compromise or credential exposure; high = remotely exploitable exposure or missing core control; medium = hardening gap; low = defence in depth. This report is automated guidance and does not replace a manual audit.</footer></div>\n'
cat <<'HTMLJS'
<script>
(function(){
var st="ALL",q=document.getElementById('q'),sv=document.getElementById('sev'),ct=document.getElementById('cat');
var items=[].slice.call(document.querySelectorAll('details.chk'));
function apply(){var t=q.value.toLowerCase();items.forEach(function(d){
 var ok=(st==="ALL"||d.dataset.status===st)&&(!sv.value||d.dataset.sev===sv.value)&&(!ct.value||d.dataset.cat===ct.value)&&(!t||d.textContent.toLowerCase().indexOf(t)>-1);
 d.classList.toggle('hidden',!ok);});}
[].forEach.call(document.querySelectorAll('button[data-st]'),function(b){b.onclick=function(){
 st=b.dataset.st;[].forEach.call(document.querySelectorAll('button[data-st]'),function(x){x.classList.toggle('on',x===b)});apply();};});
q.oninput=apply;sv.onchange=apply;ct.onchange=apply;
var open=false;document.getElementById('exp').onclick=function(){open=!open;this.textContent=open?'Collapse all':'Expand all';
 items.forEach(function(d){if(!d.classList.contains('hidden'))d.open=open;});};
[].forEach.call(document.querySelectorAll('.copy'),function(b){b.onclick=function(e){e.preventDefault();
 var p=b.parentNode.nextElementSibling;try{navigator.clipboard.writeText(p.textContent);b.textContent='copied';}catch(x){b.textContent='select + ctrl-c';}};});
})();
</script></body></html>
HTMLJS
	} >"$out"
}
