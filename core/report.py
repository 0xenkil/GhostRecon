"""
GhostRecon — report rendering (JSON + Markdown + interactive single-file HTML).

The JSON is the machine-readable record (findings + AI assessment + consent +
optional diff). The HTML is a styled, offline-safe single file with KPI severity
filters, instant text/category filtering, clickable finding-ID citations that
jump to and highlight the underlying evidence row, and attack-surface drift cards.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from config import APP_NAME, APP_VERSION
from core.consent import ConsentRecord
from recon.findings import FindingStore, SEVERITIES

_SEV_COLOR = {
    "critical": "#b00020", "high": "#d9480f", "medium": "#c77700",
    "low": "#2b6cb0", "info": "#5a6b7b",
}


def build(target: str, store: FindingStore, assessment: dict, consent: ConsentRecord,
          meta: dict, diff_data: dict | None = None) -> dict:
    rep = {
        "tool": APP_NAME,
        "version": APP_VERSION,
        "target": target,
        "generated": datetime.now(timezone.utc).isoformat(),
        "consent": consent.to_dict(),
        "meta": meta,
        "assessment": assessment,
        "findings": store.to_list(),
    }
    if diff_data is not None:
        rep["diff"] = diff_data
    return rep


def write_all(report: dict, out_dir: Path, store: FindingStore) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    safe = report["target"].replace("://", "_").replace("/", "_").replace(":", "_")
    base_name = "%s_%s" % (safe, stamp)

    json_path = out_dir / (base_name + ".json")
    json_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")

    md_path = out_dir / (base_name + ".md")
    md_path.write_text(_markdown(report, store), encoding="utf-8")

    html_path = out_dir / (base_name + ".html")
    html_path.write_text(_html(report, store), encoding="utf-8")

    return {"json": json_path, "md": md_path, "html": html_path}


# ── Markdown ───────────────────────────────────────────────────────────
def _markdown(report: dict, store: FindingStore) -> str:
    a = report["assessment"]
    c = report["consent"]
    L = []
    L.append("# %s report — %s" % (report["tool"], report["target"]))
    L.append("")
    L.append("- Generated: %s" % report["generated"])
    L.append("- Mode: %s" % report["meta"].get("mode"))
    L.append("- AI: %s" % a.get("source", "n/a"))
    L.append("- Operator: %s (accepted liability %s, %s)" % (c["operator"], c["method"], c["timestamp"]))
    L.append("- Overall risk: **%s**" % a.get("overall_risk", "info").upper())
    L.append("")
    if report.get("diff"):
        d = report["diff"]
        L.append("## Attack-surface drift (vs %s)" % (d.get("baseline_file") or d.get("baseline_generated") or "previous"))
        L.append("- Risk shift: `%s` -> `%s`" % (d.get("prev_risk", "info").upper(), d.get("curr_risk", "info").upper()))
        L.append("- Findings delta: **+%d new**, **-%d resolved**, **~%d changed**"
                 % (len(d.get("added", [])), len(d.get("removed", [])), len(d.get("changed", []))))
        if d.get("new_subdomains"):
            L.append("- New subdomains (%d): %s" % (len(d["new_subdomains"]), ", ".join(d["new_subdomains"][:15])))
        if d.get("new_ports"):
            L.append("- Newly exposed ports: %s" % ", ".join(map(str, d["new_ports"])))
        if d.get("closed_ports"):
            L.append("- Closed ports: %s" % ", ".join(map(str, d["closed_ports"])))
        for item in d.get("added", [])[:15]:
            L.append("  - **+ [%s]** %s (%s)" % (item["severity"].upper(), item["title"], item["target"]))
        L.append("")
    L.append("## Executive summary")
    L.append(a.get("executive_summary", "") or "_none_")
    L.append("")
    L.append("## Information assessment")
    L.append(a.get("info_assessment", "") or "_none_")
    L.append("")
    if a.get("attack_surface"):
        L.append("## Attack surface")
        for b in a["attack_surface"]:
            L.append("- %s" % b)
        L.append("")
    L.append("## Issues")
    if a.get("issues"):
        for i in a["issues"]:
            L.append("### [%s] %s" % (i.get("severity", "low").upper(), i.get("title", "")))
            L.append(i.get("explanation", ""))
            L.append("- Evidence: %s" % ", ".join(i.get("cited", [])))
            if i.get("recommendation"):
                L.append("- Fix: %s" % i["recommendation"])
            L.append("")
    else:
        L.append("_No ranked issues._")
        L.append("")
    L.append("## All findings (%d)" % len(store))
    L.append("")
    L.append("| ID | Sev | Category | Target | Title | Detail |")
    L.append("|----|-----|----------|--------|-------|--------|")
    for f in store.by_severity():
        L.append("| %s | %s | %s | %s | %s | %s |" % (
            f.id, f.severity, f.category, _md_cell(f.target), _md_cell(f.title), _md_cell(f.detail)))
    if a.get("dropped_uncited_issues"):
        L.append("")
        L.append("_%d AI issue(s) dropped for citing no real finding._" % a["dropped_uncited_issues"])
    return "\n".join(L) + "\n"


def _md_cell(s: str) -> str:
    return (s or "").replace("|", "\\|").replace("\n", " ")[:200]


# ── HTML ───────────────────────────────────────────────────────────────
def _html(report: dict, store: FindingStore) -> str:
    a = report["assessment"]
    c = report["consent"]
    e = html.escape

    def badge(sev: str) -> str:
        return '<span class="badge" style="background:%s">%s</span>' % (
            _SEV_COLOR.get(sev, "#5a6b7b"), e(sev.upper()))

    # Severity KPI counts
    sev_counts = {s: 0 for s in SEVERITIES}
    for f in store.all():
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    kpi_html = '<button class="kpi active" data-sev="all"><span class="kpi-n">%d</span><span class="kpi-l">ALL</span></button>' % len(store)
    for sev in reversed(SEVERITIES):
        col = _SEV_COLOR.get(sev, "#5a6b7b")
        kpi_html += (
            '<button class="kpi" data-sev="%s" style="--kcol:%s">'
            '<span class="kpi-n" style="color:%s">%d</span>'
            '<span class="kpi-l">%s</span></button>'
        ) % (e(sev), col, col, sev_counts.get(sev, 0), e(sev.upper()))

    issues_html = ""
    for i in a.get("issues", []) or []:
        cited = " ".join(
            '<a class="cite-chip" href="#finding-%s" data-cite="%s"><code>%s</code></a>'
            % (e(x), e(x), e(x))
            for x in i.get("cited", [])
        )
        issues_html += (
            '<div class="issue">'
            '<div class="issue-h">%s<strong>%s</strong></div>'
            '<p>%s</p>'
            '<p class="meta">Evidence (click to jump): %s</p>'
            '%s</div>'
        ) % (
            badge(i.get("severity", "low")), e(i.get("title", "")),
            e(i.get("explanation", "")), cited or "<em>none</em>",
            ('<p class="fix">Fix: %s</p>' % e(i["recommendation"])) if i.get("recommendation") else "",
        )
    if not issues_html:
        issues_html = "<p><em>No ranked issues.</em></p>"

    surface_html = "".join("<li>%s</li>" % e(str(b)) for b in a.get("attack_surface", []))

    # Optional Diff HTML block
    diff_section = ""
    if report.get("diff"):
        d = report["diff"]
        d_items = ""
        for it in d.get("added", [])[:20]:
            d_items += '<li>%s <strong>+ %s</strong> <span class="sub">(%s)</span> — %s</li>' % (
                badge(it.get("severity", "info")), e(it.get("title", "")),
                e(it.get("target", "")), e(str(it.get("detail", ""))[:160]))
        for it in d.get("removed", [])[:15]:
            d_items += '<li class="sub"><strong>- [RESOLVED]</strong> %s (%s)</li>' % (
                e(it.get("title", "")), e(it.get("target", "")))
        for it in d.get("changed", [])[:15]:
            d_items += '<li><strong>~ [CHANGED]</strong> %s (%s): <code>%s</code> &rarr; <code>%s</code></li>' % (
                e(it.get("title", "")), e(it.get("target", "")),
                e(it.get("prev_detail", "")), e(it.get("curr_detail", "")))
        extra_meta = []
        if d.get("new_subdomains"):
            extra_meta.append("New subdomains: " + ", ".join(d["new_subdomains"][:12]))
        if d.get("new_ports"):
            extra_meta.append("New ports: " + ", ".join(map(str, d["new_ports"])))
        if d.get("closed_ports"):
            extra_meta.append("Closed ports: " + ", ".join(map(str, d["closed_ports"])))
        meta_line = ('<p class="sub">%s</p>' % e(" · ".join(extra_meta))) if extra_meta else ""
        diff_section = (
            '<h2>Attack-surface drift</h2><div class="card">'
            '<div class="sub">Compared against <code>%s</code> · risk: <strong>%s &rarr; %s</strong> · '
            '+%d new / -%d resolved / ~%d changed</div>%s'
            '<ul>%s</ul></div>'
        ) % (
            e(d.get("baseline_file") or d.get("baseline_generated") or "previous scan"),
            e(str(d.get("prev_risk", "info")).upper()), e(str(d.get("curr_risk", "info")).upper()),
            len(d.get("added", [])), len(d.get("removed", [])), len(d.get("changed", [])),
            meta_line, d_items or "<li><em>No finding changes between runs.</em></li>",
        )

    cat_options = '<option value="all">All categories</option>' + "".join(
        '<option value="%s">%s</option>' % (e(cat), e(cat)) for cat in store.categories()
    )

    rows = ""
    for f in store.by_severity():
        rows += (
            '<tr id="finding-%s" data-sev="%s" data-cat="%s">'
            '<td><code>%s</code></td><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>'
        ) % (
            e(f.id), e(f.severity), e(f.category),
            e(f.id), badge(f.severity), e(f.category), e(f.target), e(f.title), e(f.detail[:350]),
        )

    return _HTML_TMPL % {
        "title": e("%s — %s" % (report["tool"], report["target"])),
        "target": e(report["target"]),
        "generated": e(report["generated"]),
        "mode": e(str(report["meta"].get("mode"))),
        "ai": e(str(a.get("source", "n/a"))),
        "operator": e("%s (%s, %s)" % (c["operator"], c["method"], c["timestamp"])),
        "fingerprint": e(c["fingerprint"]),
        "overall": badge(a.get("overall_risk", "info")),
        "kpis": kpi_html,
        "diff_section": diff_section,
        "exec": e(a.get("executive_summary", "") or "—"),
        "info": e(a.get("info_assessment", "") or "—"),
        "surface": surface_html or "<li><em>—</em></li>",
        "issues": issues_html,
        "cat_options": cat_options,
        "rows": rows,
        "count": len(store),
        "version": e(report["version"]),
    }


_HTML_TMPL = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%(title)s</title>
<style>
:root{--bg:#0f141a;--card:#161c24;--ink:#e6edf3;--dim:#8ba1b4;--line:#263040;--accent:#38bdf8}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1060px;margin:0 auto;padding:32px 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 10px;color:var(--accent)}
.sub{color:var(--dim);font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin:14px 0}
.grid{display:grid;grid-template-columns:140px 1fr;gap:6px 14px;font-size:13px}
.grid div:nth-child(odd){color:var(--dim)}
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin:16px 0}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 8px;cursor:pointer;color:var(--ink);text-align:center;transition:border-color .15s,transform .1s}
.kpi:hover{border-color:var(--accent);transform:translateY(-1px)}
.kpi.active{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent) inset}
.kpi-n{display:block;font-size:20px;font-weight:700;line-height:1.2}
.kpi-l{font-size:11px;color:var(--dim);letter-spacing:.05em}
.badge{display:inline-block;color:#fff;font-size:11px;font-weight:700;border-radius:6px;padding:2px 8px;margin-right:8px;letter-spacing:.04em}
.issue{border-left:3px solid var(--line);padding:8px 14px;margin:12px 0;background:#121821;border-radius:0 8px 8px 0}
.issue-h{display:flex;align-items:center;gap:4px;margin-bottom:4px}
.issue p{margin:4px 0}.issue .meta{color:var(--dim);font-size:12px}.issue .fix{color:#86efac;font-size:13px}
code{background:#0b1016;border:1px solid var(--line);border-radius:4px;padding:1px 5px;font-size:12px;color:#cfe8ff}
.cite-chip{text-decoration:none;margin-right:4px}
.cite-chip:hover code{border-color:var(--accent);color:#fff}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:10px;align-items:center}
.toolbar input,.toolbar select{background:#0b1016;color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:7px 11px;font-size:13px}
.toolbar input{flex:1;min-width:200px}
.toolbar .shown{font-size:12px;color:var(--dim)}
table{width:100%%;border-collapse:collapse;font-size:12.5px;margin-top:6px}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-weight:600;position:sticky;top:0;background:var(--card)}
tr.flash td{animation:pulse 1.8s ease-out}
@keyframes pulse{0%%{background:rgba(56,189,248,.32)}100%%{background:transparent}}
ul{margin:6px 0;padding-left:20px}
.foot{color:var(--dim);font-size:12px;margin-top:24px;text-align:center}
@media(max-width:680px){.kpis{grid-template-columns:repeat(3,1fr)}}
</style></head><body><div class="wrap">
<h1>GhostRecon — %(target)s</h1>
<div class="sub">Overall risk: %(overall)s &nbsp;·&nbsp; generated %(generated)s</div>
<div class="kpis" id="kpis">%(kpis)s</div>
<div class="card"><div class="grid">
<div>Target</div><div>%(target)s</div>
<div>Mode</div><div>%(mode)s</div>
<div>AI backend</div><div>%(ai)s</div>
<div>Operator</div><div>%(operator)s</div>
<div>Consent ID</div><div><code>%(fingerprint)s</code></div>
</div></div>
%(diff_section)s
<h2>Executive summary</h2><div class="card">%(exec)s</div>
<h2>Information assessment</h2><div class="card">%(info)s</div>
<h2>Attack surface</h2><div class="card"><ul>%(surface)s</ul></div>
<h2>Issues (ranked)</h2><div class="card">%(issues)s</div>
<h2>All findings (<span id="total-count">%(count)d</span>)</h2><div class="card">
<div class="toolbar">
  <input type="search" id="f-search" placeholder="Filter findings by ID, title, target, or detail...">
  <select id="f-cat">%(cat_options)s</select>
  <span class="shown" id="f-shown">Showing %(count)d of %(count)d</span>
</div>
<table><thead><tr><th>ID</th><th>Sev</th><th>Category</th><th>Target</th><th>Title</th><th>Detail</th></tr></thead>
<tbody id="f-body">%(rows)s</tbody></table></div>
<div class="foot">GhostRecon v%(version)s · findings are observed facts; AI issues cite the finding IDs they rest on.</div>
</div>
<script>
(function(){
  var activeSev = "all";
  var searchEl = document.getElementById("f-search");
  var catEl = document.getElementById("f-cat");
  var shownEl = document.getElementById("f-shown");
  var rows = Array.prototype.slice.call(document.querySelectorAll("#f-body tr"));
  var kpis = Array.prototype.slice.call(document.querySelectorAll("#kpis .kpi"));

  function applyFilter(){
    var q = (searchEl.value || "").toLowerCase();
    var cat = catEl.value;
    var vis = 0;
    rows.forEach(function(tr){
      var okSev = (activeSev === "all") || (tr.getAttribute("data-sev") === activeSev);
      var okCat = (cat === "all") || (tr.getAttribute("data-cat") === cat);
      var okQ = !q || tr.textContent.toLowerCase().indexOf(q) !== -1;
      var show = okSev && okCat && okQ;
      tr.style.display = show ? "" : "none";
      if (show) vis++;
    });
    shownEl.textContent = "Showing " + vis + " of " + rows.length;
  }

  kpis.forEach(function(btn){
    btn.addEventListener("click", function(){
      kpis.forEach(function(b){ b.classList.remove("active"); });
      btn.classList.add("active");
      activeSev = btn.getAttribute("data-sev") || "all";
      applyFilter();
    });
  });
  searchEl.addEventListener("input", applyFilter);
  catEl.addEventListener("change", applyFilter);

  document.querySelectorAll(".cite-chip").forEach(function(a){
    a.addEventListener("click", function(){
      var id = a.getAttribute("data-cite");
      var row = document.getElementById("finding-" + id);
      if (!row) return;
      activeSev = "all"; catEl.value = "all"; searchEl.value = "";
      kpis.forEach(function(b){ b.classList.toggle("active", b.getAttribute("data-sev") === "all"); });
      applyFilter();
      row.classList.remove("flash");
      void row.offsetWidth;
      row.classList.add("flash");
    });
  });
})();
</script>
</body></html>
"""
