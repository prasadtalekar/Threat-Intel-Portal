"""Streamlit entry point for the Threat Intelligence Command Center."""

import json
import time
from collections import defaultdict

import streamlit as st

from dashboard import article_order, charts, filters, table
from database import Store
from intel_agent import (
    FIELDS,
    LEVELS,
    assess,
    assets,
    detect,
    inventory,
    queries,
    read_upload,
)
from reports import briefing, csv, gemini, pdf, workbook
from sources import FEEDS, lookup, now, sync

st.set_page_config(
    page_title="Threat Intelligence Command Center",
    layout="wide",
    page_icon=":material/shield:",
)
st.markdown(
    """<style>
.block-container{padding-top:3rem;max-width:1600px}
h1{font-size:clamp(1.4rem,2.6vw,2.5rem)!important;letter-spacing:-.04em}
[data-testid=stMetric]{background:linear-gradient(120deg,#152941,#101d30);padding:14px;border-radius:10px;border:1px solid #28425b;border-top:2px solid #32c6de;color:#e5f3ff}
[data-testid=stMetricLabel]{color:#aed0ea}
[data-testid=stSidebar] h3{color:#34ccdc}
</style>""",
    unsafe_allow_html=True,
)
pages = {
    "live": "Live Threat Intelligence",
    "vulnerabilities": "Vulnerability Intelligence",
    "kql": "Microsoft Defender KQL Query Generator",
    "dashboard": "Executive Dashboard",
    "exposure": "Environment Exposure",
    "kev": "CISA KEV Intelligence",
    "briefing": "AI Executive Briefing",
    "trends": "Threat Trends & Analytics",
    "reports": "Reports & Downloads",
    "health": "Source Health",
    "settings": "Settings",
}
db = Store()
s = st.session_state
with st.container(horizontal=True, horizontal_alignment="right"):
    light = st.toggle(
        "Light mode",
        key="light_mode",
        help="Switch between black and white backgrounds",
    )
# The data grid uses a canvas. Apply the same lightness transformation to the
# entire rendered app so charts, menus and grids stay consistent.
st.html("""<style>
.stApp,[data-testid="stHeader"]{background:#000}
</style>""")
if light:
    st.html("""<style>
    html {filter:invert(1) hue-rotate(180deg);background:black}
    .stApp [data-testid="stSidebar"]{background:#101419}
    </style>""")
s.setdefault("options", [10, 1, 100, 90, 0, 1, 7, 30, 90])
s.setdefault("records", [])
s.setdefault("generation", 0)
limit, depth, budget, retention, auto, *targets = s.options
with st.sidebar:
    st.subheader(":material/shield:  WATCH ENGINE   /   2.0")
    label = st.radio("Workspace", list(pages.values()), label_visibility="collapsed")
    page = next(key for key, title in pages.items() if title == label)
    manual = st.button(":material/sync: Synchronize", type="primary", width="stretch")
if page == "settings":
    st.header("Settings")
    with st.form("settings"):
        new = [
            st.number_input(k, minimum, maximum, v)
            for k, minimum, maximum, v in zip(
                [
                    "Articles per source",
                    "Article bodies per source",
                    "CVEs per source per sync (NVD / CVE Program)",
                    "Retention in days",
                    "Active refresh minutes (0 disables)",
                ]
                + [l + " target days" for l in LEVELS],
                [1, 0, 1, 1, 0, 0, 0, 0, 0],
                [50, 10, 500, 730, 1440, 365, 365, 365, 365],
                s.options,
            )
        ]
        if st.form_submit_button("Save session settings"):
            s.options = new
            st.rerun()
    if st.button("Clear shared request and AI caches"):
        db.clear()
        st.success("History preserved.")
    st.info(
        "Organizational risk points • CVSS × 3, EPSS × 15, KEV 15 plus confirmed exploitation 10, inventory match 15, business criticality up to 10, named assets up to 5. Missing signals add zero. See README for overrides."
    )
if page == "exposure":
    st.header("Private assessment")
    st.download_button("Download CSV template", ",".join(FIELDS) + "\n", "template.csv")
    if st.button("Clear uploaded data"):
        s.records = []
        s.generation += 1
        s.pop("fRemediation Status", None)
        st.rerun()
    file = st.file_uploader(
        "Upload assessment • session only",
        type=["csv", "xlsx", "xls"],
        key="upload" + str(s.generation),
    )
    if file:
        try:
            frame = read_upload(file.name, file.getvalue())
        except Exception:
            st.error(
                "Cannot read file. Check encoding, file format and dimensions. Previous applied records remain active."
            )
        else:
            st.dataframe(frame.head(), hide_index=True)
            defaults = detect(frame.columns)
            opts = [None, *frame.columns]
            with st.expander("Review column mapping", expanded=True):
                cols = st.columns(3)
                mapping = {
                    k: cols[i % 3].selectbox(
                        k,
                        opts,
                        index=opts.index(defaults[k]),
                        key=str(file.file_id) + k,
                    )
                    for i, k in enumerate(FIELDS)
                }
                if not mapping["CVE"]:
                    st.warning("Select the required CVE column.")
                if not (mapping["DeviceName"] or mapping["IP Address"]):
                    st.warning("Asset counts unavailable without name or IP.")
                if st.button("Apply assessment", disabled=not mapping["CVE"]):
                    s.records = inventory(frame, mapping)
                    if not s.records:
                        st.warning("No valid CVEs. Inventory inactive.")
    st.caption(
        f"{len(s.records)} applied records. Clear uploaded data to remove the active assessment."
    )
if auto:

    @st.fragment(run_every=auto * 60)
    def timer():
        if time.time() - s.setdefault("tick", time.time()) >= auto * 60:
            s.refresh = True
            st.rerun()

    timer()
refresh = s.pop("refresh", False)
if manual or refresh:
    with st.spinner("Updating public intelligence…"):
        progress = st.progress(0)
        db.prune(retention)
        sync(db, limit, depth, budget, progress.progress)
        progress.empty()
        s.tick = time.time()

health = db.all("latest")
last = max([r["Success"] for r in health if r["Success"]] or ["Never"])
st.sidebar.caption("Last source success • " + last)
public = db.all("article")
kev = db.get("catalog", "kev") or {}
groups = defaultdict(list)
for row in s.records:
    groups[row["CVE"]].append(row)
cache = {k: db.index(k) for k in ("nvd", "epss", "cna")}
facts = [
    lookup(db, c, kev, cache)
    for c in dict.fromkeys(c for a in public for c in a["CVEs"])
]
scores = [
    assess(f, groups[f["CVE"]], bool(s.records), dict(zip(LEVELS, targets)))
    for f in facts
]
scores.sort(key=lambda r: (r["Priority"] == "Critical", r["Risk"]), reverse=True)
articles, risks, records = filters(public, scores, s.records)
byid = {r["CVE"]: r for r in risks}
matches = [
    {
        **byid[row["CVE"]],
        **{
            ("Assessment severity" if k == "Severity" else k): v for k, v in row.items()
        },
    }
    for row in records
]
critical = [r for r in risks if r["Severity"] == "Critical"]
listed = [r for r in risks if r["KEV"] == "Yes"]
matched = [r for r in risks if r["Matched"]]
summary = briefing(articles, risks, matches, bool(s.records))
if page not in ("exposure", "settings"):
    st.title(
        "THREAT INTELLIGENCE COMMAND CENTER" if page == "dashboard" else pages[page]
    )
    if page == "dashboard":
        st.caption("Enterprise Cyber Threat Monitoring & Vulnerability Intelligence")
if not health:
    st.info("Select Synchronize in the sidebar to load public intelligence.")
elif any(h["Status"] in ["Failed", "Partial"] for h in health):
    st.warning(
        "Partial coverage. Retained evidence may be stale. See Source Health for details."
    )
st.caption(
    "Last successful sync (any source) • "
    + last
    + "  |  Missing evidence and absent matches do not establish safety."
)
if page == "dashboard":
    available = any(r.get("CVSS") is not None for r in risks)
    metrics = [
        ("article", "Threat articles", len(articles)),
        ("fingerprint", "Unique CVEs", len(risks)),
        ("error", "Critical CVSS", len(critical) if available else None),
        (
            "warning",
            "High CVSS",
            sum(r["Severity"] == "High" for r in risks) if available else None,
        ),
        ("policy", "Known exploited", len(listed) if kev else None),
        ("link", "Environment matches", len(matched) if s.records else None),
        (
            "devices",
            "Affected assets",
            len(assets(records))
            if assets(records) or s.records and not records
            else None,
        ),
        (
            "schedule",
            "Immediate remediation",
            sum(r["Priority"] == "Critical" for r in risks)
            if available or listed
            else None,
        ),
        (
            "sensors",
            "Active sources",
            sum(h["Status"] in ("OK", "Unchanged", "Partial") for h in health),
        ),
    ]
    for i, (icon, k, v) in enumerate(metrics):
        if i % 3 == 0:
            cols = st.columns(3)
        cols[i % 3].metric(
            ":material/" + icon + ": " + k, v if v is not None and public else "—"
        )
    st.subheader("Executive outlook")
    st.text(summary)
if page in ("dashboard", "trends") and articles:
    charts(articles, risks, kev)
priorities = [
    {
        k: r.get(k)
        for k in [
            "CVE",
            "Priority",
            "Risk",
            "Exposure",
            "Assets",
            "Target days",
            "Action",
            "Patches",
            "Contributions",
        ]
    }
    for r in risks
]
if page == "dashboard":
    table(priorities, "Organizational remediation targets")
if page == "live":
    articles = article_order(articles)
    table(
        [
            {
                "Source": a["Source"],
                "CVEs": a["CVEs"],
                "Title": a["Title"],
                "Published": a["Published"],
                **a,
            }
            for a in articles
        ],
        "Article index",
    )
    for a in articles[:50]:
        with st.expander(a["Source"] + " • " + a["Title"][:120]):
            st.text(a["Summary"])
            st.text(", ".join(a["CVEs"]))
            st.link_button("Read source", a["URL"])
if page == "vulnerabilities":
    st.caption(
        "CVSS from NVD or the CVE Program • patch references from NVD • EPSS from FIRST • exploitation evidence from CISA • risk and deadlines calculated locally. Blank means unavailable."
    )
    if risks:
        scored = sum(row.get("CVSS") is not None for row in risks)
        st.caption(
            f"CVSS available for {scored} of {len(risks)} CVEs. Synchronize to refresh pending scores. Check Source Health for failures."
        )
    table(risks, "Vulnerability evidence")
if page == "exposure":
    st.info(
        "INVENTORY NOT PROVIDED"
        if not s.records
        else "NO INVENTORY MATCH"
        if not matches
        else f"{len(matched)} matched CVEs"
    )
    table(matches, "Asset findings")
    table(priorities, "Exposure assessment")
if page == "kev":
    table(listed, "KEV in filtered intelligence")
    table(list(kev.values()), "Full public catalog • independent of article filters")
if page == "briefing":
    st.subheader("Local management and technical briefing")
    st.text(summary)
    table(critical, "Critical CVSS findings")
    st.caption(
        "Optional Gemini analysis uses up to 50 unfiltered public CVE IDs and scores only. Verify generated statements."
    )
    if st.button("Generate public AI briefing"):
        st.text(gemini(db, facts))
    table(public, "Public references for AI analysis")
if page in ("kql", "reports"):
    options = {
        "All in scope": risks,
        "Critical CVSS": critical,
        "KEV": listed,
        "Entire KEV catalog (unfiltered)": [{"CVE": c} for c in kev],
        "Environment matches": matched,
        "Selected": [],
    }
    group = st.selectbox("Defender query scope", list(options))
    values = (
        st.multiselect("Select CVEs", list(byid))
        if group == "Selected"
        else [r["CVE"] for r in options[group]]
    )
    if page == "kql":
        with st.container(horizontal=True, vertical_alignment="center"):
            selected_levels = [
                level
                for level in [*LEVELS, "Unknown"]
                if st.checkbox(
                    level, value=level in ("Critical", "High"), key="kql_" + level
                )
            ]
            st.caption(
                "Use the copy control on each code block. Run batches separately in Defender XDR."
            )

        def severity_for(cve: str) -> str:
            # The full KEV catalog can contain IDs outside the filtered article set.
            row = byid.get(cve) or lookup(db, cve, kev, cache)
            return row.get("Severity") or "Unknown"

        values = [c for c in values if severity_for(c) in selected_levels]
        group += " | Severity: " + ", ".join(selected_levels)
        if values:
            st.caption(f"{len(values)} CVEs selected")
    batches = queries(values)
    if batches:
        st.download_button(
            "Download Defender KQL",
            f"// Generated {now()} | Latest success {last} | {group}\n// Filters "
            + json.dumps({k: v for k, v in s.items() if k.startswith("f")}, default=str)
            + "\n"
            + ";\n\n".join(batches),
            "defender.kql",
        )
        if page == "kql":
            for q in batches:
                st.code(q, language="kusto")
    else:
        if page == "kql" and not selected_levels:
            st.caption("Select at least one severity to generate a query.")
        else:
            st.caption("No CVEs match the current scope and filters.")
if page == "reports":
    metadata = {
        "Generated UTC": now(),
        "Last success": last,
        "Filters": json.dumps(
            {k: v for k, v in s.items() if k.startswith("f")}, default=str
        ),
        "Sources": ", ".join(a["Source"] for a in health if a["Success"]),
        "Briefing": summary,
    }
    tables = {
        "Executive Summary": [metadata],
        "Threat Articles": articles,
        "CVE Intelligence": risks,
        "Critical Vulnerabilities": critical,
        "Environment Matches": matches,
        "CISA KEV": list(kev.values()),
        "Remediation Priorities": priorities,
        "Source Health": health,
    }
    st.warning(
        "Exposure, workbook and JSON exports may contain private inventory. Store securely."
    )
    st.download_button(
        "Executive summary PDF", pdf([metadata]), "executive.pdf", "application/pdf"
    )
    st.download_button("Excel workbook", workbook(tables), "intelligence.xlsx")
    st.download_button(
        "Full JSON",
        json.dumps(tables, indent=2),
        "intelligence.json",
        "application/json",
    )
    for name, rows in [
        ("Technical vulnerabilities", risks),
        ("Environment exposure", matches),
        ("Threat articles", articles),
    ]:
        if rows:
            st.download_button(
                name + " CSV",
                csv(
                    [
                        {**r, **{k: v for k, v in metadata.items() if k != "Briefing"}}
                        for r in rows
                    ]
                ),
                name + ".csv",
                "text/csv",
            )
    today = now()[:10]
    daily = [a for a in articles if (a["Published"] or "")[:10] == today]
    st.download_button(
        "Daily report (UTC)",
        json.dumps({"Scope summary": metadata, "Published today": daily}, indent=2),
        "daily.json",
    )
if page == "health":
    table(
        health
        or [
            {"Source": n, "Status": "Not attempted"}
            for n in [*FEEDS, "CISA KEV", "NVD", "EPSS", "CVE Program"]
        ],
        "Latest attempts",
    )
    table(db.all("history"), "Synchronization history")
st.divider()
st.caption("Developed by Prasad Talekar | Threat Intelligence Operations")
