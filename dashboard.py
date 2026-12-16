"""Shared view transformations and visual components."""

from datetime import UTC, datetime, timedelta

import pandas as pd
import plotly.express as px
import streamlit as st

from intel_agent import LEVELS

COLORS = dict(
    zip(
        LEVELS + ["Review", "Unknown"],
        ["#ff627b", "#ffa75a", "#f6d664", "#36dbc2", "#879dbd", "#879dbd"],
    )
)


def article_order(rows: list) -> list:
    """Prioritize CVE presence, then publisher, then most recent publication."""
    order = {"BleepingComputer": 0, "The Hacker News": 1}

    def key(row):
        published = pd.to_datetime(row.get("Published"), utc=True, errors="coerce")
        return (
            not bool(row["CVEs"]),
            order.get(row["Source"], 2),
            -published.timestamp() if pd.notna(published) else float("inf"),
        )

    return sorted(rows, key=key)


def filters(articles, risks, records):
    with st.sidebar.expander("Global filters"):

        def select(k, opts):
            return st.multiselect(k, sorted(opts), key="f" + k)

        period = st.selectbox(
            "Publication window",
            ["All history", "Last 24 hours", "Last 7 days", "Last 30 days", "Custom"],
            index=1,
            key="fdate",
        )
        dates = (
            st.date_input("UTC dates", value=[], key="frange")
            if period == "Custom"
            else ()
        )
        sources = select("Source", {a["Source"] for a in articles})
        text = st.text_input("CVE ID", key="fid").strip().upper()
        choices = {
            k: select(k, {r[k] for r in risks if r.get(k)})
            for k in ["Severity", "Vendor", "Product", "KEV"]
        }
        prob = st.slider("Minimum EPSS (%)", 0, 100, key="fepss")
        score = st.slider("Minimum risk", 0, 100, key="frisk")
        match = st.selectbox(
            "Environment match", ["Any", "Matched", "Unmatched"], key="fmatch"
        )
        status = select(
            "Remediation Status",
            {r["Remediation Status"] for r in records if r.get("Remediation Status")},
        )

        def reset():
            for k in list(st.session_state):
                if k.startswith("f"):
                    del st.session_state[k]

        st.button("Reset filters", on_click=reset)

    def keep(a):
        if sources and a["Source"] not in sources:
            return False
        if period == "All history":
            return True
        d = pd.to_datetime(a["Published"], utc=True, errors="coerce")
        if pd.isna(d):
            return False
        if period == "Custom":
            return len(dates) == 2 and dates[0] <= d.date() <= dates[1]
        end = datetime.now(UTC)
        return (
            end
            - timedelta(
                days={"Last 24 hours": 1, "Last 7 days": 7, "Last 30 days": 30}[period]
            )
            <= d
            <= end
        )

    articles = list(filter(keep, articles))
    found = {c for a in articles for c in a["CVEs"]}
    records = [
        r for r in records if not status or r.get("Remediation Status") in status
    ]
    current = {r["CVE"] for r in records}
    risks = [
        r
        for r in risks
        if r["CVE"] in found
        and text in r["CVE"]
        and all(not v or r.get(k) in v for k, v in choices.items())
        and (r.get("EPSS") or 0) * 100 >= prob
        and r["Risk"] >= score
        and (match == "Any" or r["Matched"] == (match == "Matched"))
        and (not status or r["CVE"] in current)
    ]
    ids = {r["CVE"] for r in risks}
    if text or any(choices.values()) or prob or score or match != "Any" or status:
        articles = [a for a in articles if ids.intersection(a["CVEs"])]
    return articles, risks, [r for r in records if r["CVE"] in ids]


def table(rows: list, title: str):
    st.subheader(title)
    if not rows:
        st.caption("No records in scope")
        return
    term = st.text_input("Search " + title, key="search" + title).casefold()
    df = pd.DataFrame([r for r in rows if term in str(r).casefold()])
    styled = (
        df.style.map(
            lambda x: "color: " + COLORS.get(x, "#94afc4"),
            subset=[k for k in ["Severity", "Priority"] if k in df],
        )
        if len(df) < 2000 and ("Severity" in df or "Priority" in df)
        else df
    )
    st.dataframe(
        styled,
        hide_index=True,
        width="stretch",
        column_config={
            "CVSS": st.column_config.NumberColumn(format="%.1f"),
            "NVD URL": st.column_config.LinkColumn("NVD"),
            "URL": st.column_config.LinkColumn("Reference"),
        },
    )


def charts(articles, risks, kev):
    left, right = st.columns(2)

    def graph(col, title, values, kind="bar"):
        with col:
            st.markdown("**" + title + "**")
            series = pd.Series([x for x in values if x]).value_counts()
            if series.empty:
                st.caption("No supporting data")
                return
            if kind == "line":
                series = series.sort_index()
            else:
                series = series.head(10)
            df = series.rename_axis("Group").reset_index(name="Count")
            if kind == "pie":
                fig = px.pie(
                    df,
                    names="Group",
                    values="Count",
                    color="Group",
                    hole=0.68,
                    color_discrete_map=COLORS,
                )
            elif kind == "line":
                fig = px.line(df, x="Group", y="Count", markers=True)
            else:
                fig = px.bar(
                    df, x="Group", y="Count", color="Group", color_discrete_map=COLORS
                )
            fig.update_layout(
                height=265,
                margin=dict(t=10, b=10, l=10, r=10),
                showlegend=kind == "pie",
                xaxis_title=None,
            )
            st.plotly_chart(fig, key=title)

    graph(left, "CVSS severity", [r["Severity"] for r in risks], "pie")
    graph(
        right,
        "Articles by publication date",
        [(a["Published"] or "")[:10] for a in articles],
        "line",
    )
    for col, key in [(left, "Vendor"), (right, "Product")]:
        graph(
            col, "Top affected " + key.lower() + " groups", [r.get(key) for r in risks]
        )
    ids = {r["CVE"] for r in risks}
    graph(
        left,
        "Distinct CVEs per source",
        [
            s
            for s, c in {
                (a["Source"], c) for a in articles for c in a["CVEs"] if c in ids
            }
        ],
    )
    graph(
        right,
        "Matched CVEs by severity",
        [r["Severity"] for r in risks if r["Matched"]],
    )
    graph(
        left,
        "Catalog additions by month",
        [k.get("dateAdded", "")[:7] for k in kev.values()],
        "line",
    )
    graph(right, "Remediation priority", [r["Priority"] for r in risks], "pie")
