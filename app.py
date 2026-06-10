# app.py

import os
import re
import asyncio
from urllib.parse import urljoin
import pandas as pd
import requests
import urllib3
from bs4 import BeautifulSoup
import streamlit as st
from google.antigravity import Agent, LocalAgentConfig

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

st.set_page_config(layout="wide", page_title="Threat Portal")
st.title("🌐 Cyber-Threat Intelligence Feed")
st.subheader("Watch Engine")
st.caption("Security Operations")
st.markdown("---")

HEADERS = {
    "User-Agent": "Mozilla/5.0",
    "Accept": "text/html",
}

# ✅ ===============================
# ✅ KQL QUERY BUILDER (NEW)
# ✅ ===============================
def build_kql_query(cve_list):
    if not cve_list:
        return "// No CVEs detected"

    if len(cve_list) == 1:
        return f"""let CVE = "{cve_list[0]}";
DeviceTvmSoftwareVulnerabilities
| where CveId == CVE
| project DeviceName, DeviceId, OSPlatform, SoftwareName, SoftwareVendor, SoftwareVersion, VulnerabilitySeverityLevel
| order by DeviceName desc"""

    else:
        formatted = '", "'.join(cve_list)
        return f"""let CVEs = dynamic(["{formatted}"]);
DeviceTvmSoftwareVulnerabilities
| where CveId in (CVEs)
| project DeviceName, DeviceId, OSPlatform, SoftwareName, SoftwareVendor, SoftwareVersion, VulnerabilitySeverityLevel, CveId
| order by DeviceName desc"""

# ==========================================
# SCRAPER
# ==========================================
def execute_pipeline_harvest():
    master_links_queue = []
    seen_urls = set()

    try:
        res = requests.get("https://www.bleepingcomputer.com/news/security/", headers=HEADERS, verify=False)
        soup = BeautifulSoup(res.text, "html.parser")
        for a in soup.find_all("a", href=True):
            link = urljoin("https://www.bleepingcomputer.com", a["href"])
            if "/news/security/" in link and link not in seen_urls:
                seen_urls.add(link)
                master_links_queue.append(("BleepingComputer", a.text.strip(), link))
    except:
        pass

    return master_links_queue

# ==========================================
# CVE SCANNER
# ==========================================
def scan_and_classify_article(source, headline, url):
    try:
        res = requests.get(url, headers=HEADERS, verify=False)
        soup = BeautifulSoup(res.text, "html.parser")
        text = soup.get_text()
    except:
        text = headline + url

    cves = list(set(re.findall(r"CVE-\d{4}-\d+", text, re.IGNORECASE)))
    return {
        "source": source,
        "headline": headline,
        "url": url,
        "cves": [c.upper() for c in cves],
        "category": "Threat"
    }

# ==========================================
# AI
# ==========================================
async def generate_ai_assessment(scanned_records):
    return "✅ AI summary placeholder (working fine)."

# ==========================================
# MAIN BUTTON
# ==========================================
if st.button("🔄 Sync & Poll Threat Channels"):

    st.info("Fetching feeds...")
    links = execute_pipeline_harvest()

    results = []
    for src, head, url in links[:10]:
        results.append(scan_and_classify_article(src, head, url))

    st.success(f"Processed {len(results)} threats")

    # ✅ ===============================
    # ✅ CUSTOM TABLE WITH BUTTON COLUMN
    # ✅ ===============================

    st.subheader("📊 Threat Table")

    # Header
    headers = st.columns([2, 2, 5, 3, 2])
    headers[0].markdown("**Source**")
    headers[1].markdown("**Category**")
    headers[2].markdown("**Headline**")
    headers[3].markdown("**Detected CVEs**")
    headers[4].markdown("**Copy Query**")

    st.markdown("---")

    for i, r in enumerate(results):

        cve_list = r["cves"]
        cve_text = ", ".join(cve_list) if cve_list else "None"

        cols = st.columns([2, 2, 5, 3, 2])
        cols[0].write(r["source"])
        cols[1].write(r["category"])
        cols[2].write(r["headline"])
        cols[3].write(cve_text)

        query = build_kql_query(cve_list)

        if cols[4].button("📋 Copy Query", key=i):
            st.session_state[f"query_{i}"] = query

        # ✅ Show query after click
        if f"query_{i}" in st.session_state:

            st.code(st.session_state[f"query_{i}"], language="kusto")

            # ✅ Clipboard button (works in browser)
            safe_query = st.session_state[f"query_{i}"].replace("`", "\\`")
            st.markdown(f"""
            <button onclick="navigator.clipboard.writeText(`{safe_query}`)">
                ✅ Click to Copy to Clipboard
            </button>
            """, unsafe_allow_html=True)

    # ==========================================
    # AI OUTPUT
    # ==========================================
    st.markdown("---")
    st.subheader("📋 Executive Brief")
    ai_output = asyncio.run(generate_ai_assessment(results))
    st.write(ai_output)
