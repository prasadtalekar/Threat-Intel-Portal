import os
import re
import asyncio
from urllib.parse import urljoin
import pandas as pd
import requests
import urllib3
from bs4 import BeautifulSoup
import streamlit as st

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

# --- Initialize Session State Variables ---
if "threat_results" not in st.session_state:
    st.session_state["threat_results"] = None

# ===============================
# ✅ KQL BUILDER
# ===============================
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
# ✅ FULL ORIGINAL MULTI-SOURCE HARVEST
# ==========================================
def execute_pipeline_harvest():
    master_links_queue = []
    seen_urls = set()

    # 1. BleepingComputer
    try:
        res = requests.get("https://www.bleepingcomputer.com/news/security/", headers=HEADERS, verify=False, timeout=10)
        soup = BeautifulSoup(res.text, "html.parser")
        for a_tag in soup.find_all("a", href=True):
            full_url = urljoin("https://www.bleepingcomputer.com", a_tag["href"]).split("?")[0]
            if "/news/security/" in full_url and full_url not in seen_urls:
                seen_urls.add(full_url)
                master_links_queue.append(("BleepingComputer", a_tag.text.strip(), full_url))
    except: pass

    # 2. CISA
    try:
        res = requests.get("https://www.cisa.gov/news-events/cybersecurity-advisories", headers=HEADERS, verify=False, timeout=10)
        soup = BeautifulSoup(res.text, "html.parser")
        for a in soup.find_all("a", href=True):
            link = urljoin("https://www.cisa.gov", a["href"])
            if "/news-events/" in link and link not in seen_urls:
                seen_urls.add(link)
                master_links_queue.append(("CISA Advisories", a.text.strip(), link))
    except: pass

    # 3. The Hacker News
    try:
        res = requests.get("https://thehackernews.com", headers=HEADERS, verify=False, timeout=10)
        soup = BeautifulSoup(res.text, "html.parser")
        for a in soup.find_all("a", href=True):
            link = urljoin("https://thehackernews.com", a["href"])
            if "thehackernews.com" in link and link not in seen_urls:
                seen_urls.add(link)
                master_links_queue.append(("The Hacker News", a.text.strip(), link))
    except: pass

    # 4. Citrix
    try:
        res = requests.get("https://support.citrix.com/feed/products/all/securitybulletins.rss", headers=HEADERS, verify=False)
        items = re.findall(r"<item>(.*?)</item>", res.text, re.IGNORECASE | re.DOTALL)
        for item in items:
            title = re.search(r"<title>(.*?)</title>", item)
            link = re.search(r"<link>(.*?)</link>", item)
            if title and link:
                if link.group(1) not in seen_urls:
                    seen_urls.add(link.group(1))
                    master_links_queue.append(("Citrix Support", title.group(1), link.group(1)))
    except: pass

    # 5. Rapid7
    try:
        res = requests.get("https://www.rapid7.com/blog/tag/vulnerability-disclosure/", headers=HEADERS, verify=False)
        soup = BeautifulSoup(res.text, "html.parser")
        for a in soup.find_all("a", href=True):
            link = urljoin("https://www.rapid7.com", a["href"])
            if "/blog/post/" in link and link not in seen_urls:
                seen_urls.add(link)
                master_links_queue.append(("Rapid7 Blog", a.text.strip(), link))
    except: pass

    # 6. CVEFeed
    try:
        res = requests.get("https://cvefeed.io/dashboard/rssfeeds", headers=HEADERS, verify=False)
        items = re.findall(r"<item>(.*?)</item>", res.text, re.DOTALL)
        for item in items:
            title = re.search(r"<title>(.*?)</title>", item)
            link = re.search(r"<link>(.*?)</link>", item)
            if title and link:
                if link.group(1) not in seen_urls:
                    seen_urls.add(link.group(1))
                    master_links_queue.append(("CVEFeed.io", title.group(1), link.group(1)))
    except: pass

    return master_links_queue

# ==========================================
# ✅ CVE SCANNER
# ==========================================
def scan_and_classify_article(source, headline, url):
    try:
        res = requests.get(url, headers=HEADERS, verify=False, timeout=5)
        soup = BeautifulSoup(res.text, "html.parser")
        content = soup.get_text()
    except:
        content = headline + url

    found_cves = list(set(re.findall(r"CVE-\d{4}-\d+", content, re.IGNORECASE)))

    return {
        "source": source,
        "category": "Threat",
        "headline": headline,
        "url": url,
        "cves": [c.upper() for c in found_cves]
    }

# ==========================================
# ✅ TRIGGER PIPELINE (BUTTON LOGIC)
# ==========================================
if st.button("🔄 Sync & Poll Threat Channels"):
    with st.spinner("Fetching data from channels..."):
        links = execute_pipeline_harvest()

        if not links:
            st.error("No feeds fetched")
            st.stop()

        results = []
        for src, head, url in links:
            results.append(scan_and_classify_article(src, head, url))
        
        # Save results to session state so they persist on rerun
        st.session_state["threat_results"] = results
        st.success(f"Processed {len(results)} threats")

# ==========================================
# ✅ RENDER TABLE FROM SESSION STATE
# ==========================================
# This stays outside the button logic so it renders on every script execution if data exists!
if st.session_state["threat_results"] is not None:
    results = st.session_state["threat_results"]

    st.subheader("📊 Threat Monitoring Table")

    header = st.columns([2, 2, 5, 3, 2])
    header[0].markdown("**Source**")
    header[1].markdown("**Category**")
    header[2].markdown("**Headline**")
    header[3].markdown("**Detected CVEs**")
    header[4].markdown("**Copy Query**")

    st.markdown("---")

    for i, r in enumerate(results):
        cves = r["cves"]
        cve_text = ", ".join(cves) if cves else "None"

        cols = st.columns([2, 2, 5, 3, 2])
        cols[0].write(r["source"])
        cols[1].write(r["category"])
        cols[2].write(r["headline"])
        cols[3].write(cve_text)

        query = build_kql_query(cves)

        if cols[4].button("📋 Copy Query", key=f"btn_{i}"):
            st.session_state[f"query_{i}"] = query

        if f"query_{i}" in st.session_state:
            q = st.session_state[f"query_{i}"]
            st.code(q, language="kusto")
            
            safe_q = q.replace("`", "\\`")
            st.markdown(f"""
            <button onclick="navigator.clipboard.writeText(`{safe_q}`)">
                ✅ Copy to Clipboard
            </button>
            """, unsafe_allow_html=True)
