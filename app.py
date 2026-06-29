# app.py
import os
import re
import asyncio
from datetime import datetime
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
st.markdown("---")

HEADERS = {
    "User-Agent": "Mozilla/5.0",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}

# ==========================================
# MULTI-CHANNEL INDEX SCRAPERS
# ==========================================
def execute_pipeline_harvest():
    master_links_queue = []
    seen_urls = set()

    # ✅ FIXED BleepingComputer (NO XML dependency)
    try:
        rss_url = "https://www.bleepingcomputer.com/feed/"
        res = requests.get(rss_url, headers=HEADERS, timeout=10)
    
        # ✅ Use html.parser instead of xml
        soup = BeautifulSoup(res.content, "html.parser")
    
        for item in soup.find_all("item"):
            title_tag = item.find("title")
            link_tag = item.find("link")
    
            if not title_tag or not link_tag:
                continue
    
            headline = title_tag.text.strip()
            link = link_tag.text.strip().split("?")[0]
    
            if "/news/security/" in link:
                if link not in seen_urls:
                    seen_urls.add(link)
                    master_links_queue.append(("BleepingComputer", headline, link))
    
    except Exception as e:
        st.warning(f"BleepingComputer ingestion failed: {e}")

    # 2. CISA
    try:
        cisa_res = requests.get("https://www.cisa.gov/news-events/cybersecurity-advisories", headers=HEADERS, verify=False, timeout=10)
        cisa_soup = BeautifulSoup(cisa_res.text, "html.parser")
        for a in cisa_soup.find_all("a", href=True):
            link = urljoin("https://www.cisa.gov", a["href"]).split("?")[0]
            if "/news-events/" in link and link not in seen_urls:
                seen_urls.add(link)
                headline = a.text.strip() or link.split("/")[-1].replace("-", " ").title()
                master_links_queue.append(("CISA Advisories", headline, link))
    except Exception as e:
        st.warning(f"CISA failed: {e}")

    # 3. The Hacker News
    try:
        thn_res = requests.get("https://thehackernews.com", headers=HEADERS, verify=False, timeout=10)
        thn_soup = BeautifulSoup(thn_res.text, "html.parser")
        articles = thn_soup.find_all("a", class_="story-link") or thn_soup.find_all("h2")
        for item in articles:
            a_tag = item if item.name == "a" else item.find("a")
            if not a_tag:
                continue
            link = urljoin("https://thehackernews.com", a_tag.get("href", "")).split("?")[0]
            if "thehackernews.com" in link and link not in seen_urls:
                seen_urls.add(link)
                headline = a_tag.text.strip() or link.split("/")[-1].replace("-", " ").title()
                master_links_queue.append(("The Hacker News", headline, link))
    except Exception as e:
        st.warning(f"HackerNews failed: {e}")

    # 4. Citrix RSS
    try:
        ctx_res = requests.get("https://support.citrix.com/feed/products/all/securitybulletins.rss", headers=HEADERS, verify=False, timeout=10)
        items = re.findall(r"&lt;item&gt;(.*?)&lt;/item&gt;", ctx_res.text, re.IGNORECASE)
        for item in items:
            title_match = re.search(r"&lt;title&gt;(.*?)&lt;/title&gt;", item)
            link_match = re.search(r"&lt;link&gt;(.*?)&lt;/link&gt;", item)
            if title_match and link_match:
                headline = title_match.group(1).strip()
                link = link_match.group(1).strip().split("?")[0]
                if link not in seen_urls:
                    seen_urls.add(link)
                    master_links_queue.append(("Citrix Support", headline, link))
    except Exception as e:
        st.warning(f"Citrix failed: {e}")

    # 5. Rapid7
    try:
        r7_res = requests.get("https://www.rapid7.com/blog/tag/vulnerability-disclosure/", headers=HEADERS, verify=False, timeout=10)
        r7_soup = BeautifulSoup(r7_res.text, "html.parser")
        for a in r7_soup.find_all("a", href=True):
            link = urljoin("https://www.rapid7.com", a["href"]).split("?")[0]
            if "/blog/post/" in link and link not in seen_urls:
                seen_urls.add(link)
                headline = a.text.strip() or link.split("/")[-1].replace("-", " ").title()
                master_links_queue.append(("Rapid7 Blog", headline, link))
    except Exception as e:
        st.warning(f"Rapid7 failed: {e}")

    # 6. CVEFeed
    try:
        cf_res = requests.get("https://cvefeed.io/dashboard/rssfeeds", headers=HEADERS, verify=False, timeout=10)
        items = re.findall(r"&lt;item&gt;(.*?)&lt;/item&gt;", cf_res.text, re.IGNORECASE)
        for item in items:
            title_match = re.search(r"&lt;title&gt;(.*?)&lt;/title&gt;", item)
            link_match = re.search(r"&lt;link&gt;(.*?)&lt;/link&gt;", item)
            if title_match and link_match:
                headline = title_match.group(1).strip()
                link = link_match.group(1).strip().split("?")[0]
                if link not in seen_urls:
                    seen_urls.add(link)
                    master_links_queue.append(("CVEFeed.io", headline, link))
    except Exception as e:
        st.warning(f"CVEFeed failed: {e}")

    return master_links_queue


# ==========================================
# SCAN + CLASSIFY
# ==========================================
def scan_and_classify_article(source, headline, url):
    found_cves = set()
    try:
        res = requests.get(url, headers=HEADERS, verify=False, timeout=5)
        soup = BeautifulSoup(res.text, "html.parser")
        found_cves = set(re.findall(r"CVE-\d{4}-\d+", soup.get_text(), re.IGNORECASE))
    except:
        found_cves = set()

    found_cves = {c.upper() for c in found_cves}

    h = headline.lower()
    if "ransomware" in h:
        category = "Malware"
    elif "breach" in h:
        category = "Data Breach"
    elif "vulnerability" in h:
        category = "Vulnerability"
    else:
        category = "General Threat"

    return {
        "source": source,
        "category": category,
        "headline": headline,
        "url": url,
        "cves": list(found_cves)
    }


# ==========================================
# AI
# ==========================================
async def generate_ai_assessment(records):
    key = os.getenv("GEMINI_API_KEY")
    if not key:
        return "⚠️ GEMINI_API_KEY missing"

    config = LocalAgentConfig(system_instructions="Summarize threats.")
    prompt = "\n".join([r["headline"] for r in records[:5]])

    async with Agent(config) as agent:
        res = await agent.chat(prompt)
        return await res.text()


# ==========================================
# UI
# ==========================================
if st.button("🔄 Sync & Poll Threat Channels"):

    links = execute_pipeline_harvest()

    st.success(f"{len(links)} threats found")

    results = [scan_and_classify_article(*l) for l in links]

    df = pd.DataFrame(results)
    st.dataframe(df)

    with st.spinner("AI Brief..."):
        ai_text = asyncio.run(generate_ai_assessment(results))
        st.write(ai_text)
