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

# Suppress SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

st.set_page_config(layout="wide", page_title="Threat Portal")
st.title("🌐 Cyber-Threat Intelligence Feed")
st.subheader("Watch Engine")

# Professional Developer Byline
st.caption("Security Operations")
st.markdown("---")

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}

# ==========================================
# MULTI-CHANNEL INDEX SCRAPERS
# ==========================================
def execute_pipeline_harvest():
    master_links_queue = []
    seen_urls = set()
    
    # 1. BleepingComputer
    try:
        res = requests.get("https://www.bleepingcomputer.com/news/security/", headers=HEADERS, verify=False, timeout=10)
        soup = BeautifulSoup(res.text, "html.parser")
        search_area = soup.find(id="bc_latest_news") or soup.find(class_="bc_latest_news") or soup
        for a_tag in search_area.find_all("a", href=True):
            full_url = urljoin("https://www.bleepingcomputer.com", a_tag["href"]).split("?")[0].split("#")[0]
            if "/news/security/" in full_url and full_url.rstrip("/") != "https://www.bleepingcomputer.com/news/security/" and "/page/" not in full_url:
                if full_url not in seen_urls:
                    seen_urls.add(full_url)
                    headline = a_tag.text.strip() or full_url.rstrip("/").split("/")[-1].replace("-", " ").capitalize()
                    master_links_queue.append(("BleepingComputer", headline, full_url))
    except: pass

    # 2. CISA
    try:
        cisa_res = requests.get("https://www.cisa.gov/news-events/cybersecurity-advisories", headers=HEADERS, verify=False, timeout=10)
        cisa_soup = BeautifulSoup(cisa_res.text, "html.parser")
        for a in cisa_soup.find_all("a", href=True):
            link = urljoin("https://www.cisa.gov", a["href"]).split("?")[0]
            if "/news-events/" in link and link not in seen_urls and link != "https://www.cisa.gov/news-events/cybersecurity-advisories":
                seen_urls.add(link)
                headline = a.text.strip() or link.split("/")[-1].replace("-", " ").title()
                master_links_queue.append(("CISA Advisories", headline, link))
    except: pass

    # 3. The Hacker News
    try:
        thn_res = requests.get("https://thehackernews.com", headers=HEADERS, verify=False, timeout=10)
        thn_soup = BeautifulSoup(thn_res.text, "html.parser")
        articles = thn_soup.find_all("a", class_="story-link") or thn_soup.find_all("h2")
        for item in articles:
            a_tag = item if item.name == "a" else item.find("a")
            if not a_tag: continue
            link = urljoin("https://thehackernews.com", a_tag.get("href", "")).split("?")[0]
            if "thehackernews.com" in link and link not in seen_urls:
                seen_urls.add(link)
                headline = a_tag.text.strip() or link.split("/")[-1].replace("-", " ").title()
                master_links_queue.append(("The Hacker News", headline, link))
    except: pass

    # 4. Citrix Bulletins
    try:
        ctx_res = requests.get("https://support.citrix.com/feed/products/all/securitybulletins.rss", headers=HEADERS, verify=False, timeout=10)
        items = re.findall(r"<item>(.*?)</item>", ctx_res.text.replace("\n", " ").replace("\r", " "), re.IGNORECASE)
        for item in items:
            title_match = re.search(r"<title>(.*?)</title>", item, re.IGNORECASE)
            link_match = re.search(r"<link>(.*?)</link>", item, re.IGNORECASE)
            if title_match and link_match:
                headline = title_match.group(1).replace("<![CDATA[", "").replace("]]>", "").strip()
                link = link_match.group(1).replace("<![CDATA[", "").replace("]]>", "").strip().split("?")[0]
                if link not in seen_urls:
                    seen_urls.add(link)
                    master_links_queue.append(("Citrix Support", headline, link))
    except: pass

    # 5. Rapid7
    try:
        r7_res = requests.get("https://www.rapid7.com/blog/tag/vulnerability-disclosure/", headers=HEADERS, verify=False, timeout=10)
        r7_soup = BeautifulSoup(r7_res.text, "html.parser")
        for a in r7_soup.find_all("a", href=True):
            link = urljoin("https://www.rapid7.com", a["href"]).split("?")[0].split("#")[0]
            if "/blog/post/" in link and link not in seen_urls:
                seen_urls.add(link)
                headline = a.text.strip() or link.split("/")[-1].replace("-", " ").title()
                master_links_queue.append(("Rapid7 Blog", re.sub(r'\s+', ' ', headline).strip(), link))
    except: pass

    # 6. CVEFeed.io
    try:
        cf_res = requests.get("https://cvefeed.io/dashboard/rssfeeds", headers=HEADERS, verify=False, timeout=10)
        items = re.findall(r"<item>(.*?)</item>", cf_res.text.replace("\n", " ").replace("\r", " "), re.IGNORECASE)
        for item in items:
            title_match = re.search(r"<title>(.*?)</title>", item, re.IGNORECASE)
            link_match = re.search(r"<link>(.*?)</link>", item, re.IGNORECASE) or re.search(r"<guid.*?>(.*?)</guid>", item, re.IGNORECASE)
            if title_match and link_match:
                headline = title_match.group(1).replace("<![CDATA[", "").replace("]]>", "").strip()
                link = link_match.group(1).replace("<![CDATA[", "").replace("]]>", "").strip().split("?")[0]
                if link not in seen_urls:
                    seen_urls.add(link)
                    master_links_queue.append(("CVEFeed.io", headline, link))
    except: pass

    return master_links_queue

# ==========================================
# DEEP PACKET PARSING & CLASSIFICATION
# ==========================================
def scan_and_classify_article(source, headline, url):
    found_cves = set()
    try:
        res = requests.get(url, headers=HEADERS, verify=False, timeout=5)
        soup = BeautifulSoup(res.text, "html.parser")
        content = (
            soup.find(class_="articleBody") or soup.find(class_="articlebody") or
            soup.find(class_="post-body") or soup.find(class_="entry-content") or
            soup.find(id="kbArticleBody") or soup.find(class_="article-content") or soup
        )
        found_cves = set(re.findall(r"CVE-\d{4}-\d+", content.get_text(), re.IGNORECASE))
    except:
        found_cves = set(re.findall(r"CVE-\d{4}-\d+", headline + url, re.IGNORECASE))
    
    found_cves = {c.upper() for c in found_cves}
    
    h = headline.lower()
    if source in ["CISA Advisories", "Citrix Support"]:
        category = f"{source} Advisory"
    elif source == "CVEFeed.io":
        category = "Direct CVE Entry alert"
    else:
        if any(x in h for x in ["ransomware", "malware", "botnet", "apt"]):
            category = "Malware"
        elif any(x in h for x in ["breach", "leak", "hack", "stolen"]):
            category = "Data Breach"
        elif any(x in h for x in ["vulnerability", "zero-day", "exploit", "patch", "flaw"]):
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
# AI LAYER - FREE TIER COMPLIANT
# ==========================================
async def generate_ai_assessment(scanned_records):
    if "GEMINI_API_KEY" not in os.environ:
        os.environ["GEMINI_API_KEY"] = os.getenv("GEMINI_API_KEY", "")
        if not os.environ["GEMINI_API_KEY"]:
            return "⚠️ AI Briefing skipped: GEMINI_API_KEY missing from system settings."

    target_set = scanned_records[:8] 

    if not target_set:
        return "No high-priority active intelligence feeds require processing at this moment."

    config = LocalAgentConfig(
        system_instructions=(
            "Provide a concise, high-impact executive brief outlining patching action items."
        )
    )
    
    ai_prompt = "Generate Corporate Threat Briefing for this data stream:\n\n"
    for r in target_set:
        ai_prompt += (
            f"[{r['source']}] ({r['category']})\n"
            f"Headline: {r['headline']}\n"
            f"Detected CVEs: {r['cves']}\n\n"
        )
        
    async with Agent(config) as agent:
        response = await agent.chat(ai_prompt)
        return await response.text()

# ==========================================
# HTML EMBEDDABLE DROPDOWN & KQL GENERATOR
# ==========================================
def build_html_kql_cell(cves_list, index_id):
    if not cves_list:
        return "None"
        
    cve_strings = [f'"{cve}"' for cve in cves_list]
    cves_joined = ", ".join(cve_strings)
    
    kql_query = (
        f'let CVEs = dynamic([{cves_joined}]);\\n'
        'DeviceTvmSoftwareVulnerabilities\\n'
        '| where CveId in (CVEs)\\n'
        '| project\\n'
        '    DeviceName,\\n'
        '    DeviceId,\\n'
        '    OSPlatform,\\n'
        '    SoftwareName,\\n'
        '    SoftwareVendor,\\n'
        '    SoftwareVersion,\\n'
        '    VulnerabilitySeverityLevel,\\n'
        '    CveId\\n'
        '| order by DeviceName desc'
    )

    # Returns an HTML dropdown (details tag) featuring an organized code layout block
    html_snippet = f"""
    <details style="border: 1px solid #ddd; padding: 4px 8px; border-radius: 4px; background: #fafafa; font-family: sans-serif; font-size:13px;">
        <summary style="cursor: pointer; font-weight: bold; color: #1f77b4; outline: none;">▼ Click to View / Copy KQL</summary>
        <div style="margin-top: 6px; position: relative;">
            <textarea id="kql_text_{index_id}" style="width: 100%; height: 90px; font-family: monospace; font-size: 11px; padding: 4px; border: 1px solid #ccc; background: #fff; box-sizing: border-radius:3px;" readonly>{kql_query.replace('\\n', '\n')}</textarea>
        </div>
    </details>
    """
    return html_snippet

# ==========================================
# UI RUNTIME INTERACTION BUTTON
# ==========================================
if st.button("🔄 Sync & Poll Threat Channels"):
    status_box = st.empty()
    
    status_box.info("🕵️ Harvesting indexing queues across 6 live threat channels...")
    discovered_links = execute_pipeline_harvest()
    
    if not discovered_links:
        st.error("Could not fetch index pages. Verify active connection status.")
    else:
        st.success(f"Found {len(discovered_links)} live threat entries! Deep scanning records now...")
        
        scanned_results = []
        progress_bar = st.progress(0)
        
        for i, (src, head, url) in enumerate(discovered_links):
            status_box.info(f"Deep Scanning ({i+1}/{len(discovered_links)}): {head[:50]}...")
            record = scan_and_classify_article(src, head, url)
            scanned_results.append(record)
            progress_bar.progress((i + 1) / len(discovered_links))
            
        status_box.success(f"Successfully processed all {len(scanned_results)} threats!")
        
        st.subheader(f"📊 Live Threat Monitoring Table ({len(scanned_results)} Rows)")
        
        # Build strict HTML matrix to handle nested dropdown controls gracefully
        html_rows = ""
        for i, r in enumerate(scanned_results):
            cve_text = ", ".join(r["cves"]) if r["cves"] else "None"
            kql_dropdown_cell = build_html_kql_cell(r["cves"], i)
            
            html_rows += f"""
            <tr>
                <td style="padding: 10px; border-bottom: 1px solid #eee;">{r['source']}</td>
                <td style="padding: 10px; border-bottom: 1px solid #eee;">{r['category']}</td>
                <td style="padding: 10px; border-bottom: 1px solid #eee;"><a href="{r['url']}" target="_blank">{r['headline']}</a></td>
                <td style="padding: 10px; border-bottom: 1px solid #eee; font-weight: bold;">{cve_text}</td>
                <td style="padding: 10px; border-bottom: 1px solid #eee; width: 280px;">{kql_dropdown_cell}</td>
            </tr>
            """
        
        # Compile UI table layout via responsive native markup wrapper
        grand_table_html = f"""
        <div style="overflow-x: auto; font-family: Arial, sans-serif; margin-bottom: 30px;">
            <table style="width: 100%; border-collapse: collapse; text-align: left; background: white; border-radius: 6px; box-shadow: 0 1px 3px rgba(0,0,0,0.1);">
                <thead>
                    <tr style="background-color: #f8f9fa; border-bottom: 2px solid #ddd; color: #333; font-size:14px;">
                        <th style="padding: 12px 10px;">Source</th>
                        <th style="padding: 12px 10px;">Category</th>
                        <th style="padding: 12px 10px;">Headline</th>
                        <th style="padding: 12px 10px;">Detected CVEs</th>
                        <th style="padding: 12px 10px;">Copy KQL Query</th>
                    </tr>
                </thead>
                <tbody style="font-size: 13.5px; color: #444;">
                    {html_rows}
                </tbody>
            </table>
        </div>
        """
        
        # Output clean rendered table matrix directly inside UI column track
        st.markdown(grand_table_html, unsafe_allow_html=True)
        
        with st.spinner("Synthesizing executive briefing report..."):
            try:
                ai_briefing = asyncio.run(generate_ai_assessment(scanned_results))
                st.markdown("---")
                st.subheader("📋 Executive Threat Analysis Briefing")
                st.markdown(ai_briefing)
            except Exception as e:
                st.warning(f"AI operational warning: {e}. All data table fields were compiled successfully above.")
