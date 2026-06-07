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

# Suppress SSL warnings for legacy corporate endpoints
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

st.set_page_config(layout="wide", page_title="AkzoNobel Threat Portal")
st.title("🌐 AkzoNobel Cyber-Threat Intelligence Feed")
st.subheader("Watch Engine")

# Professional Developer Byline
st.caption("Developed by Prasad Talekar | Threat Intelligence Operations")
st.markdown("---")

# Browser headers to bypass anti-scraping walls on security blogs
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9"
}

# ==========================================
# FILE UPLOAD PANEL (Replacing Local Downloads Path)
# ==========================================
st.sidebar.header("📁 Asset Context Settings")
uploaded_file = st.sidebar.file_uploader(
    "Upload internal_cves.xlsx Profile", 
    type=["xlsx"], 
    help="Upload your spreadsheet containing active corporate asset infrastructure CVE columns."
)

environment_cves = set()
if uploaded_file is not None:
    try:
        cve_df = pd.read_excel(uploaded_file)
        if "CVE" not in cve_df.columns:
            cve_col = [col for col in cve_df.columns if "cve" in col.lower()]
            if cve_col:
                cve_df.rename(columns={cve_col[0]: "CVE"}, inplace=True)
        environment_cves = set(cve_df["CVE"].dropna().astype(str).str.strip().str.upper())
        st.sidebar.success(f"Loaded {len(environment_cves)} environment targets!")
    except Exception as e:
        st.sidebar.error(f"Error reading asset file: {e}")
else:
    st.sidebar.info("💡 Upload your CVE tracker sheet to activate internal system cross-referencing alerts.")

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
def scan_and_classify_article(source, headline, url, env_cves):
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
    
    # Classification logic directly from your script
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

    matched = [c for c in found_cves if c in env_cves]
    
    return {
        "source": source,
        "category": category,
        "headline": headline,
        "url": url,
        "cves": list(found_cves),
        "matched": matched,
        "flag": len(matched) > 0
    }

# ==========================================
# AI WORKSPACE EXECUTION LAYER
# ==========================================
async def generate_ai_assessment(scanned_records):
    if "GEMINI_API_KEY" not in os.environ:
        os.environ["GEMINI_API_KEY"] = os.getenv("GEMINI_API_KEY", "")
        if not os.environ["GEMINI_API_KEY"]:
            raise ValueError("GEMINI_API_KEY missing. Configure it in your Streamlit Secrets.")

    # Only pass flagged or critical records to save free token space if volume is massive
    criticals = [r for r in scanned_records if r["flag"]]
    others = [r for r in scanned_records if not r["flag"]][:5] # limit buffer
    target_set = criticals + others

    if not target_set:
        return "No significant actionable intelligence logs require analysis context."

    config = LocalAgentConfig(
        system_instructions=(
            "You are a Senior Cyber Threat Intel Analyst at AkzoNobel. Process the scanned logs. "
            "Prioritize items labeled as 'MATCHED INFRASTRUCTURE' first. Run threat matching tools, "
            "and render an executive strategic briefing summarizing the vulnerabilities, threat actors, "
            "and patch paths."
        )
    )
    
    ai_prompt = "Generate a Threat Briefing based on this real-world processed stream data:\n\n"
    for r in target_set:
        status = "🚨 MATCHED INFRASTRUCTURE TARGET 🚨" if r["flag"] else "Normal Trace"
        ai_prompt += (
            f"[{r['source']}] ({r['category']}) - Status: {status}\n"
            f"Headline: {r['headline']}\nURL: {r['url']}\n"
            f"Detected CVEs: {r['cves']}\nEnvironment Matches: {r['matched']}\n\n"
        )
        
    async with Agent(config) as agent:
        response = await agent.chat(ai_prompt)
        return await response.text()

# ==========================================
# UI RUNTIME INTERACTION BUTTON
# ==========================================
if st.button("🔄 Sync & Poll Threat Channels"):
    status_box = st.empty()
    
    status_box.info("🕵️ Harvesting indexing queues across 6 channels...")
    discovered_links = execute_pipeline_harvest()
    
    if not discovered_links:
        st.error("Could not fetch index pages. Verify channel states.")
    else:
        # Cap the array length slightly if running on free tiers to avoid 429 daily timeout walls
        processing_queue = discovered_links[:10] 
        st.success(f"Discovered {len(discovered_links)} items. Deep scanning top {len(processing_queue)} alerts...")
        
        scanned_results = []
        progress_bar = st.progress(0)
        
        for i, (src, head, url) in enumerate(processing_queue):
            status_box.info(f"Scanning ({i+1}/{len(processing_queue)}): {head[:60]}...")
            record = scan_and_classify_article(src, head, url, environment_cves)
            scanned_results.append(record)
            progress_bar.progress((i + 1) / len(processing_queue))
            
        status_box.success("Pipeline harvesting complete! Rendering metrics metrics...")
        
        # Display live spreadsheet dashboard directly on screen
        st.subheader("📊 Live Threat Monitoring Table")
        ui_df = pd.DataFrame([
            {
                "Source": r["source"],
                "Category": r["category"],
                "Headline": r["headline"],
                "Detected CVEs": ", ".join(r["cves"]) if r["cves"] else "None",
                "Internal Infrastructure Matches": ", ".join(r["matched"]) if r["matched"] else "Clear",
                "Action Required": "🚨 PATCH IMMEDIATELY" if r["flag"] else "Monitor Only"
            } for r in scanned_results
        ])
        
        # Style highlighted components
        st.dataframe(ui_df.style.map(
            lambda val: 'background-color: #ffcccc;' if val == "🚨 PATCH IMMEDIATELY" else '',
            subset=["Action Required"]
        ), use_container_width=True)
        
        # Fire off the data analysis report request to Antigravity
        with st.spinner("Antigravity orchestrating intelligence synthesis report..."):
            try:
                ai_briefing = asyncio.run(generate_ai_assessment(scanned_results))
                st.markdown("---")
                st.subheader("📋 Executive Threat Analysis Briefing")
                st.markdown(ai_briefing)
            except Exception as e:
                st.error(f"AI Synthesis paused: {e}")
