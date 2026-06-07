# app.py
import os
import re
import asyncio
import requests
import urllib3
import streamlit as st
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from google.antigravity import Agent, LocalAgentConfig
from intel_agent import check_environment_cves, check_technology_keywords, get_environment_cves

# Disable SSL warnings for external endpoints
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

st.set_page_config(layout="wide", page_title="Custom Feedly Threat Portal")
st.title("🌐 Enterprise Cyber-Threat Intelligence Feed")
st.subheader("Automated Tech Stack & CVE Blending Engine powered by Google Antigravity")

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9"
}

def fetch_all_68_feeds():
    """Your exact scraping pipeline logic pulling ALL available articles."""
    master_links_queue = []
    seen_urls = set()
    
    # --- 1. BLEEPINGCOMPUTER ---
    try:
        bp_base = "https://www.bleepingcomputer.com"
        bp_url = "https://www.bleepingcomputer.com/news/security/"
        res = requests.get(bp_url, headers=HEADERS, verify=False, timeout=15)
        soup = BeautifulSoup(res.text, "html.parser")
        search_area = soup.find(id="bc_latest_news") or soup.find(class_="bc_latest_news") or soup
        for a_tag in search_area.find_all("a", href=True):
            full_url = urljoin(bp_base, a_tag["href"]).split("?")[0].split("#")[0]
            if "/news/security/" in full_url and full_url.rstrip("/") != bp_url.rstrip("/") and "/page/" not in full_url:
                if full_url not in seen_urls:
                    seen_urls.add(full_url)
                    headline = a_tag.text.strip()
                    if not headline or headline.isdigit() or len(headline) < 10:
                        headline = full_url.rstrip("/").split("/")[-1].replace("-", " ").capitalize()
                    master_links_queue.append(("BleepingComputer", headline, full_url))
    except: pass
        
    # --- 2. CISA ---
    try:
        cisa_base = "https://www.cisa.gov"
        cisa_url = "https://www.cisa.gov/news-events/cybersecurity-advisories"
        cisa_res = requests.get(cisa_url, headers=HEADERS, verify=False, timeout=15)
        cisa_soup = BeautifulSoup(cisa_res.text, "html.parser")
        for a in cisa_soup.find_all("a", href=True):
            link = urljoin(cisa_base, a["href"]).split("?")[0]
            if "/news-events/" in link and link not in seen_urls and link != cisa_url:
                seen_urls.add(link)
                headline = a.text.strip()
                if len(headline) < 8:
                    headline = link.split("/")[-1].replace("-", " ").title()
                master_links_queue.append(("CISA Advisories", headline, link))
    except: pass

    # --- 3. THE HACKER NEWS ---
    try:
        thn_base = "https://thehackernews.com"
        thn_url = "https://thehackernews.com"
        thn_res = requests.get(thn_url, headers=HEADERS, verify=False, timeout=15)
        thn_soup = BeautifulSoup(thn_res.text, "html.parser")
        articles = thn_soup.find_all("a", class_="story-link") or thn_soup.find_all("h2")
        for item in articles:
            a_tag = item if item.name == "a" else item.find("a")
            if not a_tag: continue
            link = urljoin(thn_base, a_tag.get("href", "")).split("?")[0]
            if "thehackernews.com" in link and link not in seen_urls:
                seen_urls.add(link)
                headline = a_tag.text.strip()
                if len(headline) < 10:
                    headline = link.split("/")[-1].replace("-", " ").title()
                master_links_queue.append(("The Hacker News", headline, link))
    except: pass

    # --- 4. CITRIX SECURITY BULLETINS ---
    try:
        ctx_feed_url = "https://support.citrix.com/feed/products/all/securitybulletins.rss"
        ctx_res = requests.get(ctx_feed_url, headers=HEADERS, verify=False, timeout=15)
        raw_text = ctx_res.text.replace("\n", " ").replace("\r", " ")
        items = re.findall(r"<item>(.*?)</item>", raw_text, re.IGNORECASE)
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

    # --- 5. RAPID7 ---
    try:
        r7_base = "https://www.rapid7.com"
        r7_url = "https://www.rapid7.
