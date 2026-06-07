# Threat-Intel-Portal
Threat-Intel-Portal 
# Cyber-Threat Intelligence Portal (Watch Engine)

An enterprise-grade, automated threat intelligence pipeline designed to aggregate, scrape, and analyze security bulletins across major global channels. By cross-referencing live data streams against internal infrastructure vulnerabilities using intelligent request batching, this portal minimizes mitigation windows while optimizing API usage.

Developed by **Prasad Talekar** | *Threat Intelligence Operations*

---

## 🚀 Core Features

* **Multi-Channel Scraper Matrix:** Automates data collection from 6 leading cyber threat repositories simultaneously (BleepingComputer, CISA Advisories, The Hacker News, Citrix Support, Rapid7, and CVEFeed.io).
* **Deep Packet Parsing:** Dynamically fetches full webpage bodies behind article previews to parse out active `CVE-YYYY-XXXX` variables using regular expression extractions.
* **Smart Asset Cross-Referencing:** Features custom verification logic allowing users to drop an updated `.csv`, `.xls`, or `.xlsx` asset matrix into the portal. If no file is provided or the structural criteria is invalid, it falls back gracefully to an internal repository snapshot.
* **AI Synthesis via Google Antigravity:** Employs an autonomous multi-agent orchestration layer to consolidate massive streams into high-impact, actionable executive briefings without triggering rate limits.

---

## 🛠️ Architecture Flowchart

1. **Ingestion & Validation:** Scraper modules pull down active indices; simultaneously, the user asset sheet parses through an active validation gate checking for an explicit `CVE` column.
2. **Correlation Routing:** The processing layer matches scraped CVE identifiers against internal infrastructure risks.
3. **Agent Briefing:** Flagged vulnerabilities and high-priority bulletins bundle into a single consolidated prompt.
4. **Interface Dispatch:** Streamlit draws interactive dashboards highlighting immediate action targets (`🚨 PATCH IMMEDIATELY`).

---
