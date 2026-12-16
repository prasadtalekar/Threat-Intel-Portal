# Threat Intelligence Command Center 2.0

Enterprise Cyber Threat Monitoring & Vulnerability Intelligence

A Streamlit workspace for defensive teams. Select **Synchronize**, inspect **Source Health**, then use **Environment Exposure** to apply an assessment. All 11 pages work without a Gemini key. The initial database is empty. Missing values and stale feeds require investigation.

![Dashboard with live GitHub data and restricted feeds](docs/dashboard.png)

## Start locally

Use Python 3.12 from the repository root.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
streamlit run app.py --server.address 127.0.0.1
```

Open http://localhost:8501. On Windows activate with `.venv\Scripts\Activate.ps1`. For offline tests install `requirements-dev.txt` instead and run `python -m pytest -q`. The synthetic fixtures do not require live feeds, keys or an inventory file.

## Data flow

```mermaid
flowchart LR
  A[Public feeds and GitHub] --> B[Normalize URLs and extract CVEs]
  B --> C[(SQLite public history)]
  D[NVD, FIRST and CISA KEV] --> C
  C --> E[Local risk and exact correlation]
  I[Session assessment] --> E
  E --> F[Dashboard, reports and Defender KQL]
  C --> G[Optional Gemini public snapshot]
  G --> C
```

- `sources.py` runs four workers, checks robots policies, restricts redirects to configured HTTPS hosts, verifies TLS, retries transient failures and honors rate-limit cooldowns. Only public article CVEs reach NVD or FIRST. The KEV catalog is retrieved independently. No exploit checks or tenant queries run.
- `database.py` manages article upserts by normalized URL, feed validators, daily enrichment caches, last successful snapshots and attempt history. The latest successful article replaces the previous version. Multiple publishers linking the same normalized URL can collapse into one record.
- `intel_agent.py` handles file validation, scoring and Defender queries. `dashboard.py` handles filtering, charts and table styling. `reports.py` produces local reports and optional AI output. `app.py` coordinates session state.
- Settings default to ten entries and one full body per source, 100 CVEs per synchronization per score source, 90 days of retention and manual updates. Higher limits increase latency. FIRST processes up to 80 stale public IDs per sync. NVD requests batch up to 100 identifiers with 6.2 seconds between batches. KEV-listed IDs come first. Missing scores are checked against CNA records from the official CVE Program list. Score source and Scorer identify provenance. Unknown means neither source has supplied a usable score yet. Large backlogs need repeated synchronizations. Feed-only results can miss body references. Clearing request caches preserves observations and rate limits. Retention runs during sync.
- The top-right Light mode toggle switches between black and white backgrounds for the current session. The article index puts entries with CVEs first. Within each group BleepingComputer precedes The Hacker News, then other publishers.
- The default publication window and Reset filters use the last 24 hours. Choose All history to include older articles. Filters scope articles by publication date in UTC and vulnerabilities by their linked articles. Undated articles appear under All history. Risk uses all applied assessment records even when viewing a single remediation status. The complete KEV catalog, catalog trend, health history and public AI snapshot are independent of article filters. Search within a table affects that table only.

## Configuration and deployment

No keys are required. Set optional variables in the process environment or as top-level Streamlit secrets. Never commit secrets.

| Variable | Purpose |
|---|---|
| INTEL_DB | Writable SQLite path, default intel.sqlite |
| NVD_API_KEY | Optional NVD API header |
| GEMINI_API_KEY | Enables explicit Gemini generation |
| GEMINI_MODEL | Provider model ID, default gemini-2.5-flash. Choose an available model for your account |

On Streamlit Community Cloud create an app from `prasadtalekar/Threat-Intel-Portal`, branch `Threat-Intel`, entry point `app.py`. Select Python 3.12 in advanced settings, add optional secrets, deploy and check Source Health. Use restricted access for private assessments. Session uploads reach the Streamlit server in memory. For confidential environments use a trusted private host with authentication, TLS, resource limits and a protected volume. The application has no built-in access control. Settings are session-specific, but public storage, pruning and cache clearing are shared. Use a single trusted operator for synchronization. Community Cloud disks can reset on sleep or redeployment. Automatic refresh requires an active browser session. Use an external scheduler with persistent storage for unattended operation.

### Required outbound HTTPS hosts and verification

The selected Codex instance matched the latest published configuration. A request to add the blocked hosts was rejected by that configuration. The proxy returned CONNECT 403 before publisher responses. Enable these hosts in the published network policy and rerun Synchronize to verify endpoint formats, redirects and publisher access. A blocked result gives no evidence of endpoint validity.

| Integration | Host | Live check |
|---|---|---|
| BleepingComputer | www.bleepingcomputer.com | Proxy blocked |
| CISA Advisories | www.cisa.gov | Proxy blocked |
| Citrix | support.citrix.com | Proxy blocked |
| The Hacker News | feeds.feedburner.com, thehackernews.com | Proxy blocked |
| Rapid7 | www.rapid7.com | Proxy blocked |
| CVEFeed.io | cvefeed.io | Proxy blocked |
| CVE Program fallback | raw.githubusercontent.com | Microsoft CVE-2026-142748 score verified |
| NVD 2.0 | services.nvd.nist.gov | Proxy blocked |
| CISA KEV | www.cisa.gov | Proxy blocked |
| FIRST EPSS | api.first.org | Proxy blocked |
| MSRC | api.msrc.microsoft.com | Proxy blocked |
| Cisco | sec.cloudapps.cisco.com | Proxy blocked |
| Fortinet | www.fortiguard.com | Proxy blocked |
| Palo Alto | security.paloaltonetworks.com | Proxy blocked |
| GitHub Advisories | api.github.com | HTTP 200, 10 advisories, 7 distinct CVEs. Later HTTP 304 |
| Optional Gemini | generativelanguage.googleapis.com | Proxy blocked. No live generation |

For 401 check credentials. For publisher 403 or robots denial confirm authorized access. For 404, empty feeds or parse errors compare the endpoint in sources.py to current publisher documentation. For 429 wait for the indicated cooldown. For TLS errors repair the trust chain. For timeouts check routing and retry later. Never disable verification. A successful timestamp covers an individual source. Inspect each attempt for partial body failures or stale evidence. An HTTP 304 adds zero new records.

## Assessment and evidence

Upload UTF-8 CSV, XLS or XLSX (first worksheet, header row, up to 10 MB, 50,000 rows and 150 columns). Review automatic mapping, then select **Apply assessment**. The only required field is CVE. CVE ID, CVE_ID and CveId are recognized. Multiple identifiers per cell are supported. Optional fields include DeviceName, Hostname or Asset Name, IP Address, Operating System, Software Name, Software Version, Severity, Business Criticality, Asset Owner and Remediation Status. Use Clear uploaded data before changing users. Removing the uploader alone leaves the applied assessment active.

Exact case-normalized IDs drive matches. Counts use case-insensitive names with IP fallback. Duplicate rows are removed. Missing identifiers reduce asset coverage. A match is an assessment record, not proof of a currently vulnerable installation. Closed records remain visible unless filtered. No match does not establish safety. Inventory-only IDs are never submitted for enrichment.

NVD supplies CVSS, descriptions, CPE vendor/product groups, timestamps and references tagged Patch. The newest supported CVSS version is preferred, then primary scoring. FIRST supplies dated probability and percentile. CISA supplies catalog inclusion, documented ransomware status, deadlines and required actions. A negative KEV result refers only to the loaded catalog. Article topics are keyword inferences. Scores, targets and briefings are organizational guidance. Verify recommendations against the cited publisher.

### Organizational risk

Sum CVSS × 3, EPSS probability × 15, KEV membership 15, confirmed exploitation 10, assessment match 15, highest business criticality (critical 10, high 7, medium 4, low 1) and one point per distinct asset up to five. KEV is the sole confirmed exploitation signal and intentionally accounts for 25 combined points. Missing factors add zero. Maximum 100. See Contributions for each calculation.

Critical starts at 70, high at 45, medium at 20 and low below 20. A matched KEV or critical CVSS forces critical priority. Matched high CVSS sets a high floor. Missing CVSS without KEV changes low and medium to Review. Default targets are 1, 7, 30 and 90 days respectively. CISA due dates remain separate.

### Briefings and exports

Local summaries include daily comparisons, exposure and actions. Optional Gemini receives only the first 50 public identifiers with CVSS, EPSS and KEV, independent of inventory and filters. It receives no raw article prose. Responses are cached for 24 hours. Check cited IDs against Public references. Errors leave the local summary available. AI output may be inaccurate.

Reports include UTC metadata, source health, Excel, CSV, JSON, daily publication data and an executive PDF. Excel treats formulas and links as text. CSV neutralizes formula prefixes. Protect downloads as sensitive. KQL is generated in validated groups of 200 CVEs. Copy a block using the code toolbar and review it against the [Defender schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilities-table) before manually running it.

Developed by Prasad Talekar | Threat Intelligence Operations
