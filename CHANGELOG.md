# 2.0.0

## Added
- Eleven Streamlit views, responsive dark theme, nine metric cards, source freshness, Plotly analytics, persistent session filters and searchable evidence tables.
- Public advisory adapters for MSRC, Cisco, Fortinet, Palo Alto and GitHub. NVD, CISA KEV and FIRST EPSS enrichment with separate source health and timestamps.
- SQLite retention, conditional requests, daily caching, retry handling, last successful evidence and active-session refresh.
- CSV and Excel assessment mapping, exact multi-ID correlation, asset counts, business context, transparent scoring and configurable deadlines.
- Deterministic executive summaries and optional Google Gen AI SDK integration with a public-field allowlist.
- Eight-sheet Excel, PDF, JSON, daily and CSV reports plus batched downloadable Defender queries.
- Offline regression tests, Streamlit AppTest workflows and deployment documentation.

## Changed
- Replaced six brittle page harvesters with feed adapters. Full-text extraction is bounded and respects approved destinations and robots policies.
- Split the monolithic entry point into data access, sources, local intelligence, UI and reporting modules. Pinned Python 3.12 dependencies.
- Replaced the optional Antigravity import, which the previous app never called, with google-genai. Added Plotly, Jinja2, python-calamine, XlsxWriter and ReportLab.

## Fixed
- Removed implicit Downloads-directory access and fabricated fallback matches.
- Separated missing inventory, absent matches, stale observations and unknown severity. Preserved public evidence through failed refreshes.
- Restricted outbound article destinations, protected spreadsheet exports and isolated uploaded assessment data from persistence and AI requests.

## Verification limits
See the README integration table for live results. Blocked endpoints, live Gemini generation, tenant-side KQL execution and hosted deployment remain unverified.
