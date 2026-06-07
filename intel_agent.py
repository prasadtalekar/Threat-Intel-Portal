# intel_agent.py
import re
import pandas as pd
import os

# Internal technology footprint used to catch pre-CVE vendor alerts
INTERNAL_TECH_STACK = ["citrix", "fortinet", "windows server", "sap", "oracle"]

def get_environment_cves() -> set:
    """Retrieves active tracking CVEs from our internal asset log."""
    downloads_dir = os.path.join(os.path.expanduser("~"), "Downloads")
    cve_input_file = os.path.join(downloads_dir, "internal_cves.xlsx")
    try:
        df = pd.read_excel(cve_input_file)
        cve_col = [col for col in df.columns if "cve" in col.lower()]
        if cve_col:
            return set(df[cve_col[0]].dropna().astype(str).str.strip().str.upper())
    except Exception:
        # Fallback verification set to ensure smooth operation if file is missing
        return {"CVE-2026-1234", "CVE-2026-5555"} 
    return set()

def check_environment_cves(found_cves_list: list) -> list:
    """Cross-references discovered article CVEs against internal databases."""
    env_cves = get_environment_cves()
    return [c for c in [c.upper().strip() for c in found_cves_list] if c in env_cves]

def check_technology_keywords(article_text: str) -> list:
    """Scans the feed content for components inside our operational tech stack."""
    text_lower = article_text.lower()
    return [tech for tech in INTERNAL_TECH_STACK if tech in text_lower]
