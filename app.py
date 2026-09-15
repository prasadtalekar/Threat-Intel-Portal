import asyncio
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse, urlunparse

import feedparser
import pandas as pd
import requests
import streamlit as st
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    from google.antigravity import Agent, LocalAgentConfig
    HAS_AI = True
except ImportError:
    HAS_AI = False


# ============================================================
# STREAMLIT CONFIG
# ============================================================

st.set_page_config(
    page_title="Threat Portal",
    layout="wide"
)

st.title("🌐 Cyber-Threat Intelligence Feed")
st.subheader("Watch Engine")


# ============================================================
# GLOBAL CONFIG
# ============================================================

CVE_RE = re.compile(
    r"\bCVE-\d{4}-\d{4,}\b",
    re.IGNORECASE
)

MAX_PER_SOURCE = 20
MAX_WORKERS = 8

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/153.0.0.0 Safari/537.36"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,"
        "application/xml;q=0.9,*/*;q=0.8"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Cache-Control": "no-cache",
}


# ============================================================
# HTTP SESSION
# ============================================================

def make_session():

    retry = Retry(
        total=3,
        backoff_factor=0.6,
        status_forcelist=[
            429,
            500,
            502,
            503,
            504
        ],
        allowed_methods=frozenset(["GET"]),
        respect_retry_after_header=True,
    )

    session = requests.Session()
    session.headers.update(HEADERS)

    adapter = HTTPAdapter(
        max_retries=retry,
        pool_connections=20,
        pool_maxsize=20
    )

    session.mount("https://", adapter)

    return session


SESSION = make_session()


def get_url(
    url,
    timeout=(5, 15)
):

    response = SESSION.get(
        url,
        timeout=timeout,
        allow_redirects=True
    )

    # Critical improvement:
    # 403 / 429 / 500 etc. become visible errors.
    response.raise_for_status()

    return response


# ============================================================
# URL HELPERS
# ============================================================

def clean_url(url):

    parsed = urlparse(url.strip())

    return urlunparse(
        (
            parsed.scheme,
            parsed.netloc.lower(),
            parsed.path,
            "",
            "",
            ""
        )
    )


def add_result(
    result_list,
    seen_urls,
    source,
    headline,
    url
):

    url = clean_url(url)

    if not url:
        return

    if url in seen_urls:
        return

    headline = re.sub(
        r"\s+",
        " ",
        headline or ""
    ).strip()

    if not headline:

        headline = (
            url
            .rstrip("/")
            .split("/")[-1]
            .replace("-", " ")
            .title()
        )

    seen_urls.add(url)

    result_list.append(
        (
            source,
            headline,
            url
        )
    )


# ============================================================
# RSS HELPER
# ============================================================

def get_rss_entries(
    rss_url
):

    response = get_url(rss_url)

    feed = feedparser.parse(
        response.content
    )

    entries = []

    for entry in feed.entries:

        title = entry.get(
            "title",
            ""
        )

        link = entry.get(
            "link",
            ""
        )

        if title and link:

            entries.append(
                (
                    title,
                    link
                )
            )

    return entries


# ============================================================
# BLEEDINGCOMPUTER
# ============================================================

def harvest_bleepingcomputer():

    results = []
    seen_urls = set()
    errors = []

    # --------------------------------------------------------
    # METHOD 1:
    # BleepingComputer official site-wide RSS
    # --------------------------------------------------------

    rss_url = (
        "https://www.bleepingcomputer.com/feed/"
    )

    try:

        entries = get_rss_entries(
            rss_url
        )

        for headline, link in entries:

            # Site-wide feed contains more than security.
            # Keep cybersecurity/security category articles.
            if "/news/security/" not in link:
                continue

            add_result(
                results,
                seen_urls,
                "BleepingComputer",
                headline,
                link
            )

            if len(results) >= MAX_PER_SOURCE:
                break

        if results:

            return (
                results,
                f"OK via RSS - {len(results)} articles"
            )

        errors.append(
            "RSS worked but returned no /news/security/ items"
        )

    except Exception as exc:

        errors.append(
            "RSS failed: "
            f"{type(exc).__name__}: {exc}"
        )

    # --------------------------------------------------------
    # METHOD 2:
    # Security page HTML fallback
    # --------------------------------------------------------

    security_url = (
        "https://www.bleepingcomputer.com/news/security/"
    )

    try:

        response = get_url(
            security_url
        )

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        # IMPORTANT:
        # Do not rely on old bc_latest_news
        # ID or CSS class.
        #
        # Search all anchors and validate URLs.

        for anchor in soup.find_all(
            "a",
            href=True
        ):

            full_url = clean_url(
                urljoin(
                    security_url,
                    anchor["href"]
                )
            )

            parsed = urlparse(
                full_url
            )

            # Only allow BleepingComputer
            if parsed.hostname not in {
                "bleepingcomputer.com",
                "www.bleepingcomputer.com"
            }:
                continue

            # Must be security article
            if "/news/security/" not in parsed.path:
                continue

            # Ignore category root
            if (
                parsed.path.rstrip("/")
                == "/news/security"
            ):
                continue

            # Ignore pagination
            if "/page/" in parsed.path:
                continue

            headline = " ".join(
                anchor.stripped_strings
            )

            add_result(
                results,
                seen_urls,
                "BleepingComputer",
                headline,
                full_url
            )

            if len(results) >= MAX_PER_SOURCE:
                break

        if results:

            return (
                results,
                "OK via HTML fallback - "
                f"{len(results)} articles"
            )

        errors.append(
            "HTML page loaded but no "
            "security article links were found"
        )

    except Exception as exc:

        errors.append(
            "HTML fallback failed: "
            f"{type(exc).__name__}: {exc}"
        )

    return (
        [],
        " | ".join(errors)
    )


# ============================================================
# CISA
# ============================================================

def harvest_cisa():

    results = []
    seen_urls = set()

    rss_url = (
        "https://www.cisa.gov/"
        "cybersecurity-advisories/all.xml"
    )

    try:

        entries = get_rss_entries(
            rss_url
        )

        for headline, link in entries[
            :MAX_PER_SOURCE
        ]:

            add_result(
                results,
                seen_urls,
                "CISA Advisories",
                headline,
                link
            )

        return (
            results,
            f"OK - {len(results)} advisories"
        )

    except Exception as exc:

        return (
            [],
            "FAILED: "
            f"{type(exc).__name__}: {exc}"
        )


# ============================================================
# CITRIX
# ============================================================

def harvest_citrix():

    results = []
    seen_urls = set()

    rss_url = (
        "https://support.citrix.com/"
        "feed/products/all/securitybulletins.rss"
    )

    try:

        entries = get_rss_entries(
            rss_url
        )

        for headline, link in entries[
            :MAX_PER_SOURCE
        ]:

            add_result(
                results,
                seen_urls,
                "Citrix Support",
                headline,
                link
            )

        return (
            results,
            f"OK - {len(results)} bulletins"
        )

    except Exception as exc:

        return (
            [],
            "FAILED: "
            f"{type(exc).__name__}: {exc}"
        )


# ============================================================
# THE HACKER NEWS
# ============================================================

def harvest_hackernews():

    results = []
    seen_urls = set()

    base_url = (
        "https://thehackernews.com/"
    )

    try:

        response = get_url(
            base_url
        )

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        anchors = soup.select(
            "a.story-link[href]"
        )

        if not anchors:

            anchors = soup.find_all(
                "a",
                href=True
            )

        for anchor in anchors:

            link = clean_url(
                urljoin(
                    base_url,
                    anchor.get(
                        "href",
                        ""
                    )
                )
            )

            parsed = urlparse(
                link
            )

            if parsed.hostname not in {
                "thehackernews.com",
                "www.thehackernews.com"
            }:
                continue

            # Article URLs generally contain YYYY/MM
            if not re.search(
                r"/\d{4}/\d{2}/",
                parsed.path
            ):
                continue

            headline = " ".join(
                anchor.stripped_strings
            )

            add_result(
                results,
                seen_urls,
                "The Hacker News",
                headline,
                link
            )

            if len(results) >= MAX_PER_SOURCE:
                break

        return (
            results,
            f"OK - {len(results)} articles"
        )

    except Exception as exc:

        return (
            [],
            "FAILED: "
            f"{type(exc).__name__}: {exc}"
        )


# ============================================================
# RAPID7
# ============================================================

def harvest_rapid7():

    results = []
    seen_urls = set()

    base_url = (
        "https://www.rapid7.com/"
        "blog/tag/vulnerability-disclosure/"
    )

    try:

        response = get_url(
            base_url
        )

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        for anchor in soup.find_all(
            "a",
            href=True
        ):

            link = clean_url(
                urljoin(
                    base_url,
                    anchor["href"]
                )
            )

            parsed = urlparse(
                link
            )

            if parsed.hostname not in {
                "rapid7.com",
                "www.rapid7.com"
            }:
                continue

            if "/blog/post/" not in parsed.path:
                continue

            headline = " ".join(
                anchor.stripped_strings
            )

            add_result(
                results,
                seen_urls,
                "Rapid7 Blog",
                headline,
                link
            )

            if len(results) >= MAX_PER_SOURCE:
                break

        return (
            results,
            f"OK - {len(results)} articles"
        )

    except Exception as exc:

        return (
            [],
            "FAILED: "
            f"{type(exc).__name__}: {exc}"
        )


# ============================================================
# CVEFEED
# ============================================================

def harvest_cvefeed():

    results = []
    seen_urls = set()

    rss_url = (
        "https://cvefeed.io/dashboard/rssfeeds"
    )

    try:

        entries = get_rss_entries(
            rss_url
        )

        for headline, link in entries[
            :MAX_PER_SOURCE
        ]:

            add_result(
                results,
                seen_urls,
                "CVEFeed.io",
                headline,
                link
            )

        return (
            results,
            f"OK - {len(results)} entries"
        )

    except Exception as exc:

        return (
            [],
            "FAILED: "
            f"{type(exc).__name__}: {exc}"
        )


# ============================================================
# MASTER HARVEST
# ============================================================

def execute_pipeline_harvest():

    source_functions = {
        "BleepingComputer":
            harvest_bleepingcomputer,

        "CISA Advisories":
            harvest_cisa,

        "The Hacker News":
            harvest_hackernews,

        "Citrix Support":
            harvest_citrix,

        "Rapid7 Blog":
            harvest_rapid7,

        "CVEFeed.io":
            harvest_cvefeed,
    }

    master_queue = []
    global_seen = set()
    source_health = {}

    for source_name, function in (
        source_functions.items()
    ):

        links, status = function()

        source_health[
            source_name
        ] = status

        for item in links:

            url = item[2]

            if url in global_seen:
                continue

            global_seen.add(
                url
            )

            master_queue.append(
                item
            )

    return (
        master_queue,
        source_health
    )


# ============================================================
# CLASSIFICATION
# ============================================================

def classify_article(
    source,
    headline
):

    headline = headline.lower()

    if source in {
        "CISA Advisories",
        "Citrix Support"
    }:

        return (
            f"{source} Advisory"
        )

    if source == "CVEFeed.io":

        return (
            "Direct CVE Entry Alert"
        )

    if any(
        word in headline
        for word in [
            "ransomware",
            "malware",
            "botnet",
            "apt"
        ]
    ):

        return "Malware"

    if any(
        word in headline
        for word in [
            "breach",
            "leak",
            "hack",
            "stolen"
        ]
    ):

        return "Data Breach"

    if any(
        word in headline
        for word in [
            "vulnerability",
            "zero-day",
            "exploit",
            "patch",
            "flaw",
            "cve-"
        ]
    ):

        return "Vulnerability"

    return "General Threat"


# ============================================================
# ARTICLE CVE SCANNER
# ============================================================

def scan_article(
    article
):

    source, headline, url = article

    found_cves = set(
        CVE_RE.findall(
            f"{headline} {url}"
        )
    )

    status = (
        "Headline/URL scan only"
    )

    try:

        response = get_url(
            url,
            timeout=(5, 12)
        )

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        # Remove content that can produce noise
        for tag in soup(
            [
                "script",
                "style",
                "noscript",
                "svg"
            ]
        ):

            tag.decompose()

        content = (
            soup.find("article")
            or soup.find("main")
            or soup.find(
                class_="articleBody"
            )
            or soup.find(
                class_="article-content"
            )
            or soup
        )

        article_text = (
            content.get_text(
                " ",
                strip=True
            )
        )

        found_cves.update(
            CVE_RE.findall(
                article_text
            )
        )

        status = (
            "Article scanned"
        )

    except requests.RequestException as exc:

        status = (
            "Fetch failed: "
            f"{type(exc).__name__}"
        )

    except Exception as exc:

        status = (
            "Parse failed: "
            f"{type(exc).__name__}"
        )

    found_cves = sorted(
        {
            cve.upper()
            for cve in found_cves
        }
    )

    return {
        "source":
            source,

        "category":
            classify_article(
                source,
                headline
            ),

        "headline":
            headline,

        "url":
            url,

        "cves":
            found_cves,

        "scan_status":
            status,
    }


# ============================================================
# PARALLEL ARTICLE SCANNING
# ============================================================

def scan_all_articles(
    articles
):

    results = []

    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        futures = [
            executor.submit(
                scan_article,
                article
            )
            for article in articles
        ]

        for future in as_completed(
            futures
        ):

            try:

                result = (
                    future.result()
                )

                results.append(
                    result
                )

            except Exception as exc:

                print(
                    "Worker failed:",
                    exc
                )

    return sorted(
        results,
        key=lambda x: (
            x["source"],
            x["headline"].lower()
        )
    )


# ============================================================
# KQL GENERATOR
# ============================================================

def build_kql_query(
    cves
):

    cves = sorted(
        set(cves)
    )

    if not cves:
        return ""

    cve_values = ", ".join(
        f'"{cve}"'
        for cve in cves
    )

    return f"""
let TargetCVEs = dynamic([{cve_values}]);

DeviceTvmSoftwareVulnerabilities
| where set_has_element(TargetCVEs, CveId)
| project
    DeviceName,
    DeviceId,
    OSPlatform,
    SoftwareName,
    SoftwareVendor,
    SoftwareVersion,
    VulnerabilitySeverityLevel,
    CveId,
    RecommendedSecurityUpdate,
    RecommendedSecurityUpdateId,
    CveTags
| order by
    CveId asc,
    DeviceName asc
"""


# ============================================================
# STREAMLIT RUNTIME
# ============================================================

if st.button(
    "🔄 Sync & Poll Threat Channels",
    type="primary"
):

    status_box = st.empty()

    status_box.info(
        "Harvesting threat channels..."
    )

    (
        discovered_links,
        source_health
    ) = execute_pipeline_harvest()

    # --------------------------------------------------------
    # Very important diagnostic section
    # --------------------------------------------------------

    st.subheader(
        "🩺 Source Health"
    )

    health_df = pd.DataFrame(
        [
            {
                "Source":
                    source,

                "Status":
                    status,
            }
            for source, status
            in source_health.items()
        ]
    )

    st.dataframe(
        health_df,
        use_container_width=True,
        hide_index=True
    )

    if not discovered_links:

        st.error(
            "No threat intelligence "
            "sources returned results. "
            "Check Source Health above."
        )

        st.stop()

    status_box.success(
        f"Found {len(discovered_links)} "
        "unique threat entries."
    )

    # --------------------------------------------------------
    # Deep scan
    # --------------------------------------------------------

    with st.spinner(
        "Deep scanning articles "
        "for CVE identifiers..."
    ):

        scanned_results = (
            scan_all_articles(
                discovered_links
            )
        )

    # --------------------------------------------------------
    # Display
    # --------------------------------------------------------

    ui_df = pd.DataFrame(
        [
            {
                "Source":
                    record["source"],

                "Category":
                    record["category"],

                "Headline":
                    record["headline"],

                "Detected CVEs":
                    ", ".join(
                        record["cves"]
                    )
                    if record["cves"]
                    else "None",

                "Scan Status":
                    record["scan_status"],

                "URL":
                    record["url"],
            }
            for record
            in scanned_results
        ]
    )

    st.subheader(
        f"📊 Live Threat Monitoring "
        f"({len(ui_df)} rows)"
    )

    st.dataframe(
        ui_df,
        use_container_width=True,
        hide_index=True,
        column_config={
            "URL":
                st.column_config.LinkColumn(
                    "URL"
                )
        },
    )

    # --------------------------------------------------------
    # Metrics
    # --------------------------------------------------------

    all_cves = sorted(
        {
            cve
            for result
            in scanned_results
            for cve
            in result["cves"]
        }
    )

    bleeping_count = sum(
        1
        for result
        in scanned_results
        if result["source"]
        == "BleepingComputer"
    )

    col1, col2, col3 = (
        st.columns(3)
    )

    col1.metric(
        "Threat Entries",
        len(scanned_results)
    )

    col2.metric(
        "Unique CVEs",
        len(all_cves)
    )

    col3.metric(
        "BleepingComputer Entries",
        bleeping_count
    )

    # --------------------------------------------------------
    # Defender KQL
    # --------------------------------------------------------

    if all_cves:

        st.subheader(
            "🔎 Microsoft Defender KQL"
        )

        st.code(
            build_kql_query(
                all_cves
            ),
            language="kusto"
        )
