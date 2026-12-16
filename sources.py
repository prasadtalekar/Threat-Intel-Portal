"""Approved public endpoints and bounded, policy-aware ingestion."""

import json
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import feedparser
import requests
from bs4 import BeautifulSoup

from database import Store
from intel_agent import PATTERN, extract

FEEDS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "CISA Advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "Citrix": "https://support.citrix.com/s/feed/securitybulletins",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "Rapid7": "https://www.rapid7.com/blog/rss/",
    "CVEFeed.io": "https://cvefeed.io/rssfeed/latest.xml",
    "MSRC": "https://api.msrc.microsoft.com/update-guide/rss",
    "Cisco": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
    "Fortinet": "https://www.fortiguard.com/rss/ir.xml",
    "Palo Alto": "https://security.paloaltonetworks.com/rss.xml",
    "GitHub": "https://api.github.com/advisories",
}
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS = "https://api.first.org/data/v1/epss"
HOSTS = {urlsplit(u).hostname for u in [*FEEDS.values(), KEV, NVD, EPSS]} | {
    "thehackernews.com",
    "raw.githubusercontent.com",
}
AGENT = "ThreatIntelPortal"
FIX = {
    401: "Check API authentication",
    403: "Access denied • check publisher permissions",
    404: "Endpoint changed • verify URL",
    429: "Rate limited • wait before retrying",
    502: "Gateway error • retry later",
    503: "Service unavailable • retry later",
}


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def normalize(url: str) -> str:
    try:
        p = urlsplit(url.strip())
        if (
            p.scheme not in ("https", "http")
            or not p.hostname
            or p.username
            or p.port
            or "\\" in p.netloc
        ):
            return ""
        q = urlencode(
            [
                (k, v)
                for k, v in parse_qsl(p.query)
                if not k.lower().startswith(("utm_", "fbclid", "gclid"))
            ]
        )
        return p._replace(netloc=p.hostname, fragment="", query=q).geturl()
    except ValueError:
        return ""


class Problem(Exception):
    def __init__(self, message, status=None):
        self.status = status
        super().__init__(message)


def fetch(db: Store, url: str, robots=False, conditional=False) -> tuple:
    """Only HTTPS to listed hosts. Recheck each redirect and never forward API keys."""
    for hop in range(4):
        host = urlsplit(url).hostname
        if host not in HOSTS or not url.startswith("https://" + host + "/"):
            raise Problem("Unapproved destination • verify feed host")
        if (db.get("cooldown", host) or {}).get("until", 0) > time.time():
            raise Problem(FIX[429], 429)
        if not robots:
            policy = db.get("robots", host, 86400)
            if policy is None:
                try:
                    policy = {
                        "text": fetch(db, "https://" + host + "/robots.txt", True)[
                            0
                        ].decode(errors="replace")
                    }
                except Problem as exc:
                    if exc.status != 404:
                        raise
                    policy = {"text": ""}
                db.put("robots", host, policy)
            rp = RobotFileParser()
            rp.parse(policy["text"].splitlines())
            if not rp.can_fetch(AGENT, url):
                raise Problem("Robots policy • use authorized feed")
            delay = rp.crawl_delay(AGENT)
            if delay:
                if delay > 15:
                    raise Problem("Publisher crawl delay • use slower scheduled client")
                time.sleep(delay)
        headers = {"User-Agent": AGENT + "/2.0"}
        if url.startswith(NVD + "?") and os.getenv("NVD_API_KEY"):
            headers["apiKey"] = os.environ["NVD_API_KEY"]
        if conditional:
            headers.update(db.get("etag", url) or {})
        for attempt in range(3):
            try:
                with requests.get(
                    url,
                    headers=headers,
                    timeout=(4, 12),
                    allow_redirects=False,
                    stream=True,
                ) as r:
                    code = r.status_code
                    if code == 304:
                        return None, code, {}
                    if r.is_redirect:
                        url = normalize(urljoin(url, r.headers["Location"]))
                        break
                    if code == 429:
                        value = r.headers.get("Retry-After", "60")
                        try:
                            until = time.time() + int(value)
                        except ValueError:
                            try:
                                until = parsedate_to_datetime(value).timestamp()
                            except (TypeError, ValueError):
                                until = time.time() + 60
                        db.put("cooldown", host, {"until": until})
                    if code >= 400:
                        if code >= 500 and attempt < 2:
                            time.sleep(2**attempt)
                            continue
                        raise Problem(
                            FIX.get(code, "HTTP error • verify endpoint"), code
                        )
                    data = bytearray()
                    for part in r.iter_content(65536):
                        data.extend(part)
                        if len(data) > 16000000:
                            raise Problem("Response too large • check endpoint", code)
                    return (
                        bytes(data),
                        code,
                        {"If-None-Match": r.headers["ETag"]}
                        if r.headers.get("ETag")
                        else {},
                    )
            except requests.exceptions.ProxyError:
                raise Problem("Network policy / proxy • check allowed domains")
            except requests.exceptions.SSLError:
                raise Problem("TLS error • check trust chain")
            except requests.RequestException as exc:
                if attempt == 2:
                    raise Problem(
                        "Timeout • retry later"
                        if isinstance(exc, requests.Timeout)
                        else "Network error • check DNS and connectivity"
                    )
                time.sleep(2**attempt)
    raise Problem("Redirect limit • verify endpoint")


def plain(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup.select("nav,footer,aside,script,style"):
        tag.decompose()
    return (soup.find("article") or soup.find("main") or soup).get_text(" ", strip=True)


def parse(source: str, data: bytes, limit: int) -> list:
    if source == "GitHub":
        entries = [
            (
                x["summary"],
                x["html_url"],
                (x.get("cve_id") or "") + " " + (x.get("description") or ""),
                x["published_at"],
            )
            for x in json.loads(data)
        ]
    else:
        feed = feedparser.parse(data)
        if not feed.version and not feed.entries:
            raise Problem("Parsing failure • check feed format", 200)
        entries = []
        for e in feed.entries:
            d = e.get("published_parsed") or e.get("updated_parsed")
            entries.append(
                (
                    e.get("title", ""),
                    e.get("link", ""),
                    e.get("summary", "")
                    + " "
                    + " ".join(i.value for i in e.get("content", [])),
                    datetime(*d[:6], tzinfo=UTC).isoformat() if d else None,
                )
            )
    rows = {}
    for title, url, summary, date in entries:
        url = normalize(url)
        if not url or url in rows:
            continue
        desc = plain(summary)
        rows[url] = dict(
            Source=source,
            Title=plain(title),
            Topic=next(
                (
                    topic
                    for topic, words in {
                        "Malware": ["ransomware", "malware", "botnet"],
                        "Data breach": ["breach", "stolen", "leak"],
                        "Vulnerability": [
                            "patch",
                            "vulnerability",
                            "cve-",
                            "flaw",
                            "zero-day",
                        ],
                    }.items()
                    if any(w in title.lower() for w in words)
                ),
                "Advisory"
                if source in ("Citrix", "CISA Advisories")
                else "General threat",
            ),
            Coverage="Feed",
            URL=url,
            Summary=desc[:3000],
            Published=date,
            CVEs=extract(" ".join([title, url, desc])),
            Fetched=now(),
        )
        if len(rows) >= limit:
            break
    if not rows:
        raise Problem("Empty feed • verify publisher output", 200)
    return list(rows.values())


def score_fields(metrics: dict) -> dict:
    """Read published base scores. CVSS v2 carries severity outside cvssData."""
    for version in ("V40", "V31", "V30", "V2"):
        entries = metrics.get("cvssMetric" + version, [])
        for metric in sorted(entries, key=lambda m: m.get("type") != "Primary"):
            cv = metric.get("cvssData", {})
            score = cv.get("baseScore")
            if type(score) not in (int, float) or not 0 <= score <= 10:
                continue
            severity = cv.get("baseSeverity") or metric.get("baseSeverity")
            if not severity:
                if version == "V2":
                    severity = (
                        "High" if score >= 7 else "Medium" if score >= 4 else "Low"
                    )
                else:
                    severity = (
                        "Critical"
                        if score >= 9
                        else "High"
                        if score >= 7
                        else "Medium"
                        if score >= 4
                        else "Low"
                        if score
                        else "None"
                    )
            return {
                "CVSS": score,
                "Severity": severity.title(),
                "Version": cv.get("version"),
                "Scorer": metric.get("source"),
            }
    return {}


def cna_url(cve: str) -> str:
    if not PATTERN.fullmatch(cve):
        raise ValueError("Invalid public CVE")
    _, year, number = cve.split("-")
    return f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{number[:-3]}xxx/{cve}.json"


def read_cna(db: Store, cve: str) -> dict:
    """Use only scores published by the assigning authority in the official CVE list."""
    raw, _, _ = fetch(db, cna_url(cve))
    record = json.loads(raw)
    meta = record["cveMetadata"]
    if meta["cveId"] != cve or meta["state"] != "PUBLISHED":
        raise ValueError("Mismatched or unpublished CVE")
    cna = record["containers"]["cna"]
    metrics = {}
    for row in cna.get("metrics", []):
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            if key in row:
                suffix = key[4:].replace("_", "").replace("V20", "V2")
                metrics.setdefault("cvssMetric" + suffix, []).append(
                    {
                        "cvssData": row[key],
                        "source": cna["providerMetadata"].get("shortName"),
                    }
                )
    return {**score_fields(metrics), "CNA_checked": now()}


def fallback_records(db: Store, ids: list):
    """Bound parallel reads and avoid queuing the entire backlog on failure."""
    with ThreadPoolExecutor(max_workers=3) as pool:
        for start in range(0, len(ids), 3):
            tasks = {pool.submit(read_cna, db, c): c for c in ids[start : start + 3]}
            for future in as_completed(tasks):
                yield tasks[future], future


def enrich_nvd(item: dict) -> dict:
    fields = score_fields(item.get("metrics", {}))
    refs = item.get("references", [])
    pairs = {
        (parts[3], parts[4])
        for cfg in item.get("configurations", [])
        for node in cfg.get("nodes", [])
        for c in node.get("cpeMatch", [])
        if c.get("vulnerable") and len(parts := c["criteria"].split(":")) > 4
    }
    return dict(
        **fields,
        Description=next(
            (d["value"] for d in item.get("descriptions", []) if d["lang"] == "en"),
            None,
        ),
        Vendor=", ".join(sorted({p[0] for p in pairs})),
        Product=", ".join(sorted({p[1] for p in pairs})),
        Published=item.get("published"),
        Modified=item.get("lastModified"),
        References=" ".join(x["url"] for x in refs),
        Patches=" ".join(x["url"] for x in refs if "Patch" in x.get("tags", [])),
        NVD_checked=now(),
    )


def lookup(db: Store, cve: str, kev: dict, cache=None) -> dict:
    k = kev.get(cve, {})
    data = {
        "CVE": cve,
        "Severity": "Unknown",
        **(cache["nvd"].get(cve, {}) if cache else db.get("nvd", cve) or {}),
        **(cache["epss"].get(cve, {}) if cache else db.get("epss", cve) or {}),
    }
    fallback = cache.get("cna", {}).get(cve, {}) if cache else db.get("cna", cve) or {}
    if data.get("CVSS") is not None and data.get("Severity") in ("Unknown", None):
        # Upgrade cached scores that predate support for legacy severity fields.
        version = "V2" if str(data.get("Version")).startswith("2") else "V31"
        data["Severity"] = score_fields(
            {"cvssMetric" + version: [{"cvssData": {"baseScore": data["CVSS"]}}]}
        ).get("Severity", "Unknown")
    if data.get("CVSS") is not None:
        origin = "NVD"
    elif fallback.get("CVSS") is not None:
        data.update(fallback)
        origin = "CVE Program"
    else:
        origin = (
            "No published score found"
            if fallback.get("CNA_checked")
            else "Pending / unavailable"
        )
    data = {
        "CVE": cve,
        "Severity": data.get("Severity", "Unknown"),
        "CVSS": data.get("CVSS"),
        "Version": data.get("Version"),
        "Score source": origin,
        "Scorer": data.get("Scorer"),
        **data,
    }
    if k:
        data.update(
            Vendor=k.get("vendorProject"),
            Product=k.get("product"),
            Action=k.get("requiredAction"),
            Due=k.get("dueDate"),
            Added=k.get("dateAdded"),
            Ransomware=k.get("knownRansomwareCampaignUse"),
            KEVDescription=k.get("shortDescription"),
        )
    data["NVD URL"] = "https://nvd.nist.gov/vuln/detail/" + cve
    return dict(**data, KEV="Yes" if k else "No" if kev else "Unknown")


def sync(db: Store, limit: int, depth: int, budget: int, progress=lambda *a: None):
    """Refresh discovery before enriching public identifiers. Retain prior successes on error."""
    run = datetime.now(UTC).isoformat()

    def job(name):
        start = time.monotonic()
        prev = db.get("latest", name) or {}
        h = dict(
            Source=name,
            Attempt=run,
            Success=prev.get("Success"),
            Status="OK",
            HTTP=None,
            Articles=None,
            CVEs=None,
            Detail="",
        )
        try:
            if name in FEEDS:
                h["Settings"] = [limit, depth]
                url = FEEDS[name] + (f"?per_page={limit}" if name == "GitHub" else "")
                raw, h["HTTP"], tags = fetch(
                    db,
                    url,
                    conditional=bool(prev.get("Success"))
                    and prev.get("Settings") == [limit, depth],
                )
                if raw is None:
                    h.update(Status="Unchanged", Articles=0, CVEs=0)
                else:
                    rows = parse(name, raw, limit)
                    for i, row in enumerate(rows):
                        link = row["URL"]
                        if i < depth and name != "GitHub":
                            try:
                                body_ids = db.get("body", link, 86400)
                                if body_ids is None:
                                    body_ids = extract(plain(fetch(db, link)[0]))
                                    db.put("body", link, body_ids)
                                row["Coverage"] = "Feed and body"
                                row["CVEs"] = sorted(set(row["CVEs"] + body_ids))
                            except Problem as exc:
                                h.update(
                                    Status="Partial",
                                    Detail="Article body • " + str(exc),
                                )
                        old = db.get("article", link)
                        if (
                            old
                            and old.get("Coverage", "").startswith("Feed and body")
                            and row["Coverage"] == "Feed"
                        ):
                            row["CVEs"] = sorted(set(row["CVEs"] + old["CVEs"]))
                            row["Coverage"] = "Feed and body (retained)"
                        db.put("article", link, row)
                    db.put("etag", url, tags)
                    h.update(
                        Articles=len(rows),
                        CVEs=len({c for r in rows for c in r["CVEs"]}),
                    )
            elif name == "CISA KEV":
                raw, h["HTTP"], _ = fetch(db, KEV)
                items = {v["cveID"]: v for v in json.loads(raw)["vulnerabilities"]}
                if not items:
                    raise Problem("Empty catalog • check CISA", 200)
                db.put("catalog", "kev", items)
                h["CVEs"] = len(items)
            elif name == "CVE Program":
                primary = db.index("nvd")
                recent = db.index("cna", 86400)
                pending = [
                    c
                    for c in ids
                    if primary.get(c, {}).get("CVSS") is None and c not in recent
                ]
                if not pending:
                    h["Status"] = "Cached" if ids else "No public IDs"
                    return
                h["CVEs"] = 0
                errors = 0
                # Limit outstanding work so a rate limit stops subsequent groups.
                for c, result in fallback_records(db, pending[:budget]):
                    try:
                        db.put("cna", c, result.result())
                        h["CVEs"] += 1
                    except Problem as exc:
                        if exc.status != 404:
                            raise
                        db.put("cna", c, {"missing": True})
                        errors += 1
                    except (ValueError, KeyError, TypeError):
                        errors += 1
                if not h["CVEs"]:
                    raise Problem("No published records returned • check coverage")
                h["HTTP"] = 200
                if errors:
                    h.update(
                        Status="Partial",
                        Detail=f"{errors} records unavailable or invalid",
                    )
            else:
                fresh = db.index(name.lower(), 86400)
                misses = db.index("nvd_attempt", 86400) if name == "NVD" else {}
                stale = [c for c in ids if c not in fresh and c not in misses]
                if not stale:
                    h["Status"] = "Cached" if ids else "No public IDs"
                    return
                h["CVEs"] = 0
                if name == "EPSS":
                    raw, h["HTTP"], _ = fetch(db, EPSS + "?cve=" + ",".join(stale[:80]))
                    for x in json.loads(raw)["data"]:
                        if x["cve"] not in stale[:80] or not all(
                            0 <= float(x[k]) <= 1 for k in ("epss", "percentile")
                        ):
                            raise ValueError("Invalid EPSS")
                        db.put(
                            "epss",
                            x["cve"],
                            dict(
                                EPSS=float(x["epss"]),
                                Percentile=float(x["percentile"]),
                                EPSS_date=x["date"],
                            ),
                        )
                        h["CVEs"] += 1
                else:
                    for start in range(0, min(len(stale), budget), 100):
                        if start:
                            time.sleep(6.2)
                        batch = stale[start : min(start + 100, budget)]
                        raw, h["HTTP"], _ = fetch(
                            db, NVD + "?cveIds=" + ",".join(batch)
                        )
                        returned = set()
                        for entry in json.loads(raw)["vulnerabilities"]:
                            item = entry["cve"]
                            c = item["id"]
                            if c in batch:
                                db.put("nvd", c, enrich_nvd(item))
                                returned.add(c)
                        h["CVEs"] += len(returned)
                        for c in set(batch) - returned:
                            db.put("nvd_attempt", c, {"checked": now()})
                if not h["CVEs"]:
                    raise Problem("Empty API result • check coverage", 200)
            h["Success"] = now()
        except Exception as exc:
            h.update(
                Status="Failed",
                Detail=str(exc)
                if isinstance(exc, Problem)
                else "Parsing failure • check response schema",
                HTTP=getattr(exc, "status", h["HTTP"]),
            )
        finally:
            h["Seconds"] = round(time.monotonic() - start, 2)
            logging.getLogger(__name__).info(json.dumps(h))
            db.put("latest", name, h)
            db.put("history", run + name, h)

    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = []
        for offset, names in [
            (0, [*FEEDS, "CISA KEV"]),
            (12, ["NVD", "EPSS"]),
            (14, ["CVE Program"]),
        ]:
            for i, f in enumerate(as_completed([pool.submit(job, n) for n in names])):
                f.result()
                progress((offset + i + 1) / 15)
            if not offset:
                kev = db.get("catalog", "kev") or {}
                ids = sorted(
                    dict.fromkeys(c for a in db.all("article") for c in a["CVEs"]),
                    key=lambda c: c not in kev,
                )
