"""Local analysis. No network or inventory persistence."""

import re
from io import BytesIO
from zipfile import ZipFile

import pandas as pd

PATTERN = re.compile(
    r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,}(?![A-Za-z0-9])", re.IGNORECASE | re.ASCII
)
LEVELS = ["Critical", "High", "Medium", "Low"]
FIELDS = [
    "CVE",
    "DeviceName",
    "IP Address",
    "Operating System",
    "Software Name",
    "Software Version",
    "Severity",
    "Business Criticality",
    "Asset Owner",
    "Remediation Status",
]
BADGES = dict(
    zip(
        LEVELS,
        [
            "IMMEDIATE REMEDIATION",
            "PRIORITIZE PATCHING",
            "SCHEDULE REMEDIATION",
            "ROUTINE MAINTENANCE",
        ],
    )
)


def extract(text: str) -> list[str]:
    return sorted(set(PATTERN.findall(text.upper())))


def read_upload(name: str, data: bytes) -> pd.DataFrame:
    if not 0 < len(data) <= 10 * 1024**2:
        raise ValueError("Empty or oversized file")
    buf = BytesIO(data)
    opts = dict(dtype=str, keep_default_na=False, nrows=50001)
    ext = name.lower().split(".")[-1]
    if ext == "csv":
        frame = pd.read_csv(buf, encoding="utf-8-sig", **opts)
    elif ext in ("xls", "xlsx"):
        if ext == "xlsx":
            with ZipFile(buf) as z:
                if sum(i.file_size for i in z.infolist()) > 60000000:
                    raise ValueError("Oversized workbook")
        buf.seek(0)
        frame = pd.read_excel(
            buf, engine="calamine" if ext == "xls" else "openpyxl", **opts
        )
    else:
        raise ValueError("Unsupported format")
    if frame.empty or len(frame) > 50000 or len(frame.columns) > 150:
        raise ValueError("Check dimensions")
    return frame.fillna("")


def detect(columns) -> dict:
    keys = {re.sub("[^a-z0-9]", "", str(c).lower()): c for c in columns}
    mapping = {f: keys.get(f.lower().replace(" ", "")) for f in FIELDS}
    for f, aliases in {
        "CVE": ["cveid", "cves"],
        "DeviceName": ["hostname", "assetname"],
        "IP Address": ["ip"],
        "Asset Owner": ["owner"],
        "Operating System": ["os"],
    }.items():
        mapping[f] = mapping[f] or next((keys[a] for a in aliases if a in keys), None)
    return mapping


def inventory(frame: pd.DataFrame, mapping: dict) -> list:
    if not mapping.get("CVE"):
        raise ValueError("Map a CVE column")
    rows = pd.DataFrame({k: frame[v].str.strip() for k, v in mapping.items() if v})
    rows["CVE"] = rows.CVE.map(extract)
    return (
        rows.explode("CVE").dropna(subset=["CVE"]).drop_duplicates().to_dict("records")
    )


def assets(rows: list) -> set:
    return {
        (r.get("DeviceName") or r.get("IP Address")).casefold()
        for r in rows
        if r.get("DeviceName") or r.get("IP Address")
    }


def assess(info: dict, rows: list, provided: bool, days: dict) -> dict:
    """Score available evidence only. KEV supplies official exploitation evidence."""
    n = len(assets(rows))
    business = max(
        [
            {"critical": 10, "high": 7, "medium": 4, "low": 1}.get(
                r.get("Business Criticality", "").lower(), 0
            )
            for r in rows
        ]
        or [0]
    )
    factors = {
        "CVSS": round((info.get("CVSS") or 0) * 3, 2),
        "EPSS": round((info.get("EPSS") or 0) * 15, 2),
        "KEV": 15 if info.get("KEV") == "Yes" else 0,
        "Confirmed exploitation": 10 if info.get("KEV") == "Yes" else 0,
        "Match": 15 if rows else 0,
        "Business": business,
        "Assets": min(n, 5),
    }
    score = round(sum(factors.values()), 2)
    level = (
        "Critical"
        if score >= 70
        else "High"
        if score >= 45
        else "Medium"
        if score >= 20
        else "Low"
    )
    if rows and (factors["KEV"] or info.get("Severity") == "Critical"):
        level = "Critical"
    elif rows and info.get("Severity") == "High" and score < 45:
        level = "High"
    unknown = info.get("CVSS") is None and not factors["KEV"]
    if unknown and level in ("Medium", "Low"):
        level = "Review"
    return {
        **info,
        "Risk": score,
        "Priority": level,
        "Exposure": (
            level.upper() + " - " + BADGES[level]
            if level in BADGES
            else "REVIEW - INCOMPLETE EVIDENCE"
        )
        if rows
        else ("NO INVENTORY MATCH" if provided else "INVENTORY NOT PROVIDED"),
        "Assets": n if n or rows == [] and provided else None,
        "Target days": days.get(level),
        "Contributions": str(factors),
        "Matched": bool(rows),
    }


def queries(ids: list) -> list[str]:
    values = sorted(set(c.upper() for c in ids))
    if any(not PATTERN.fullmatch(c) for c in values):
        raise ValueError("Invalid CVE")
    return [
        "DeviceTvmSoftwareVulnerabilities\n| where CveId in ("
        + ", ".join(f'"{c}"' for c in values[i : i + 200])
        + ")\n| project DeviceName, DeviceId, OSPlatform, SoftwareVendor, SoftwareName, SoftwareVersion, CveId, VulnerabilitySeverityLevel, RecommendedSecurityUpdate, RecommendedSecurityUpdateId, CveTags\n| order by CveId asc, DeviceName asc"
        for i in range(0, len(values), 200)
    ]
