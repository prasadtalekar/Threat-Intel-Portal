"""All fixtures are synthetic. No external calls."""

import json
from io import BytesIO
from unittest.mock import MagicMock

import openpyxl
import pytest
from streamlit.testing.v1 import AppTest

import sources as src
from database import Store
from intel_agent import assess, detect, extract, inventory, queries, read_upload
from reports import briefing, csv, gemini, pdf, workbook

ID = "CVE-2025-1234"
RSS = b"""<rss version="2.0"><channel><item><title>cve-2025-1234</title><description>CVE-2025-22222</description><link>https://www.cisa.gov/CVE-2025-3333?utm_source=test</link><pubDate>Sun, 12 Jan 2025 12:00:00 GMT</pubDate></item><item><link>https://www.cisa.gov/CVE-2025-3333</link></item></channel></rss>"""


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv("INTEL_DB", str(tmp_path / "fixture.sqlite"))
    return Store()


def test_extract():
    assert extract(ID + " " + ID.lower() + " XCVE-2025-1234 CVE-2025-123") == [ID]


def test_urls():
    assert (
        src.normalize("https://EXAMPLE.org/a?q=a&utm_campaign=z#x")
        == "https://example.org/a?q=a"
    )
    assert not src.normalize("javascript:bad")


def test_rss():
    rows = src.parse("Fixture", RSS, 10)
    assert (
        len(rows) == 1
        and len(rows[0]["CVEs"]) == 3
        and rows[0]["Published"].startswith("2025-01-12")
    )
    assert (
        src.plain("<nav>ignore</nav><article>Hello<script>ignore</script></article>")
        == "Hello"
    )


@pytest.mark.parametrize("extension", ["csv", "xlsx"])
def test_upload(extension):
    data = b"CVE_ID,Hostname\ncve-2025-1234;CVE-2025-3333,test\nCVE-2025-1234,test"
    if extension == "xlsx":
        buf = BytesIO()
        read_upload("x.csv", data).to_excel(buf, index=False)
        data = buf.getvalue()
    df = read_upload("x." + extension, data)
    rows = inventory(df, detect(df.columns))
    assert len(rows) == 2 and rows[0]["DeviceName"] == "test"
    assert len([r for r in rows if r["CVE"] == ID]) == 1
    with pytest.raises(ValueError):
        inventory(df, {})


def test_assess():
    rows = [
        {"DeviceName": str(i), "Business Criticality": "Critical"} for i in range(6)
    ]
    r = assess({"CVSS": 10, "KEV": "Yes", "EPSS": 1}, rows, True, {"Critical": 1})
    assert r["Risk"] == 100 and r["Target days"] == 1
    assert assess({}, [], False, {})["Exposure"] == "INVENTORY NOT PROVIDED"
    assert assess({}, [], True, {})["Priority"] == "Review"
    assert assess({"KEV": "Yes"}, rows, True, {})["Priority"] == "Critical"


def test_queries():
    assert queries([ID, ID.lower()])[0].count(ID) == 1
    assert len(queries([f"CVE-2025-{i}" for i in range(1000, 1201)])) == 2
    with pytest.raises(ValueError):
        queries([ID + "; invalid"])


def test_exports():
    rows = [{"Test": " =1+1", "Name": "=1+1"}]
    assert b"' =1+1" in csv(rows)
    sheet = openpyxl.load_workbook(BytesIO(workbook({"Demo": rows}))).active
    assert sheet["B2"].data_type == "s"
    assert pdf(rows).startswith(b"%PDF")


def test_history(db):
    db.put("article", "test", {})
    db.put("article", "test", {"ok": 1})
    db.clear()
    assert db.all("article") == [{"ok": 1}]
    db.prune(0)
    assert not db.all("article")


def test_fallback(db, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert "Local" in gemini(db, [{"CVE": ID}])
    assert "unknown" in briefing([{}], [], [])


@pytest.mark.parametrize("status", [401, 403, 404, 429])
def test_errors(db, monkeypatch, status):
    resp = MagicMock(status_code=status, is_redirect=False, headers={})
    resp.__enter__.return_value = resp
    monkeypatch.setattr(src.requests, "get", lambda *a, **kw: resp)
    with pytest.raises(src.Problem) as error:
        src.fetch(db, src.KEV, True)
    assert error.value.status == status
    with pytest.raises(src.Problem):
        src.fetch(db, "https://localhost/")


@pytest.fixture
def populated(db, monkeypatch):
    def fetch(db, url, **kwargs):
        if url == src.KEV:
            body = {
                "vulnerabilities": [
                    {
                        "cveID": ID,
                        "vendorProject": "Fixture",
                        "dateAdded": "2025-01-15",
                        "product": "Suite",
                        "requiredAction": "Fixture action",
                    }
                ]
            }
        elif url.startswith(src.NVD):
            body = {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": ID,
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "cvssData": {
                                            "baseScore": 9.8,
                                            "version": "3.1",
                                            "baseSeverity": "CRITICAL",
                                        }
                                    }
                                ]
                            },
                        }
                    }
                ]
            }
        elif url.startswith(src.EPSS):
            body = {
                "data": [
                    {
                        "cve": ID,
                        "epss": "0.75",
                        "percentile": "0.98",
                        "date": "2025-01-12",
                    }
                ]
            }
        else:
            return RSS, 200, {}
        return json.dumps(body).encode(), 200, {}

    monkeypatch.setattr(src, "FEEDS", {"Fixture": "https://www.cisa.gov/test"})
    monkeypatch.setattr(src, "fetch", fetch)
    src.sync(db, 1, 0, 1)
    return db


def test_sync(populated, monkeypatch):
    db = populated
    item = src.lookup(db, ID, db.get("catalog", "kev"))
    assert item["CVSS"] == 9.8 and item["Version"] == "3.1" and item["EPSS"] == 0.75
    assert item["KEV"] == "Yes" and item["Severity"] == "Critical"
    monkeypatch.setattr(src, "fetch", MagicMock(side_effect=src.Problem("timeout")))
    src.sync(db, 1, 0, 1)
    assert db.get("latest", "Fixture")["Status"] == "Failed"
    assert db.get("latest", "Fixture")["Success"] and db.all("article")


def test_navigation(populated):
    a = AppTest.from_file("../app.py", default_timeout=25).run()
    assert a.selectbox(key="fdate").value == "Last 24 hours"
    a.selectbox(key="fdate").select("All history").run()
    a.radio[0].set_value("Executive Dashboard").run()
    assert not a.exception and len(a.get("plotly_chart")) == 7
    for p in a.radio[0].options:
        a.radio[0].set_value(p).run()
        assert not a.exception, p


def test_filters(populated):
    a = AppTest.from_file("../app.py", default_timeout=25)
    a.session_state["records"] = [
        {"CVE": ID, "DeviceName": "Fixture", "Remediation Status": "Open"}
    ]
    a.run()
    a.selectbox(key="fdate").select("All history").run()
    a.radio[0].set_value("Executive Dashboard").run()
    for k, v in [
        ("Source", "Fixture"),
        ("Severity", "Critical"),
        ("KEV", "Yes"),
        ("Product", "Suite"),
        ("Vendor", "Fixture"),
        ("Remediation Status", "Open"),
    ]:
        a.multiselect(key="f" + k).select(v)
    a.selectbox(key="fmatch").select("Matched")
    a.text_input(key="fid").set_value(ID)
    a.slider(key="fepss").set_value(70)
    a.slider(key="frisk").set_value(60).run()
    assert a.metric[1].value == "1"
    a.slider(key="fepss").set_value(80).run()
    assert a.metric[1].value == "0"
    next(b for b in a.button if b.label == "Reset filters").click().run()
    assert a.selectbox(key="fdate").value == "Last 24 hours"
    assert a.metric[1].value == "0"
    a.selectbox(key="fdate").select("All history").run()
    assert a.metric[1].value == "3"
    for value in ["Last 24 hours", "Last 7 days", "Last 30 days", "Custom"]:
        a.selectbox(key="fdate").select(value).run()
        assert a.metric[1].value == "0"


def test_xls():
    import xlwt

    book = xlwt.Workbook()
    sheet = book.add_sheet("Synthetic")
    sheet.write(0, 0, "CveId")
    sheet.write(1, 0, ID)
    stream = BytesIO()
    book.save(stream)
    frame = read_upload("legacy.xls", stream.getvalue())
    assert inventory(frame, detect(frame.columns)) == [{"CVE": ID}]


def test_ai_boundary(db, monkeypatch):
    from google import genai

    client = MagicMock()
    model = client.return_value.__enter__.return_value.models.generate_content
    model.return_value.text = "Fixture response"
    monkeypatch.setattr(genai, "Client", client)
    monkeypatch.setenv("GEMINI_API_KEY", "fixture")
    data = [
        {
            "CVE": ID,
            "DeviceName": "private",
            "Summary": "untrusted",
            "Asset Owner": "private",
        }
    ]
    assert "Fixture response" in gemini(db, data)
    payload = model.call_args.kwargs["contents"]
    assert ID in payload and "private" not in payload and "untrusted" not in payload
    gemini(db, data)
    assert model.call_count == 1


def test_empty(db):
    a = AppTest.from_file("../app.py", default_timeout=20).run()
    a.radio[0].set_value("Executive Dashboard").run()
    assert not a.exception and a.metric[0].value == "—"


def test_cve_program_fallback(db, monkeypatch):
    record = {
        "cveMetadata": {"state": "PUBLISHED", "cveId": ID},
        "containers": {
            "cna": {
                "providerMetadata": {"shortName": "Example"},
                "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 9.8}}],
            }
        },
    }
    monkeypatch.setattr(src, "fetch", lambda *a: (json.dumps(record), 200, {}))
    db.put("cna", ID, src.read_cna(db, ID))
    r = src.lookup(db, ID, {})
    assert (r["Severity"], r["Scorer"], r["CVSS"]) == ("Critical", "Example", 9.8)
    db.put("nvd", ID, {"CVSS": 6.2, "Severity": "Medium"})
    assert src.lookup(db, ID, {})["Score source"] == "NVD"
    record["cveMetadata"]["state"] = "REJECTED"
    with pytest.raises(ValueError):
        src.read_cna(db, ID)


def test_batch(db, monkeypatch):
    requested = []

    def mock_fetch(db, url, **kw):
        if url.startswith(src.NVD):
            requested.append(url)
            return (
                json.dumps(
                    {
                        "vulnerabilities": [
                            {
                                "cve": {
                                    "id": ID,
                                    "metrics": {
                                        "cvssMetricV2": [
                                            {
                                                "baseSeverity": "HIGH",
                                                "cvssData": {
                                                    "baseScore": 8,
                                                    "version": "2.0",
                                                },
                                            }
                                        ]
                                    },
                                }
                            }
                        ]
                    }
                ),
                200,
                {},
            )
        raise src.Problem("offline")

    monkeypatch.setattr(src, "fetch", mock_fetch)
    db.put("article", "demo", {"CVEs": [ID, "CVE-2025-2222"]})
    src.sync(db, 1, 0, 100)
    assert requested == [src.NVD + "?cveIds=" + ID + ",CVE-2025-2222"]
    assert src.lookup(db, ID, {})["Severity"] == "High"
    assert src.lookup(db, "CVE-2025-2222", {})["CVSS"] is None


def test_article_order():
    from dashboard import article_order

    rows = [
        {"Source": name, "CVEs": ids}
        for ids in [[], [ID]]
        for name in ["Other", "The Hacker News", "BleepingComputer"]
    ]
    assert article_order(rows) == rows[::-1]


def test_kql_severity_controls(db):
    levels = ["Critical", "High", "Medium", "Low", "Unknown"]
    ids = [f"CVE-2025-{1000 + i}" for i in range(5)]
    article = src.parse("Fixture", RSS, 1)[0]
    article.update(CVEs=ids, Published=src.now())
    db.put("article", article["URL"], article)
    for c, level in zip(ids, levels[:4]):
        db.put("nvd", c, {"Severity": level})
    a = AppTest.from_file("../app.py", default_timeout=25).run()
    assert a.radio[0].options[:4] == [
        "Live Threat Intelligence",
        "Vulnerability Intelligence",
        "Microsoft Defender KQL Query Generator",
        "Executive Dashboard",
    ]
    assert a.radio[0].value == "Live Threat Intelligence"
    a.radio[0].set_value("Microsoft Defender KQL Query Generator").run()
    assert [x.label for x in a.checkbox] == levels
    assert [x.value for x in a.checkbox] == [True, True, False, False, False]

    def check(expected):
        assert not a.exception
        assert [x.value for x in a.code] == queries(expected)

    check(ids[:2])
    for i in range(2, 5):
        a.checkbox[i].check().run()
        check(ids[: i + 1])
    for i in range(5):
        a.checkbox[i].uncheck().run()
        check(ids[i + 1 :])
    a.checkbox[3].check().run()
    check([ids[3]])
