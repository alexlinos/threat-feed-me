"""Offline tests for feed_metadata, feed_report, and governance report endpoints."""

from __future__ import annotations

from pathlib import Path
import yaml
import pytest

from threatfeedme.database import Database
from threatfeedme.feed_metadata import (
    FEED_METADATA,
    REQUIRED_METADATA_FIELDS,
    get_feed_metadata,
)
from threatfeedme.feed_report import build_feed_report, render_feed_report_markdown
from threatfeedme.models import FeedSource, FeedType

_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(str(tmp_path / "report-test.db"))


def test_every_catalog_feed_has_complete_metadata():
    catalog = yaml.safe_load((_ROOT / "feed_catalog.yaml").read_text(encoding="utf-8"))
    names = [f["name"] for f in catalog["feeds"]]
    missing = [n for n in names if n not in FEED_METADATA]
    assert not missing, f"Missing feed_metadata entries: {missing}"

    for name, meta in FEED_METADATA.items():
        for field in REQUIRED_METADATA_FIELDS:
            assert field in meta, f"{name} missing {field}"
            if field != "attribution" and field != "commercial_ok":
                assert isinstance(meta[field], str) and meta[field].strip(), (
                    f"{name}.{field} must be non-empty"
                )
        assert meta["commercial_ok"] in (True, False, "terms")
        for val in meta.values():
            if isinstance(val, str):
                assert "\u2014" not in val, f"Em dash found in {name}"


def test_get_feed_metadata_custom_fallback():
    meta = get_feed_metadata("my_internal_soc_list")
    assert meta["publisher"] == "Operator / Custom"
    assert meta["source_type"] == "custom"


def test_build_feed_report_and_markdown_no_raw_indicator_leak(db: Database):
    db.add_feed(FeedSource(
        name="tweetfeed_ips",
        url="https://api.tweetfeed.live/v1/blocklist/ips.txt",
        feed_type=FeedType.MALWARE,
        enabled=True,
    ), added_by="seed")
    db.add_feed(FeedSource(
        name="dataplane_sshpwauth",
        url="https://dataplane.org/sshpwauth.txt",
        feed_type=FeedType.THREAT_INTEL,
        enabled=True,
    ), added_by="seed")
    db.add_feed(FeedSource(
        name="trapline_ioc",
        url="https://raw.githubusercontent.com/Zikmadol/trapline-ioc/main/active.txt",
        feed_type=FeedType.THREAT_INTEL,
        enabled=True,
    ), added_by="sync-catalog")
    db.add_feed(FeedSource(
        name="cert_pl",
        url="https://hole.cert.pl/domains/v2/domains.txt",
        feed_type=FeedType.PHISHING,
        indicator_kind="domain",
        enabled=True,
    ), added_by="seed")
    db.add_feed(FeedSource(
        name="custom_soc_block",
        url="https://soc.internal/block.txt",
        feed_type=FeedType.CUSTOM,
        enabled=True,
    ), added_by="dashboard")
    # Shipped once, gone from the metadata since: not the operator's own feed.
    db.add_feed(FeedSource(name="old_shipped_feed", url="https://example.net/old.txt",
                           feed_type=FeedType.THREAT_INTEL, enabled=False), added_by="sync-defaults")

    db.add_indicators_bulk([("203.0.113.10", {}), ("203.0.113.11", {})], source="old_shipped_feed", kind="ip")
    db.add_indicators_bulk([("203.0.113.10", {}), ("203.0.113.11", {})], source="tweetfeed_ips", kind="ip")
    db.add_indicators_bulk([("203.0.113.10", {}), ("198.51.100.20", {})], source="dataplane_sshpwauth", kind="ip")
    db.add_indicators_bulk([("198.51.100.30", {})], source="trapline_ioc", kind="ip")
    db.add_indicators_bulk([("192.0.2.40", {})], source="custom_soc_block", kind="ip")
    db.add_indicators_bulk([("phish-cert.bad.org", {})], source="cert_pl", kind="domain")
    with db._cursor() as cur:
        cur.execute("UPDATE indicators SET tier = 'high' WHERE ip = '203.0.113.10'")
        cur.execute("UPDATE indicators SET tier = 'medium' WHERE ip = '198.51.100.20'")
        cur.execute("UPDATE indicators SET tier = 'high' WHERE ip = 'phish-cert.bad.org'")

    cfg = {
        "scoring": {"high_confidence": {"authoritative_domain_feeds": ["cert_pl"]}},
        "ownership_guard": {"enabled": True},
    }
    report = build_feed_report(db, cfg)

    ex = report["executive"]
    assert ex["enabled_feeds"] == 5
    assert ex["custom_feeds"] == 1
    assert ex["non_commercial_enabled"] == ["dataplane_sshpwauth"]
    assert ex["tiers"]["ip_total"] == 5
    assert ex["tiers"]["ip_high"] == 1
    assert ex["tiers"]["ip_medium"] == 2
    assert ex["tiers"]["domain_total"] == 1
    assert ex["tiers"]["domain_high"] == 1
    assert ex["tiers"]["domain_medium"] == 1
    assert len(report["catalog_feeds"]) == 5
    # The switched-off copy holds all of tweetfeed_ips, and is not named for it.
    tweet = next(r for r in report["catalog_feeds"] if r["name"] == "tweetfeed_ips")
    assert tweet["top_overlap"]["feed"] == "dataplane_sshpwauth"
    assert tweet["top_overlap"]["holds"] is False
    assert len(report["custom_feeds"]) == 1
    cert_row = next(r for r in report["catalog_feeds"] if r["name"] == "cert_pl")
    assert cert_row["authoritative"] is True
    assert any(a["feed"] == "trapline_ioc" for a in report["attributions"])

    md = render_feed_report_markdown(report)
    assert "Feed Governance & Provenance Report" in md
    assert "tweetfeed_ips" in md
    assert "custom_soc_block" in md
    assert "Trapline IOC feed" in md
    assert "\u2014" not in md
    for raw_ip in ("203.0.113.10", "203.0.113.11", "198.51.100.20", "198.51.100.30", "192.0.2.40"):
        assert raw_ip not in md


def test_report_endpoints_json_md_and_html(db: Database, monkeypatch):
    from fastapi import HTTPException
    from fastapi.templating import Jinja2Templates
    from starlette.requests import Request
    from threatfeedme import core
    from threatfeedme.routers import system as sysmod

    db.add_feed(FeedSource(
        name="tweetfeed_ips",
        url="https://api.tweetfeed.live/v1/blocklist/ips.txt",
        feed_type=FeedType.MALWARE,
        enabled=True,
    ), added_by="seed")

    monkeypatch.setitem(core.__dict__, "db", db)
    monkeypatch.setitem(core.__dict__, "config", {"scoring": {}, "ownership_guard": {"enabled": True}})
    monkeypatch.setitem(
        core.__dict__,
        "templates",
        Jinja2Templates(directory=str(_ROOT / "src" / "threatfeedme" / "templates")),
    )

    data = sysmod.get_feed_report(format="json", _=True)
    assert data["executive"]["enabled_feeds"] == 1

    md_resp = sysmod.get_feed_report(format="md", _=True)
    assert md_resp.status_code == 200
    assert "text/markdown" in md_resp.media_type
    assert b"tweetfeed_ips" in md_resp.body

    with pytest.raises(HTTPException) as exc:
        sysmod.get_feed_report(format="xml", _=True)
    assert exc.value.status_code == 400

    req = Request({"type": "http", "method": "GET", "path": "/report/feeds", "headers": []})
    html_resp = sysmod.feed_report_page(req, _=True)
    assert html_resp.status_code == 200
    assert html_resp.headers["X-Frame-Options"] == "DENY"
    body = html_resp.body.decode("utf-8")
    assert "Feed Governance &amp; Provenance Report" in body
    assert "tweetfeed_ips" in body
    assert "fonts.googleapis.com" not in body
    assert "\u2014" not in body


def test_overlap_says_which_feed_is_inside_which(tmp_path):
    db = Database(str(tmp_path / "overlap.db"))
    for name in ("big_feed", "small_feed"):
        db.add_feed(FeedSource(name=name, url=f"https://example.net/{name}.txt",
                               feed_type=FeedType.CUSTOM, enabled=True), added_by="dashboard")
    ips = [(f"203.0.113.{i}", {}) for i in range(1, 11)]
    db.add_indicators_bulk(ips, source="big_feed", kind="ip")
    db.add_indicators_bulk(ips[:4], source="small_feed", kind="ip")
    md = render_feed_report_markdown(build_feed_report(db, {}))
    assert "holds 100% of `small_feed`" in md
    assert "100% in `big_feed`" in md
