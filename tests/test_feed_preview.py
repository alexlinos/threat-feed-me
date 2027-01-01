"""Offline tests for Blast Radius Preview (feed_preview.py and /api/feeds/{name}/preview)."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from threatfeedme.database import Database
from threatfeedme.feed_preview import preview_feed_impact
from threatfeedme.models import ConfidenceTier, FeedSource, FeedType

_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(str(tmp_path / "preview-test.db"))


def test_preview_authoritative_domain_feed_shows_direct_to_high_jump(db: Database):
    db.add_feed(FeedSource(
        name="phishing_army",
        url="https://phishing.army/download/phishing_army_blocklist_extended.txt",
        feed_type=FeedType.PHISHING,
        indicator_kind="domain",
        enabled=True,
    ))
    cert = FeedSource(
        name="cert_pl",
        url="https://hole.cert.pl/domains/v2/domains.txt",
        feed_type=FeedType.PHISHING,
        indicator_kind="domain",
        enabled=False,
    )
    db.add_feed(cert)

    db.add_indicators_bulk([
        ("phish-one.bad.org", {"tier": ConfidenceTier.LOW.value, "effective_votes": 1.0}),
        ("phish-two.bad.org", {"tier": ConfidenceTier.LOW.value, "effective_votes": 1.0}),
    ], source="phishing_army", kind="domain")

    cfg = {
        "scoring": {
            "high_confidence": {
                "authoritative_domain_feeds": ["cert_pl"],
            }
        }
    }

    res = preview_feed_impact(
        db,
        cfg,
        cert,
        fetch_fn=lambda _f: [
            {"ip": "phish-one.bad.org"},
            {"ip": "phish-two.bad.org"},
            {"ip": "brand-new.bad.org"},
            {"ip": "evil.github.io"},  # shared platform: guarded from force-High
        ],
    )

    assert res["authoritative"] is True
    assert res["shared_platform_guarded"] == 1
    assert res["net_new"] == 2
    assert res["already_present"] == 2
    assert res["tiers"]["delta"]["high"] == 3
    assert res["tiers"]["projected"]["high"] == 3
    assert res["tiers"]["delta"]["medium"] == 3
    assert res["tiers"]["projected"]["medium"] == 3
    assert res["top_overlaps"][0]["feed"] == "phishing_army"
    assert any("Authoritative domain feed" in w for w in res["warnings"])
    # Read-only guarantee: live DB corpus untouched
    assert db.get_stats_summary()["total"] == 2
    assert db.get_feed_source("cert_pl").enabled is False
    with db._cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM indicators WHERE tier = 'high'").fetchone()[0] == 0


def test_preview_ip_feed_ownership_guard_never_block_and_promotions(db: Database):
    db.add_feed(FeedSource(
        name="abuseipdb_s100_3d",
        url="https://example.org/abuse.txt",
        feed_type=FeedType.THREAT_INTEL,
        enabled=True,
    ))
    db.add_feed(FeedSource(
        name="blocklist_de",
        url="https://example.org/blocklist.txt",
        feed_type=FeedType.THREAT_INTEL,
        enabled=True,
    ))
    candidate = FeedSource(
        name="trapline_ioc",
        url="https://raw.githubusercontent.com/Zikmadol/trapline-ioc/main/active.txt",
        feed_type=FeedType.THREAT_INTEL,
        enabled=False,
    )
    db.add_feed(candidate)

    db.add_indicators_bulk([
        ("45.86.202.10", {"tier": ConfidenceTier.LOW.value, "effective_votes": 1.0}),
        ("45.86.202.20", {"tier": ConfidenceTier.MEDIUM.value, "effective_votes": 1.75}),
        ("45.86.202.97", {"tier": ConfidenceTier.LOW.value, "effective_votes": 1.0}),
        ("45.86.202.99", {"tier": ConfidenceTier.LOW.value, "effective_votes": 1.0}),
    ], source="abuseipdb_s100_3d", kind="ip")
    db.add_indicators_bulk([
        ("45.86.202.20", {"tier": ConfidenceTier.MEDIUM.value, "effective_votes": 1.75}),
        ("45.86.202.95", {"tier": ConfidenceTier.LOW.value, "effective_votes": 1.0}),
        ("45.86.202.96", {"tier": ConfidenceTier.LOW.value, "effective_votes": 1.0}),
        ("45.86.202.98", {"tier": ConfidenceTier.LOW.value, "effective_votes": 1.0}),
    ], source="blocklist_de", kind="ip")
    # Force tier/votes in DB to match deterministic starting state
    with db._cursor() as cur:
        cur.execute(
            "UPDATE indicators SET tier = 'low', effective_votes = 1.0 "
            "WHERE ip IN ('45.86.202.10', '45.86.202.95', '45.86.202.96', '45.86.202.97', '45.86.202.98', '45.86.202.99')"
        )
        cur.execute("UPDATE indicators SET tier = 'medium', effective_votes = 1.75 WHERE ip = '45.86.202.20'")

    db.add_never_block("91.192.240.99", kind="ip", reason="partner")

    cfg = {
        "safety": {"drop_private_reserved": True, "protect_known_good": False},
        "ownership_guard": {"enabled": True, "remote_enabled": False},
        "scoring": {"tiering": {"medium_threshold": 1.1, "high_threshold": 2.0}},
    }

    res = preview_feed_impact(
        db,
        cfg,
        candidate,
        fetch_fn=lambda _f: [
            {"ip": "45.86.202.10"},     # promotes low -> medium
            {"ip": "45.86.202.20"},     # promotes medium -> high
            {"ip": "45.86.202.30"},     # net new
            {"ip": "172.70.188.103"},   # Cloudflare (Ownership Guard)
            {"ip": "91.192.240.99"},    # Never-Block
            {"ip": "10.0.0.5"},         # Private RFC1918 (SafetyFilter)
        ],
    )

    assert res["parsed_count"] == 6
    assert res["safety_excluded"] == 1
    assert res["ownership_guard_hits"] == 1
    assert res["ownership_guard_vendors"] == {"cloudflare": 1}
    assert res["never_block_hits"] == 1
    assert res["eligible_count"] == 3
    assert res["net_new"] == 1
    assert res["tiers"]["current"]["medium"] == 1
    assert res["tiers"]["delta"]["high"] == 1
    assert res["tiers"]["delta"]["medium"] == 1  # cumulative Medium: +1 low->medium; medium->high stays in Medium
    assert res["tiers"]["projected"]["medium"] == 2
    assert res["tiers"]["delta"]["everything"] == 1
    assert db.get_stats_summary()["total"] == 7

    serialized = json.dumps(res)
    for raw_ip in ("45.86.202.10", "45.86.202.20", "45.86.202.30", "172.70.188.103", "91.192.240.99"):
        assert raw_ip not in serialized


def test_preview_endpoint_statuses(db: Database, monkeypatch):
    from fastapi import HTTPException
    from threatfeedme import core
    from threatfeedme import feed_preview
    from threatfeedme.routers import feeds as feeds_mod

    db.add_feed(FeedSource(
        name="trapline_ioc",
        url="https://raw.githubusercontent.com/Zikmadol/trapline-ioc/main/active.txt",
        feed_type=FeedType.THREAT_INTEL,
        enabled=False,
    ))
    db.add_feed(FeedSource(
        name="keyed_feed",
        url="https://example.org/keyed.txt",
        feed_type=FeedType.THREAT_INTEL,
        requires_auth=True,
        auth_env="MISSING_TEST_KEY",
        enabled=False,
    ))

    monkeypatch.setitem(core.__dict__, "db", db)
    monkeypatch.setitem(core.__dict__, "config", {})
    monkeypatch.delenv("MISSING_TEST_KEY", raising=False)

    with pytest.raises(HTTPException) as exc_404:
        feeds_mod.preview_feed("no_such_feed", _=True, _csrf=True)
    assert exc_404.value.status_code == 404

    with pytest.raises(HTTPException) as exc_400:
        feeds_mod.preview_feed("keyed_feed", _=True, _csrf=True)
    assert exc_400.value.status_code == 400

    monkeypatch.setattr(
        feed_preview,
        "preview_feed_impact",
        lambda _db, _cfg, feed: {"feed": feed.name, "net_new": 5},
    )
    ok = feeds_mod.preview_feed("trapline_ioc", _=True, _csrf=True)
    assert ok == {"feed": "trapline_ioc", "net_new": 5}

    def boom(_db, _cfg, _feed):
        raise RuntimeError("upstream timeout")

    monkeypatch.setattr(feed_preview, "preview_feed_impact", boom)
    with pytest.raises(HTTPException) as exc_502:
        feeds_mod.preview_feed("trapline_ioc", _=True, _csrf=True)
    assert exc_502.value.status_code == 502


def test_preview_cidr_feed_matches_existing_network_address(db: Database):
    from threatfeedme.feed_preview import _NoCacheDB

    stub = _NoCacheDB()
    assert stub.get_feed_http_cache("x") == (None, None)
    assert stub.set_feed_http_cache("x", "etag", "lm") is None

    db.add_feed(FeedSource(
        name="spamhaus_drop",
        url="https://www.spamhaus.org/drop/drop.txt",
        feed_type=FeedType.SPAM,
        enabled=True,
    ))
    candidate = FeedSource(
        name="cidr_candidate",
        url="https://example.org/cidr.txt",
        feed_type=FeedType.THREAT_INTEL,
        enabled=False,
    )
    db.add_feed(candidate)

    # DB stores canonical bare network address in indicators.ip for CIDR rows
    db.add_indicators_bulk([("45.86.202.0", {"cidr": "45.86.202.0/24"})], source="spamhaus_drop", kind="ip")

    res = preview_feed_impact(
        db,
        {"ownership_guard": {"enabled": False}},
        candidate,
        fetch_fn=lambda _f: [{"ip": "45.86.202.0", "cidr": "45.86.202.0/24"}],
    )
    assert res["already_present"] == 1
    assert res["net_new"] == 0
    assert res["top_overlaps"][0]["feed"] == "spamhaus_drop"
    assert res["top_overlaps"][0]["pct"] == 100.0
