"""Regression tests for 2.8.3 codebase review fixes (#1-#5, #7)."""

from __future__ import annotations

from threatfeedme.database import Database
from threatfeedme.feed_ingestor import NOT_MODIFIED
from threatfeedme.feed_preview import _NoCacheDB, preview_feed_impact
from threatfeedme.models import FeedSource, FeedType
from threatfeedme.pipeline import build_ingestor
from threatfeedme.safety import SafetyFilter


def test_cidr_update_bumps_serve_fingerprint_single_and_bulk(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    db.add_indicator("45.33.32.0", "dshield_block", {"cidr": "45.33.32.0/24"}, kind="ip")
    fp_initial = db.serve_fingerprint()

    # Same CIDR should not churn serve_stamp
    db.add_indicator("45.33.32.0", "dshield_block", {"cidr": "45.33.32.0/24"}, kind="ip")
    assert db.serve_fingerprint() == fp_initial

    # Updating /24 -> /25 via add_indicator must invalidate serve_fingerprint
    db.add_indicator("45.33.32.0", "dshield_block", {"cidr": "45.33.32.0/25"}, kind="ip")
    fp_after_single = db.serve_fingerprint()
    assert fp_after_single != fp_initial

    # Updating /25 -> /26 via add_indicators_bulk must also invalidate
    db.add_indicators_bulk(
        [("45.33.32.0", {"cidr": "45.33.32.0/26"})],
        source="dshield_block",
        kind="ip",
    )
    fp_after_bulk = db.serve_fingerprint()
    assert fp_after_bulk != fp_after_single


def test_query_indicators_pagination_excludes_whitelisted_host_overlapping_cidr(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    db.add_indicator("198.51.100.0", "dshield_block", {"cidr": "198.51.100.0/24"}, kind="ip")
    db.add_indicator("45.33.32.10", "blocklist_de", {}, kind="ip")
    # Global bare-IP whitelist entry overlapping the /24 indicator
    db.add_to_whitelist("198.51.100.5", "customer edge", "test")

    page1 = db.query_indicators(limit=1, offset=0)
    assert page1["total"] == 1
    assert len(page1["rows"]) == 1
    assert page1["rows"][0]["ip"] == "45.33.32.10"

    page2 = db.query_indicators(limit=1, offset=1)
    assert page2["total"] == 1
    assert page2["rows"] == []


def test_build_ingestor_uses_production_key_policy_and_safety(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    cfg = {
        "safety": {"allow_private_feed_urls": True},
        "feeds": [
            {
                "name": "urlhaus_keyed",
                "url": "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv",
                "auth_env": "URLHAUS_AUTH_KEY",
            }
        ],
    }
    ing = build_ingestor(db, cfg, fetch_db=_NoCacheDB())
    assert isinstance(ing.safety, SafetyFilter)
    assert ing.allow_private_urls is True
    assert ing.key_policy.may_send(
        "URLHAUS_AUTH_KEY",
        "https://urlhaus-api.abuse.ch/v2/files/exports/test/recent.csv",
    ) is True
    assert ing.key_policy.may_send(
        "URLHAUS_AUTH_KEY",
        "https://evil.example/recent.csv",
    ) is False


def test_preview_feed_impact_handles_not_modified(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    feed = FeedSource(
        name="honeydb_bad_hosts",
        url="https://honeydb.io/api/bad-hosts",
        feed_type=FeedType.THREAT_INTEL,
        indicator_kind="ip",
        enabled=False,
    )
    res = preview_feed_impact(db, {"feeds": []}, feed, fetch_fn=lambda _f: NOT_MODIFIED)
    assert res["parsed_count"] == 0
    assert res["eligible_count"] == 0


def test_preview_feed_impact_uses_never_block_matcher_for_cidr_and_wildcards(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    # IP CIDR containment + single-IP overlapping a feed CIDR (routable test blocks)
    db.add_never_block("203.113.100.0/24", kind="ip", reason="office net", added_by="test")
    db.add_never_block("45.33.32.42", kind="ip", reason="single host", added_by="test")
    ip_feed = FeedSource(
        name="cand_ip",
        url="https://example.org/ips.txt",
        feed_type=FeedType.THREAT_INTEL,
        indicator_kind="ip",
        enabled=False,
    )
    ip_res = preview_feed_impact(
        db,
        {"feeds": []},
        ip_feed,
        fetch_fn=lambda _f: [
            {"ip": "203.113.100.10"},                      # contained in /24 -> blocked
            {"ip": "45.33.32.0", "cidr": "45.33.32.0/24"},  # overlaps .42 -> blocked
            {"ip": "185.220.101.1"},                      # clean -> eligible
        ],
    )
    assert ip_res["never_block_hits"] == 2
    assert ip_res["eligible_count"] == 1

    # Domain wildcard matching
    db.add_never_block("*.corp.testsite.org", kind="domain", reason="corp domains", added_by="test")
    dom_feed = FeedSource(
        name="cand_dom",
        url="https://example.org/domains.txt",
        feed_type=FeedType.THREAT_INTEL,
        indicator_kind="domain",
        enabled=False,
    )
    dom_res = preview_feed_impact(
        db,
        {"feeds": []},
        dom_feed,
        fetch_fn=lambda _f: [
            {"ip": "api.corp.testsite.org"},
            {"ip": "corp.testsite.org"},
            {"ip": "evil-phish.bad"},
        ],
    )
    assert dom_res["never_block_hits"] == 2
    assert dom_res["eligible_count"] == 1


def test_preview_feed_impact_reuses_scorer_effective_votes_and_intel_gate(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    db.add_feed(FeedSource(name="feed_a", url="https://a.example/list.txt", feed_type=FeedType.THREAT_INTEL, enabled=True))
    db.add_feed(FeedSource(name="feed_b", url="https://b.example/list.txt", feed_type=FeedType.THREAT_INTEL, enabled=True))
    db.add_indicators_bulk([("45.33.32.10", {}), ("45.33.32.11", {})], source="feed_a", kind="ip")
    db.add_indicators_bulk([("45.33.32.10", {})], source="feed_b", kind="ip")

    # Candidate overlaps feed_a on 1/2 entries (50%) and feed_b on 1/2 (50%)
    cand = FeedSource(
        name="cand_custom",
        url="https://c.example/list.txt",
        feed_type=FeedType.THREAT_INTEL,
        indicator_kind="ip",
        enabled=False,
    )
    cfg = {
        "feeds": [
            {"name": "feed_a", "url": "https://a.example/list.txt", "feed_type": "threat_intel"},
            {"name": "feed_b", "url": "https://b.example/list.txt", "feed_type": "threat_intel"},
            {"name": "cand_custom", "url": "https://c.example/list.txt", "feed_type": "threat_intel"},
        ],
        "scoring": {
            "tiering": {"method": "effective_votes", "medium_floor": 1.1, "high_floor": 2.0},
            "high_confidence": {"require_threat_intel": True},
        },
    }
    res = preview_feed_impact(
        db,
        cfg,
        cand,
        fetch_fn=lambda _f: [{"ip": "45.33.32.10"}, {"ip": "45.33.32.12"}],
    )
    # 45.33.32.10 now has feed_a + feed_b + cand_custom -> independent pair = 2.0 votes
    # (exact scorer checks votes > 2.0 for HIGH, so 2.0 is MEDIUM rather than heuristic >= high_b)
    assert res["tiers"]["delta"]["high"] == 0
    assert res["tiers"]["delta"]["medium"] == 1
