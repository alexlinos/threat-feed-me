"""Tests for authoritative_ip_feeds fast-track to Medium and catalog v8 additions (2.8.1)."""

from __future__ import annotations

from pathlib import Path
import logging

import yaml

from threatfeedme.database import Database
from threatfeedme.feed_metadata import FEED_METADATA
from threatfeedme.feed_preview import preview_feed_impact
from threatfeedme.models import ConfidenceTier, FeedSource, FeedType
from threatfeedme.scorer import ConfidenceScorer, FP_DEGRADED_FACTOR

_ROOT = Path(__file__).resolve().parent.parent


def _base_cfg(*feeds):
    return {
        "feeds": list(feeds),
        "scoring": {
            "tiering": {
                "method": "effective_votes",
                "medium_floor": 1.1,
                "high_floor": 2.0,
            },
            "high_confidence": {"require_threat_intel": False},
            "medium_confidence": {
                "authoritative_ip_feeds": ["crowdsec_local", "honeydb_mydata"],
            },
        },
    }


def test_authoritative_ip_feed_promotes_single_sighting_to_medium_without_downgrading_high(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    feed_cfg = {
        "name": "crowdsec_local",
        "url": "https://crowdsec-lapi/v1/decisions?origins=crowdsec,cscli",
        "feed_type": "threat_intel",
    }
    other_cfg = {
        "name": "blocklist_de",
        "url": "https://lists.blocklist.de/lists/all.txt",
        "feed_type": "threat_intel",
    }
    db.add_feed(FeedSource(name=feed_cfg["name"], url=feed_cfg["url"], feed_type=FeedType.THREAT_INTEL, enabled=True))
    db.add_feed(FeedSource(name=other_cfg["name"], url=other_cfg["url"], feed_type=FeedType.THREAT_INTEL, enabled=True))

    scorer = ConfidenceScorer(db, _base_cfg(feed_cfg, other_cfg))

    assert scorer._tier_from_votes(1.0, ["crowdsec_local"], 1.1, 2.0, kind="ip", value="198.51.100.10") == ConfidenceTier.MEDIUM
    assert scorer._tier_from_votes(1.0, ["blocklist_de"], 1.1, 2.0, kind="ip", value="198.51.100.11") == ConfidenceTier.LOW
    assert scorer._tier_from_votes(2.5, ["crowdsec_local", "blocklist_de"], 1.1, 2.0, kind="ip", value="198.51.100.12") == ConfidenceTier.HIGH


def test_authoritative_ip_feed_requires_matching_provenance(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    feed_cfg = {
        "name": "crowdsec_local",
        "url": "https://crowdsec-lapi/v1/decisions?origins=crowdsec,cscli",
        "feed_type": "threat_intel",
    }
    db.add_feed(FeedSource(
        name="crowdsec_local",
        url="https://attacker.example/other.txt",
        feed_type=FeedType.THREAT_INTEL,
        enabled=True,
    ))
    db.add_feed(FeedSource(
        name="honeydb_mydata",
        url="https://honeydb.io/api/bad-hosts/mydata",
        feed_type=FeedType.THREAT_INTEL,
        local_file=True,
        enabled=True,
    ))
    h_cfg = {
        "name": "honeydb_mydata",
        "url": "https://honeydb.io/api/bad-hosts/mydata",
        "feed_type": "threat_intel",
    }

    scorer = ConfidenceScorer(db, _base_cfg(feed_cfg, h_cfg))
    assert scorer.authoritative_ip_sources == set()
    assert scorer._tier_from_votes(1.0, ["crowdsec_local"], 1.1, 2.0, kind="ip", value="198.51.100.20") == ConfidenceTier.LOW
    assert scorer._tier_from_votes(1.0, ["honeydb_mydata"], 1.1, 2.0, kind="ip", value="198.51.100.21") == ConfidenceTier.LOW


def test_authoritative_ip_feed_revokes_when_fp_degraded(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    feed_cfg = {
        "name": "crowdsec_local",
        "url": "https://crowdsec-lapi/v1/decisions?origins=crowdsec,cscli",
        "feed_type": "threat_intel",
    }
    db.add_feed(FeedSource(name=feed_cfg["name"], url=feed_cfg["url"], feed_type=FeedType.THREAT_INTEL, enabled=True))

    scorer = ConfidenceScorer(db, _base_cfg(feed_cfg))
    scorer.feed_penalty["crowdsec_local"] = FP_DEGRADED_FACTOR - 0.05

    assert scorer._tier_from_votes(1.0, ["crowdsec_local"], 1.1, 2.0, kind="ip", value="198.51.100.30") == ConfidenceTier.LOW


def test_preview_feed_impact_simulates_authoritative_ip_feed_promotion(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    db.add_feed(FeedSource(name="blocklist_de", url="https://lists.blocklist.de/lists/all.txt", feed_type=FeedType.THREAT_INTEL, enabled=True))
    db.add_indicators_bulk([("45.33.32.156", {})], source="blocklist_de", kind="ip")

    feed = FeedSource(
        name="crowdsec_local",
        url="https://crowdsec-lapi/v1/decisions?origins=crowdsec,cscli",
        feed_type=FeedType.THREAT_INTEL,
        indicator_kind="ip",
        enabled=False,
    )
    cfg = _base_cfg(
        {"name": "blocklist_de", "url": "https://lists.blocklist.de/lists/all.txt", "feed_type": "threat_intel"},
        {"name": feed.name, "url": feed.url, "feed_type": "threat_intel"},
    )

    res = preview_feed_impact(
        db,
        cfg,
        feed,
        fetch_fn=lambda _f: [{"ip": "45.33.32.156"}, {"ip": "45.33.32.157"}],
    )
    assert res["authoritative"] is True
    assert res["tiers"]["delta"]["medium"] == 2
    assert res["tiers"]["projected"]["medium"] == 2
    assert any("Authoritative IP feed" in w for w in res["warnings"])


def test_shipped_config_and_catalog_v8_include_authoritative_ips_and_carpathian():
    cfg = yaml.safe_load((_ROOT / "config.yaml").read_text(encoding="utf-8"))
    auth_ips = set(cfg["scoring"]["medium_confidence"]["authoritative_ip_feeds"])
    assert {"crowdsec_local", "honeydb_mydata"} <= auth_ips

    catalog = yaml.safe_load((_ROOT / "feed_catalog.yaml").read_text(encoding="utf-8"))
    assert catalog["catalog_version"] == 8
    by_name = {f["name"]: f for f in catalog["feeds"]}
    assert "carpathian_ti" in by_name
    assert by_name["carpathian_ti"].get("enabled") is False
    assert "enabled" not in by_name["netapi_nightwatch"]
    assert "carpathian_ti" in FEED_METADATA


def test_authoritative_ip_feed_does_not_promote_domains_or_custom_intel_gate(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    custom_cfg = {
        "name": "crowdsec_local",
        "url": "https://crowdsec-lapi/v1/decisions?origins=crowdsec,cscli",
        "feed_type": "custom",
    }
    db.add_feed(FeedSource(name=custom_cfg["name"], url=custom_cfg["url"], feed_type=FeedType.CUSTOM, enabled=True))
    cfg = _base_cfg(custom_cfg)
    cfg["scoring"]["high_confidence"]["require_threat_intel"] = True

    scorer = ConfidenceScorer(db, cfg)
    assert scorer._tier_from_votes(1.0, ["crowdsec_local"], 1.1, 2.0, kind="domain", value="evil.example") == ConfidenceTier.LOW
    assert scorer._tier_from_votes(1.0, ["crowdsec_local"], 1.1, 2.0, kind="ip", value="45.33.32.160") == ConfidenceTier.LOW


def test_disabled_authoritative_ip_feed_casts_no_warning_and_stays_disabled(tmp_path, caplog):
    db = Database(str(tmp_path / "t.db"))
    feed_cfg = {
        "name": "crowdsec_local",
        "url": "https://crowdsec-lapi/v1/decisions?origins=crowdsec,cscli",
        "feed_type": "threat_intel",
    }
    db.add_feed(FeedSource(
        name="crowdsec_local",
        url="https://other.example/disabled.txt",
        feed_type=FeedType.THREAT_INTEL,
        enabled=False,
    ))
    with caplog.at_level(logging.WARNING, logger="threatfeedme.scorer"):
        scorer = ConfidenceScorer(db, _base_cfg(feed_cfg))

    assert "crowdsec_local" in scorer.disabled_sources
    assert not any("authoritative_ip_feeds" in rec.message for rec in caplog.records)


def test_preview_feed_impact_respects_never_block_and_fp_degradation(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    feed = FeedSource(
        name="crowdsec_local",
        url="https://crowdsec-lapi/v1/decisions?origins=crowdsec,cscli",
        feed_type=FeedType.THREAT_INTEL,
        indicator_kind="ip",
        enabled=False,
    )
    db.add_feed(feed)
    db.add_never_block("45.33.32.161", kind="ip", reason="customer edge", added_by="test")
    cfg = _base_cfg({"name": feed.name, "url": feed.url, "feed_type": "threat_intel"})

    res = preview_feed_impact(
        db,
        cfg,
        feed,
        fetch_fn=lambda _f: [{"ip": "45.33.32.161"}, {"ip": "45.33.32.162"}],
    )
    assert res["never_block_hits"] == 1
    assert res["tiers"]["delta"]["medium"] == 1

    # FP degradation revokes authoritative preview status
    for i in range(10):
        ip = f"45.33.32.{170 + i}"
        db.add_indicator(ip, feed.name, {})
        db.record_false_positive(ip, [feed.name])
    degraded = preview_feed_impact(
        db,
        cfg,
        feed,
        fetch_fn=lambda _f: [{"ip": "45.33.32.162"}],
    )
    assert degraded["authoritative"] is False
    assert degraded["tiers"]["delta"]["medium"] == 0
