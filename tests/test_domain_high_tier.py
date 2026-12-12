"""Tests for domain High-tier thresholds and keyless authoritative curators (2.8.0)."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from threatfeedme.database import Database
from threatfeedme.models import ConfidenceTier, FeedSource, FeedType
from threatfeedme.scorer import ConfidenceScorer

_ROOT = Path(__file__).resolve().parent.parent


def test_domain_high_threshold_promotes_independent_pair_without_affecting_ips(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    cfg = {
        "scoring": {
            "tiering": {
                "method": "effective_votes",
                "medium_floor": 1.1,
                "high_floor": 2.0,
                "domain_high_threshold": 1.85,
            },
            "high_confidence": {"require_threat_intel": False},
        }
    }
    scorer = ConfidenceScorer(db, cfg)

    assert scorer._clamp_breaks(1.29, 2.07, kind="domain") == (1.29, 1.85)
    assert scorer._clamp_breaks(1.36, 2.23, kind="ip") == (1.36, 2.23)

    med_d, high_d = scorer._clamp_breaks(1.29, 2.07, kind="domain")
    assert scorer._tier_from_votes(1.98, ["cyberhost", "hagezi_threat_intel"], med_d, high_d, kind="domain") == ConfidenceTier.HIGH
    assert scorer._tier_from_votes(1.57, ["phishing_army", "hagezi_threat_intel"], med_d, high_d, kind="domain") == ConfidenceTier.MEDIUM

    med_i, high_i = scorer._clamp_breaks(1.36, 2.23, kind="ip")
    assert scorer._tier_from_votes(1.98, ["a", "b"], med_i, high_i, kind="ip") == ConfidenceTier.MEDIUM


def test_stored_domain_breaks_clamp_to_domain_high_threshold_without_drift(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    db.set_setting(ConfidenceScorer.TIER_BREAKS_KEY_DOMAINS, json.dumps({"medium": 1.29, "high": 2.07}))
    db.set_setting(
        ConfidenceScorer.TIER_FINGERPRINT_KEY_DOMAINS,
        json.dumps({"votes": [1.0] * 8, "sources": {}}),
    )

    scorer = ConfidenceScorer(
        db,
        {"scoring": {"tiering": {"medium_floor": 1.1, "high_floor": 2.0, "domain_high_threshold": 1.85}}},
    )
    med_b, high_b = scorer._breaks_for_votes([1.0], kind="domain")
    assert med_b == 1.29
    assert high_b == 1.85


def test_shipped_config_domain_high_defaults_and_shared_platform_guard(tmp_path):
    cfg = yaml.safe_load((_ROOT / "config.yaml").read_text(encoding="utf-8"))
    tiering = cfg["scoring"]["tiering"]
    assert tiering["domain_high_threshold"] == 1.85
    assert tiering["high_floor"] == 2.0

    auth = set(cfg["scoring"]["high_confidence"]["authoritative_domain_feeds"])
    assert {"openphish_community", "phishunt", "drb_ra_c2", "urlhaus_keyed", "cert_pl"} <= auth

    db = Database(str(tmp_path / "t.db"))
    db.add_feed(FeedSource(
        name="openphish_community",
        url="https://openphish.com/feed.txt",
        feed_type=FeedType.THREAT_INTEL,
        indicator_kind="domain",
        enabled=True,
    ))
    scorer = ConfidenceScorer(db, cfg)
    assert scorer._tier_from_votes(1.0, ["openphish_community"], 1.1, 1.85, kind="domain", value="phish-site.bad.org") == ConfidenceTier.HIGH
    assert scorer._tier_from_votes(1.0, ["openphish_community"], 1.1, 1.85, kind="domain", value="evil.github.io") == ConfidenceTier.LOW
