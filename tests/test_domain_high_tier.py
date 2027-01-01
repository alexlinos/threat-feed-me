"""Tests for domain High-tier thresholds and keyless authoritative curators (2.8.0)."""

from __future__ import annotations

from pathlib import Path

import yaml

from threatfeedme.database import Database
from threatfeedme.models import ConfidenceTier, FeedSource, FeedType
from threatfeedme.scorer import ConfidenceScorer

_ROOT = Path(__file__).resolve().parent.parent


def test_domain_high_threshold_promotes_independent_pair_without_affecting_ips(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    scorer = ConfidenceScorer(db, {"scoring": {
        "tiering": {"medium_threshold": 1.33, "high_threshold": 2.1,
                    "domain_high_threshold": 1.85},
        "high_confidence": {"require_threat_intel": False}}})
    assert scorer.thresholds_for("domain") == (1.33, 1.85)
    assert scorer.thresholds_for("ip") == (1.33, 2.1)

    dom, ip = scorer.thresholds_for("domain"), scorer.thresholds_for("ip")
    pair = ["cyberhost", "hagezi_threat_intel"]
    assert scorer._tier_from_votes(1.98, pair, *dom, kind="domain") == ConfidenceTier.HIGH
    assert scorer._tier_from_votes(1.57, pair, *dom, kind="domain") == ConfidenceTier.MEDIUM
    assert scorer._tier_from_votes(1.98, ["a", "b"], *ip, kind="ip") == ConfidenceTier.MEDIUM


def test_shipped_config_domain_high_defaults_and_shared_platform_guard(tmp_path):
    cfg = yaml.safe_load((_ROOT / "config.yaml").read_text(encoding="utf-8"))
    tiering = cfg["scoring"]["tiering"]
    assert tiering["domain_high_threshold"] == 1.85
    assert (tiering["medium_threshold"], tiering["high_threshold"]) == (1.33, 2.1)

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
