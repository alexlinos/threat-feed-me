"""The scoring shown on the dashboard is the scoring that runs (2.9)."""
from __future__ import annotations

import random

import pytest

from threatfeedme.database import Database
from threatfeedme.models import FeedSource, FeedType
from threatfeedme.routers.system import _lineage_of
from threatfeedme.scorer import ConfidenceScorer, republish_map, tier_rules

URL = "https://{}.example.net/l.txt"
CFG = {"scoring": {"high_confidence": {"require_threat_intel": False}}}


@pytest.fixture
def db(tmp_path):
    return Database(str(tmp_path / "t.db"))


def _feed(db, name, entries=(), enabled=True, kind="ip", type_=FeedType.THREAT_INTEL):
    db.add_feed(FeedSource(name=name, url=URL.format(name), feed_type=type_,
                           enabled=enabled, indicator_kind=kind))
    if entries:
        db.add_indicators_bulk([(e, {}) for e in entries], source=name, kind=kind)


def _stored(db):
    with db._cursor() as cur:
        return {r["ip"]: (r["tier"], r["effective_votes"]) for r in
                cur.execute("SELECT ip, tier, effective_votes FROM indicators").fetchall()}


def _by_source(out):
    return {r["source"]: r for r in out["sources"]}


def test_breakdown_equals_the_rescore_for_every_entry(db):
    """Parts add up to the total, and total and tier are the stored ones."""
    rng = random.Random(9)
    pool = [f"45.13.{a}.{b}" for a in range(3) for b in range(1, 90)]
    for i, size in enumerate((250, 120, 90, 60, 40, 30, 20)):
        _feed(db, f"f{i}", rng.sample(pool, size))
    db.add_indicator("45.13.1.0", "f6", {"cidr": "45.13.1.0/24"})
    scorer = ConfidenceScorer(db, CFG)
    scorer.recalculate_all_scores()
    netblocks = scorer._load_netblock_sources()
    stored = _stored(db)
    assert {t for t, _ in stored.values()} == {"high", "medium", "low"}
    for ip, (tier, votes) in stored.items():
        out = scorer.explain_votes(ip, netblocks)
        assert out["tier"] == tier, ip
        assert out["votes"] == pytest.approx(votes, abs=0.001)
        assert sum(r["votes"] for r in out["sources"]) == pytest.approx(votes, abs=0.005)


def test_reasons_name_lineage_overlap_and_networks(db):
    _feed(db, "spamhaus_drop", ["45.13.1.7", "45.13.1.8"])
    _feed(db, "emerging_threats_block", ["45.13.1.7"] + [f"45.13.9.{i}" for i in range(1, 9)])
    _feed(db, "ranges")
    db.add_indicator("45.13.1.0", "ranges", {"cidr": "45.13.1.0/24"})
    rows = _by_source(ConfidenceScorer(db, CFG).explain_votes("45.13.1.7"))
    assert rows["spamhaus_drop"]["votes"] == 0
    assert rows["spamhaus_drop"]["why"] == "republished by emerging_threats_block"
    assert rows["emerging_threats_block"]["why"] == "counted in full"
    assert rows["ranges"]["network"] == "45.13.1.0/24"


def test_a_republisher_left_out_of_the_count_says_so(db):
    both = "45.13.1.7"
    drop = [f"45.13.2.{i}" for i in range(1, 9)]
    dshield = [f"45.13.3.{i}" for i in range(1, 9)]
    _feed(db, "spamhaus_drop", drop + [both])
    _feed(db, "dshield_block", dshield + [both])
    _feed(db, "emerging_threats_block", drop + dshield + [both])
    out = ConfidenceScorer(db, CFG).explain_votes(both)
    assert _by_source(out)["emerging_threats_block"] == {
        "source": "emerging_threats_block", "votes": 0.0,
        "why": "not counted: republishes dshield_block"}
    assert out["tier"] == "medium"


def test_feeds_that_do_not_count_are_still_listed(db):
    """A big feed that would only lower the total, a switched-off one and one
    allowed by a scoped whitelist entry each say why they add nothing."""
    a = [f"45.13.1.{i}" for i in range(1, 51)]
    b = [f"45.13.2.{i}" for i in range(1, 51)]
    shared = "45.13.3.1"
    _feed(db, "a", a + [shared])
    _feed(db, "b", b + [shared])
    _feed(db, "big", a + b + [shared])
    _feed(db, "off", [shared], enabled=False)
    _feed(db, "scoped", [shared])
    db.add_to_whitelist(shared, "ours", "t", feed_name="scoped")
    out = ConfidenceScorer(db, CFG).explain_votes(shared)
    rows = _by_source(out)
    assert out["votes"] == pytest.approx(rows["a"]["votes"] + rows["b"]["votes"], abs=0.002)
    assert rows["big"]["votes"] == 0 and "not counted" in rows["big"]["why"]
    assert rows["off"]["why"] == "switched off"
    assert rows["scoped"]["why"] == "left out by your whitelist"


def test_whitelisted_legacy_and_unknown_entries(db):
    _feed(db, "a", ["45.13.1.1"])
    assert ConfidenceScorer(db, CFG).explain_votes("45.13.1.2") is None
    db.add_to_whitelist("45.13.1.1", "ours", "t")
    assert ConfidenceScorer(db, CFG).explain_votes("45.13.1.1")["reason"] == "on your whitelist"
    legacy = {"scoring": {"tiering": {"method": "legacy"}}}
    assert ConfidenceScorer(db, legacy).explain_votes("45.13.1.1") is None


def test_a_trusted_curator_is_named(db):
    cfg = {"scoring": {"high_confidence": {"authoritative_domain_feeds": ["cur"]}},
           "feeds": [{"name": "cur", "url": URL.format("cur")}]}
    _feed(db, "cur", ["bad.example.net"], kind="domain")
    out = ConfidenceScorer(db, cfg).explain_votes("bad.example.net")
    assert (out["tier"], out["reason"]) == ("high", "cur is a trusted curator")


def test_card_rules_follow_the_config_and_the_roster(db):
    cfg = {"scoring": {
               "tiering": {"medium_threshold": 1.5, "high_threshold": 2.4,
                           "domain_high_threshold": 1.9},
               "high_confidence": {"authoritative_domain_feeds": ["cur", "moved", "idle"]},
               "medium_confidence": {"authoritative_ip_feeds": ["own"]}},
           "feeds": [{"name": n, "url": URL.format(n)} for n in ("cur", "own", "idle")]
                    + [{"name": "moved", "url": "https://old.example.net/"}]}
    plain = tier_rules(cfg, db.get_feed_sources())
    assert plain["high"]["domain"]["rule"] == "More than 1.9 votes"      # no curator on
    assert plain["medium"]["ip"]["rule"] == "More than 1.5 votes"
    for name, on in (("cur", True), ("moved", True), ("idle", False), ("own", True)):
        _feed(db, name, enabled=on)
    rules = tier_rules(cfg, db.get_feed_sources())
    assert rules["high"]["ip"]["rule"] == "More than 2.4 votes"
    assert rules["high"]["domain"]["rule"] == "More than 1.9 votes, or one trusted curator"
    assert rules["high"]["domain"]["detail"] == "Trusted curators: cur"
    assert rules["medium"]["ip"]["rule"] == "More than 1.5 votes, or one trusted feed"
    cfg["scoring"]["tiering"] = {"method": "legacy"}
    assert tier_rules(cfg, []) == {}


def test_lineage_shows_only_installed_feeds():
    m = republish_map({})
    have = {"emerging_threats_block", "spamhaus_drop"}
    assert _lineage_of("emerging_threats_block", m, have)["republishes"] == ["spamhaus_drop"]
    assert _lineage_of("spamhaus_drop", m, have)["republished_by"] == ["emerging_threats_block"]
    assert republish_map({"scoring": {"tiering": {"republishes": {}}}}) == {}
