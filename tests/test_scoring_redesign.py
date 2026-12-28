"""Scoring that stays put when the feed roster changes (2.9)."""
from __future__ import annotations

from itertools import combinations
from pathlib import Path

import pytest
import yaml

from threatfeedme.database import Database
from threatfeedme.exporter import row_included
from threatfeedme.models import FeedSource, FeedType
from threatfeedme.scorer import ConfidenceScorer

_ROOT = Path(__file__).resolve().parent.parent
CFG = {"scoring": {"high_confidence": {"require_threat_intel": False}}}


@pytest.fixture
def db(tmp_path):
    return Database(str(tmp_path / "t.db"))


def _feed(db, name, ips=(), enabled=True):
    db.add_feed(FeedSource(name=name, url=f"https://{name}.example.net/l.txt",
                           feed_type=FeedType.THREAT_INTEL, enabled=enabled))
    if ips:
        db.add_indicators_bulk([(ip, {}) for ip in ips], source=name)


def _ips(net, start, stop):
    return [f"45.13.{net}.{i}" for i in range(start, stop)]


def _tiers(db):
    with db._cursor() as cur:
        cur.execute("SELECT ip, tier, effective_votes FROM indicators")
        return {r["ip"]: (r["tier"], r["effective_votes"]) for r in cur.fetchall()}


def _rescore(db, cfg=CFG):
    ConfidenceScorer(db, cfg).recalculate_all_scores()
    return _tiers(db)


def _roster(db):
    _feed(db, "a", _ips(1, 1, 120))
    _feed(db, "b", _ips(1, 100, 200))
    _feed(db, "c", _ips(1, 110, 140) + _ips(2, 1, 60))
    _feed(db, "big", _ips(1, 1, 250) + _ips(2, 1, 250))


def test_tiers_do_not_depend_on_the_order_feeds_were_switched_on(db):
    _roster(db)
    everything = _rescore(db)
    for off in ("c", "big"):
        db.set_feed_enabled(off, False)
    without = _rescore(db)
    assert without != everything
    for on in ("big", "c"):
        db.set_feed_enabled(on, True)
        after = _rescore(db)
    assert after == everything


def test_one_more_feed_never_lowers_votes(db):
    _roster(db)
    s = ConfidenceScorer(db, CFG)
    names = ["a", "b", "c", "big"]
    for n in range(1, 4):
        for sub in combinations(names, n):
            for extra in set(names) - set(sub):
                assert (s._effective_votes([*sub, extra])
                        >= s._effective_votes(list(sub)) - 1e-9)


def test_many_sources_still_score(db):
    s = ConfidenceScorer(db, CFG)
    assert s._effective_votes([f"f{i}" for i in range(25)]) == pytest.approx(25.0)


def test_a_declared_republisher_adds_no_vote_but_its_upstreams_stay_independent(db):
    _feed(db, "bundle", _ips(1, 1, 50))
    _feed(db, "up1", _ips(2, 1, 50))
    _feed(db, "up2", _ips(3, 1, 50))
    s = ConfidenceScorer(db, {"scoring": {"tiering": {"republishes": {"bundle": ["up1", "up2"]}}}})
    assert s._effective_votes(["bundle", "up1"]) == pytest.approx(1.0)
    assert s._effective_votes(["bundle", "up1", "up2"]) == pytest.approx(2.0)


def test_weight_and_false_positives_count_in_the_vote(db):
    _feed(db, "a", _ips(1, 1, 50))
    _feed(db, "b", _ips(2, 1, 50))
    s = ConfidenceScorer(db, CFG)
    s.source_weights = {"a": 1.0, "b": 0.2}
    assert s._effective_votes(["a", "b"]) == pytest.approx(1.2)
    # A weight above 1 (or not a number) never outvotes a full witness
    s = ConfidenceScorer(db, CFG)
    s.source_weights = {"a": 5.0, "b": float("nan")}
    assert s._effective_votes(["a", "b"]) == pytest.approx(1.0)


def test_a_noisy_extra_witness_does_not_lower_the_reputation_part(db):
    s = ConfidenceScorer(db, CFG)
    s.source_weights = {"good": 1.0, "noisy": 0.2}
    assert s._calculate_reputation_score(["good", "noisy"]) == 1.0


def test_overlap_ignores_switched_off_feeds_and_past_listings(db):
    _feed(db, "a", _ips(1, 1, 11))
    _feed(db, "b", _ips(1, 1, 11))
    _feed(db, "off", _ips(1, 1, 11), enabled=False)
    db.update_source_sightings("a", set(_ips(1, 1, 11)), "2026-01-01T00:00:00+00:00")
    db.update_source_sightings("b", set(_ips(1, 1, 3)), "2026-01-01T00:00:00+00:00")
    sizes, pairs = db.get_listing_overlap(exclude={"off"})
    assert sizes == {"a": 10, "b": 2}
    assert pairs == {("a", "b"): 2}


def test_a_range_votes_only_for_the_feeds_that_list_the_range(db):
    _feed(db, "ranges")
    _feed(db, "hosts")
    db.add_indicators_bulk([("45.13.7.0", {"cidr": "45.13.7.0/24"})], source="ranges")
    db.add_indicators_bulk([("45.13.7.0", {})], source="hosts")
    s = ConfidenceScorer(db, CFG)
    assert s._netblock_sources_for("45.13.7.9", s._load_netblock_sources()) == {"ranges"}


def test_a_switched_off_feeds_own_entries_leave_every_list(db):
    from threatfeedme.routers.system import _served_counts, _served_counts_walk
    _feed(db, "a", _ips(1, 1, 11))
    _feed(db, "dead", _ips(1, 5, 21))
    db.add_to_whitelist("45.13.1.20", "x", "t")     # both excluded and unsupported
    before = db.serve_fingerprint()
    db.set_feed_enabled("dead", False)
    assert db.serve_fingerprint() != before         # cached bodies are rebuilt now
    wl = db.get_whitelist_map()
    assert not row_included("45.13.1.15", ["dead"], wl)
    assert row_included("45.13.1.5", ["a", "dead"], wl)
    counts = _served_counts(db, wl)
    assert counts[0]["ip"]["all"] == 10
    assert counts == _served_counts_walk(db, wl)


def test_capped_lists_keep_high_before_low(db):
    db.add_indicators_bulk([(ip, {}) for ip in _ips(1, 1, 4)], source="a")
    with db._cursor() as cur:
        cur.execute("UPDATE indicators SET tier='low', confidence_score=0.9")
        cur.execute("UPDATE indicators SET tier='high', confidence_score=0.5 WHERE ip='45.13.1.3'")
        cur.execute("UPDATE indicators SET tier='medium', confidence_score=0.4 WHERE ip='45.13.1.2'")
    from threatfeedme.models import ConfidenceTier
    want = ["45.13.1.3", "45.13.1.2", "45.13.1.1"]
    assert [r[0] for r in db.iter_served_rows("ip", tuple(ConfidenceTier))] == want
    assert [i.ip for i in db.iter_indicators_by_tiers(tuple(ConfidenceTier))] == want


def test_shipped_republishers_name_real_feeds():
    cfg = yaml.safe_load((_ROOT / "config.yaml").read_text(encoding="utf-8"))
    names = {f["name"] for f in cfg["feeds"]}
    for feed, ups in cfg["scoring"]["tiering"]["republishes"].items():
        assert {feed, *ups} <= names


def test_lowering_a_feeds_weight_never_raises_votes(db):
    # The large feed overlaps both small ones, which are independent of each
    # other. Counted first it discounts them; a penalty must not take it out
    # of that place, or flagging a false positive would strengthen its IPs.
    _feed(db, "big", _ips(1, 1, 200))
    _feed(db, "x", _ips(1, 1, 21) + _ips(2, 1, 21))
    _feed(db, "y", _ips(1, 100, 121) + _ips(3, 1, 21))
    votes = []
    for w in (1.0, 0.95, 0.5, 0.2, 0.0):
        s = ConfidenceScorer(db, CFG)
        s.source_weights = {"big": w}
        votes.append(s._effective_votes(["big", "x", "y"]))
    assert votes == sorted(votes, reverse=True)


def test_one_more_feed_never_lowers_votes_on_heavily_listed_ips(db):
    names = [f"f{i:02d}" for i in range(12)]
    s = ConfidenceScorer(db, CFG)
    s._overlap = {(a, b): ((i * 7 + j * 7) % 10) / 10
                  for i, a in enumerate(names) for j, b in enumerate(names) if a != b}
    s._source_sizes = {n: (i * 5) % 12 for i, n in enumerate(names)}
    full = s._effective_votes(names)
    for n in names:
        assert full >= s._effective_votes([x for x in names if x != n]) - 1e-9


def test_an_older_config_still_gets_the_shipped_republishers(db):
    from threatfeedme.scorer import DEFAULT_REPUBLISHES
    cfg = yaml.safe_load((_ROOT / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["scoring"]["tiering"]["republishes"] == DEFAULT_REPUBLISHES
    pair = frozenset(("emerging_threats_block", "spamhaus_drop"))
    assert pair in ConfidenceScorer(db, CFG).lineage
    off = {"scoring": {"tiering": {"republishes": {}}}}
    assert ConfidenceScorer(db, off).lineage == set()


def test_preview_includes_netblock_corroboration(db):
    from threatfeedme.feed_preview import preview_feed_impact
    target = "45.13.9.42"
    _feed(db, "ranges")
    db.add_indicators_bulk([("45.13.9.0", {"cidr": "45.13.9.0/24"})], source="ranges")
    _feed(db, "host_a", [target] + _ips(4, 1, 20))
    _feed(db, "candidate", [], enabled=False)
    _rescore(db)
    cand = next(f for f in db.get_feed_sources() if f.name == "candidate")
    res = preview_feed_impact(
        db,
        CFG,
        cand,
        fetch_fn=lambda _f: [{"ip": ip} for ip in [target] + _ips(5, 1, 20)],
    )
    # target already has host_a + ranges (~2.0 votes, Medium); adding disjoint
    # candidate brings it to ~3.0 votes (High) when netblocks are included.
    assert res["tiers"]["delta"]["high"] == 1
    assert res["tiers"]["projected"]["high"] == 1


def test_invalid_thresholds_fall_back_to_defaults(db):
    from threatfeedme.scorer import DEFAULT_HIGH_THRESHOLD, DEFAULT_MEDIUM_THRESHOLD
    s = ConfidenceScorer(db, {"scoring": {"tiering": {
        "medium_threshold": None,
        "high_threshold": None,
        "medium_floor": float("nan"),
        "high_floor": "bad",
        "domain_high_threshold": float("nan"),
    }}})
    assert s.thresholds_for("ip") == (DEFAULT_MEDIUM_THRESHOLD, DEFAULT_HIGH_THRESHOLD)
    assert s.thresholds_for("domain") == (DEFAULT_MEDIUM_THRESHOLD, DEFAULT_HIGH_THRESHOLD)
