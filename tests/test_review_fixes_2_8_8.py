"""Switched-off feeds, overlap on current listings and list order (2.8.8)."""
from __future__ import annotations

import pytest

from threatfeedme.database import Database
from threatfeedme.exporter import row_included
from threatfeedme.feed_preview import preview_feed_impact
from threatfeedme.models import FeedSource, FeedType
from threatfeedme.scorer import ConfidenceScorer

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


def test_overlap_ignores_switched_off_feeds_and_past_listings(db):
    _feed(db, "a", _ips(1, 1, 11))
    _feed(db, "b", _ips(1, 1, 11))
    _feed(db, "off", _ips(1, 1, 11), enabled=False)
    db.update_source_sightings("a", set(_ips(1, 1, 11)), "2026-01-01T00:00:00+00:00")
    db.update_source_sightings("b", set(_ips(1, 1, 3)), "2026-01-01T00:00:00+00:00")
    sizes, pairs = db.get_listing_overlap(exclude={"off"})
    assert sizes == {"a": 10, "b": 2}
    assert pairs == {("a", "b"): 2}


def test_switching_a_feed_off_drops_it_from_overlap_and_votes(db):
    _feed(db, "a", _ips(1, 1, 11))
    _feed(db, "b", _ips(1, 1, 11))
    s_on = ConfidenceScorer(db, CFG)
    s_on._load_overlap()
    assert set(s_on._source_sizes) == {"a", "b"}
    assert s_on._effective_votes(["a", "b"]) == pytest.approx(1.0)
    db.set_feed_enabled("b", False)
    s_off = ConfidenceScorer(db, CFG)
    s_off._load_overlap()
    assert set(s_off._source_sizes) == {"a"}
    s_off.recalculate_all_scores()
    with db._cursor() as cur:
        votes = {r["ip"]: r["effective_votes"] for r in cur.execute("SELECT ip, effective_votes FROM indicators")}
    assert votes["45.13.1.1"] == pytest.approx(1.0)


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


def test_preview_leaves_out_entries_only_switched_off_feeds_list(db):
    _feed(db, "a", _ips(1, 1, 11))
    _feed(db, "dead", _ips(2, 1, 6), enabled=False)
    feed = next(f for f in db.get_feed_sources() if f.name == "dead")
    res = preview_feed_impact(db, CFG, feed,
                              fetch_fn=lambda _f: [{"ip": ip} for ip in _ips(2, 1, 6)])
    assert res["tiers"]["current"]["everything"] == 10
    assert res["net_new"] == 5
    assert res["tiers"]["projected"]["everything"] == 15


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
