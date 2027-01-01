"""The bulk rescore takes shortcuts; these pin it to the plain answers."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta, timezone

import pytest

import threatfeedme.scorer as scorer_mod
from threatfeedme.database import Database
from threatfeedme.models import FeedSource, FeedType
from threatfeedme.scorer import (
    DEFAULT_SHARED_PLATFORMS, ConfidenceScorer, shared_platform_for)

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)


class _AnyDatetime(type):
    def __instancecheck__(cls, value):
        return isinstance(value, datetime)


class _Clock(datetime, metaclass=_AnyDatetime):
    """A stopped clock that still recognises ordinary datetimes; without
    that the scorer treats every stored date as unreadable."""

    @classmethod
    def now(cls, tz=None):
        return NOW


@pytest.fixture
def db(tmp_path):
    return Database(str(tmp_path / "t.db"))


def _feed(db, name, rows, kind="ip", enabled=True):
    db.add_feed(FeedSource(name=name, url=f"https://{name}.example.net/l.txt",
                           feed_type=FeedType.THREAT_INTEL, enabled=True,
                           indicator_kind=kind))
    db.add_indicators_bulk(rows, source=name, kind=kind)
    if not enabled:
        db.set_feed_enabled(name, False)


def _mixed(db):
    v4 = [(f"45.13.{n}.{i}", {}) for n in (1, 2) for i in range(1, 60)]
    _feed(db, "a", v4)
    _feed(db, "b", v4[30:90] + [("2a0e:1::5", {}), ("2a0e:2::5", {})])
    _feed(db, "ranges", [("45.13.1.0", {"cidr": "45.13.1.0/27"}),
                         ("45.13.2.0", {"cidr": "45.13.2.0/24"}),
                         ("2a0e:1::", {"cidr": "2a0e:1::/32"})])
    _feed(db, "off", v4[:20] + [("45.13.9.9", {})], enabled=False)
    names = ["bad.example.org", "worse.example.org", "evil.github.io", "evil-github.com"]
    _feed(db, "d1", [(n, {}) for n in names], kind="domain")
    _feed(db, "d2", [(n, {}) for n in names[1:]], kind="domain")
    db.add_to_whitelist("45.13.1.3", reason="t", added_by="t")
    db.add_to_whitelist("45.13.2.0/28", reason="t", added_by="t", feed_name="a")
    db.add_to_whitelist("45.13.1.40", reason="t", added_by="t", feed_name="ranges")
    with db._cursor() as cur:
        cur.execute("SELECT ip FROM indicators ORDER BY ip")
        for i, (ip,) in enumerate([tuple(r) for r in cur.fetchall()]):
            cur.execute("UPDATE indicators SET last_seen = ? WHERE ip = ?",
                        ((NOW - timedelta(hours=i)).isoformat(), ip))
        for ip, p in (("45.13.1.5", 0.7), ("45.13.1.6", "junk"), ("45.13.1.7", 9)):
            cur.execute("UPDATE indicators SET metadata = ? WHERE ip = ?",
                        (json.dumps({"predictive_score": p}), ip))


@pytest.mark.parametrize("method", ["votes", "legacy"])
def test_bulk_rescore_matches_scoring_one_at_a_time(db, tmp_path, monkeypatch, method):
    monkeypatch.setattr(scorer_mod, "datetime", _Clock)
    model = tmp_path / "m.txt"
    model.write_text("x")
    cfg = {"predictor": {"enabled": True, "model_path": str(model)},
           "scoring": {"predictor_weight": 0.1, "decay_half_life_hours": 48,
                       "high_confidence": {"require_threat_intel": True}}}
    if method == "legacy":
        cfg["scoring"]["tiering"] = {"method": "legacy"}
    _mixed(db)
    s = ConfidenceScorer(db, cfg)
    assert s.weights["predictor"] > 0
    assert s.recalculate_all_scores() > 120
    with db._cursor() as cur:
        cur.execute("SELECT ip, confidence_score, tier, effective_votes FROM indicators")
        stored = [tuple(r) for r in cur.fetchall()]
    netblocks, wl = s._load_netblock_sources(), db.get_whitelist_map()
    for ip, score, tier, votes in stored:
        one_score, one_tier = s.calculate_score(ip)
        one = db.get_indicator(ip, current_sources=s.current_votes)
        assert (score, tier) == (one_score, one_tier.value), ip
        assert votes == s._evidence(one, netblocks, wl)[1], ip
    assert len({t for _i, _s, t, _v in stored}) > 1
    ages = [s._calculate_recency_score(db.get_indicator(ip).last_seen)
            for ip in ("45.13.1.1", "45.13.2.9")]
    assert ages[0] != ages[1] and 0.5 not in ages


@pytest.mark.parametrize("half_life", [0, -1, "x", None, float("nan"), float("inf")])
def test_a_bad_half_life_falls_back_to_the_default(half_life):
    seen = datetime.now(timezone.utc) - timedelta(hours=72)
    s = ConfidenceScorer(None, {"scoring": {"decay_half_life_hours": half_life}})
    assert s._calculate_recency_score(seen) == pytest.approx(0.5, abs=1e-3)
    assert s._calculate_recency_score("not a date") == 0.5


def test_range_lookup_agrees_with_ipaddress(db, monkeypatch):
    nets = ["45.13.1.0/27", "45.13.0.0/16", "45.0.0.0/8", "44.0.0.0/7", "45.13.1.31/32",
            "2a0e:1::/32", "2a0e::/16"]
    # Straight into the table: ingest would refuse the widest of these.
    _feed(db, "seed", [(n.split("/")[0], {}) for n in nets])
    with db._cursor() as cur:
        cur.execute("DELETE FROM source_cidrs")
        for i, n in enumerate(nets):
            name = f"n{i}"
            cur.execute("INSERT INTO indicator_sources (indicator_id, source_name, reported_at) "
                        "SELECT id, ?, last_seen FROM indicators WHERE ip = ?",
                        (name, n.split("/")[0]))
            cur.execute("INSERT INTO source_cidrs (ip, source_name, cidr) VALUES (?, ?, ?)",
                        (n.split("/")[0], name, n))
    s = ConfidenceScorer(db, {"scoring": {"votes_require_current_listing": False}})
    loaded = s._load_netblock_sources()
    for ip in ("45.13.1.0", "45.13.1.31", "45.13.1.32", "45.13.255.255", "45.14.0.0",
               "44.255.255.255", "43.255.255.255", "46.0.0.0", "2a0e:1::9", "2a0e:2::9",
               "2a0f::1"):
        want = {f"n{i}" for i, n in enumerate(nets)
                if ipaddress.ip_address(ip) in ipaddress.ip_network(n)}
        assert s._netblock_sources_for(ip, loaded) == want, ip
        # The vote breakdown names the range, reading the same loaded data.
        for i, n in enumerate(nets):
            named = s._widest_netblock(ip, f"n{i}", loaded)
            assert (str(named) if named else None) == (n if f"n{i}" in want else None), ip
    for junk in ("bad.example.org", "", "45.13", "45.13.1.0/27", "45.13.1.999"):
        assert s._netblock_sources_for(junk, loaded) == set(), junk


def test_shared_platform_lookup_keeps_its_rules():
    hits = {"github.com": "github.com", "a.b.github.io": "github.io", "GitHub.com.": "github.com",
            " raw.githubusercontent.com ": "githubusercontent.com", "a..github.com": "github.com",
            "x.drive.google.com": "drive.google.com"}
    for value, platform in hits.items():
        assert shared_platform_for(value) == platform, value
    for value in ("evil-github.com", "github.com.evil.tld", "com", "google.com", ".", "", None):
        assert shared_platform_for(value) is None, value
    custom = [" .Example.ORG", "", "shop.example.net"]
    for kind in (list, tuple, set, frozenset):
        assert shared_platform_for("a.example.org", kind(custom)) == "example.org"
        assert shared_platform_for("example.net", kind(custom)) is None
        assert shared_platform_for("github.com", kind(custom)) is None
    assert shared_platform_for("github.com", ()) is None
    assert shared_platform_for("github.com", None) is None
    # Nested entries would make "which one" depend on the order they're listed.
    assert not [(a, b) for a in DEFAULT_SHARED_PLATFORMS for b in DEFAULT_SHARED_PLATFORMS
                if a.endswith("." + b)]


def test_the_rescore_read_does_not_sort(db):
    _mixed(db)
    seen = []
    real = db._get_connection

    def traced(*args, **kwargs):
        conn = real(*args, **kwargs)
        conn.set_trace_callback(seen.append)
        return conn

    db._get_connection = traced
    rows = list(db.iter_scoring_rows(current_sources=True, batch=7))
    query = next(q for q in seen if "FROM indicators" in q)
    with db._cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM indicators")
        assert len(rows) == len({r[0] for r in rows}) == cur.fetchone()[0]
        cur.execute("EXPLAIN QUERY PLAN " + query)
        assert not [r["detail"] for r in cur.fetchall() if "ORDER BY" in r["detail"]]


def test_iter_scoring_pages_matches_rows_and_uses_pk_without_sort(db, monkeypatch):
    with pytest.raises(ValueError):
        list(db.iter_scoring_pages(page_size=0))
    with pytest.raises(ValueError):
        list(db.iter_scoring_pages(page_size=-5))
    assert list(db.iter_scoring_pages(current_sources=True, page_size=7)) == []
    _mixed(db)
    seen = []
    real = db._get_connection

    def traced(*args, **kwargs):
        conn = real(*args, **kwargs)
        conn.set_trace_callback(seen.append)
        return conn

    monkeypatch.setattr(db, "_get_connection", traced)
    pages = list(db.iter_scoring_pages(current_sources=True, page_size=7))
    assert len(pages) > 10
    paged_rows = [row for page in pages for row in page]
    flat_rows = list(db.iter_scoring_rows(current_sources=True, batch=7))
    assert sorted(paged_rows, key=lambda r: r[0]) == sorted(flat_rows, key=lambda r: r[0])
    queries = [q for q in seen if "FROM indicators" in q and "LIMIT" in q]
    assert queries
    with db._cursor() as cur:
        for q in queries[:2]:
            cur.execute("EXPLAIN QUERY PLAN " + q)
            assert not [r["detail"] for r in cur.fetchall() if "TEMP B-TREE" in r["detail"].upper()]


def test_bulk_rescore_across_small_pages_matches_single_scoring(db, monkeypatch):
    monkeypatch.setattr(scorer_mod, "datetime", _Clock)
    _mixed(db)
    orig_pages = db.iter_scoring_pages
    monkeypatch.setattr(db, "iter_scoring_pages",
                        lambda current_sources=False, page_size=11: orig_pages(
                            current_sources=current_sources, page_size=11))
    s = ConfidenceScorer(db, {"scoring": {"decay_half_life_hours": 48}})
    assert s.recalculate_all_scores() > 120
    with db._cursor() as cur:
        cur.execute("SELECT ip, confidence_score, tier, effective_votes FROM indicators")
        stored = [tuple(r) for r in cur.fetchall()]
    for ip, score, tier, _votes in stored:
        one_score, one_tier = s.calculate_score(ip)
        assert (score, tier) == (one_score, one_tier.value), ip
