"""Feed telemetry: which feeds are actually earning their keep.

The scoring engine already penalizes feeds that produce false positives, but
that signal is invisible until someone flags something and reactive by
definition. This module makes feed value *observable*: how much each feed
contributes that nothing else does, how often it sees a threat first, whether
it is still fresh, and how independent its agreement with other feeds really
is.

Everything here is derived from data already on disk (see the FEED TELEMETRY
section of database.py) — there is no history table to accumulate and no cold
start on a fresh install.
"""
import copy
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from threatfeedme.database import Database

# A feed is "first-to-report"-scored over this window. An all-time count would
# unfairly favour whichever feeds were installed longest.
FIRST_REPORT_WINDOW_DAYS = 7
# Freshness window for the churn column.
NEW_WINDOW_HOURS = 24
# A feed is stale once it has gone this multiple of its own update_interval
# without a successful run (a permanently-304ing or silently-dead source).
STALE_INTERVAL_MULTIPLE = 3
# Silent-Zombie Detector: a feed whose parsed membership hash has not changed
# for this many days is flagged stale even if polls succeed with HTTP 200/304.
ZOMBIE_UNCHANGED_DAYS = 14
# Overlap at or above this fraction of the smaller feed means the two are
# substantially the same list — their agreement is not independent evidence.
REDUNDANT_OVERLAP = 0.9
# ...but only once the smaller feed is big enough for the ratio to mean
# anything. A feed with one indicator that happens to appear elsewhere is
# trivially "100% contained" and would otherwise dominate the redundancy list
# (abuse.ch Feodo's recommended list is routinely a single IP).
MIN_REDUNDANT_SIZE = 25
# Pairs listed above the overlap map, in percent of the smaller feed.
NOTABLE_OVERLAP = 50


def _iso_ago(**kwargs) -> str:
    return (datetime.now(timezone.utc) - timedelta(**kwargs)).isoformat()


def _parse(ts) -> Optional[datetime]:
    """Coerce a timestamp to an aware UTC datetime.

    FeedStats.last_update is typed `datetime` (Pydantic parses the stored ISO
    string), but the same field arrives as a raw string from other callers —
    accept both rather than silently reporting every feed as 'unknown'.
    """
    if not ts:
        return None
    if isinstance(ts, datetime):
        dt = ts
    else:
        try:
            dt = datetime.fromisoformat(ts)
        except (ValueError, TypeError):
            return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def split_feed_health(states, settled: bool):
    """(problem names, pending names) from (name, health state) pairs of the
    ENABLED feeds. One rule for the page's header and the status poll that
    redraws it: the poll used to count fetch errors only, so it turned a
    "stale" warning into "healthy" a moment after the page loaded.

    "never run" is pending until a refresh has settled, and a problem after:
    the feed had its chance and has nothing."""
    problems = [n for n, s in states if s in ("error", "stale")]
    never = [n for n, s in states if s == "never run"]
    return (problems + never, []) if settled else (problems, never)


def feed_states(db: Database):
    """(name, state) per enabled feed from the feed rows alone, cheap enough
    for a status poll: new_count only separates "ok" from "no new"."""
    stats = {s.feed_name: s for s in db.get_feed_stats()}
    return [(f.name, _health(f, stats.get(f.name), 1)["state"])
            for f in db.get_feed_sources(enabled_only=True)]


def _health(feed, stat, new_count: int, *, refreshing: bool = False) -> Dict[str, Any]:
    """Classify a feed's operational state.

    The failure that actually bites is not a feed ballooning — it is a feed
    quietly dying while the dashboard still shows last week's green 'success'.
    """
    if stat is None or not stat.last_update:
        return {"state": "never run", "level": "muted",
                "detail": "no successful fetch yet"}
    # Disabled beats error/stale: a deliberately-off feed's last run aging
    # out is expected, not an alarm — checked after stale, every disabled
    # feed eventually reported "stale" and pinned itself above healthy rows
    # in the problems-float sort, forever.
    if not feed.enabled:
        return {"state": "disabled", "level": "muted", "detail": "not fetched"}
    if stat.status != "success":
        return {"state": "error", "level": "bad",
                "detail": stat.error_message or "last run failed"}

    last = _parse(stat.last_update)
    if last is None:
        return {"state": "unknown", "level": "muted", "detail": "unparseable last run"}
    age_s = (datetime.now(timezone.utc) - last).total_seconds()
    interval = feed.update_interval if (feed.update_interval or 0) > 0 else 3600
    if age_s > interval * STALE_INTERVAL_MULTIPLE:
        hours = int(age_s // 3600)
        return {"state": "stale", "level": "warn",
                "detail": f"no successful run in {hours}h (interval {interval // 3600 or 1}h)"}
    # An uploaded list only changes when the operator uploads a new one.
    changed_at = None if feed.local_file else _parse(
        getattr(stat, "last_content_change_at", None))
    if changed_at is not None:
        unchanged_s = (datetime.now(timezone.utc) - changed_at).total_seconds()
        if unchanged_s > ZOMBIE_UNCHANGED_DAYS * 86400:
            days = int(unchanged_s // 86400)
            if not stat.total_indicators:
                return {"state": "stale", "level": "warn",
                        "detail": "the list downloads, but no entries could be read from it"}
            return {"state": "stale", "level": "warn",
                    "detail": f"content unchanged for {days}d (may be frozen upstream)"}
    if new_count == 0:
        if refreshing and (stat.total_indicators or 0) > 0:
            return {"state": "ok", "level": "good", "detail": "fetched; updating telemetry"}
        return {"state": "no new", "level": "warn",
                "detail": f"nothing new in {NEW_WINDOW_HOURS}h — list may be static"}
    return {"state": "ok", "level": "good", "detail": "fetching and contributing"}


# The five aggregates below are full scans of indicator_sources (~3.8 s
# together at 890k indicators, measured on the v2.5.0 canary) and every
# dashboard view recomputed them, though they only move when the corpus does.
# Cached on the corpus fingerprint (count + max rowid of indicators,
# indicator_sources and feedback) with a 5-minute ceiling for the time-windowed
# counts (first reports in 7d, new in 24h). Health is still derived live.
_AGG_TTL_S = 300
_agg_lock = threading.Lock()
_agg_cache: Dict[str, Any] = {"key": None, "at": 0.0, "value": None}


warming = threading.local()     # set by scheduler.warm_dashboard_caches


def refresh_running() -> bool:
    """True while a feed refresh runs. The dashboard then serves its last
    numbers instead of rebuilding them: each feed ingested moves the corpus
    key, so every click during a multi-feed fetch paid a fresh ~4 s rebuild
    (measured on prod, 2026-09-24). The refresh warms the caches when it
    finishes (scheduler.warm_dashboard_caches)."""
    if getattr(warming, "on", False):
        return False
    from threatfeedme.scheduler import _refresh_state
    return bool(_refresh_state.get("running"))


def _aggregates(db: Database):
    key = (getattr(db, "db_path", None), db.corpus_change_key())
    now = time.monotonic()
    with _agg_lock:
        have = _agg_cache["value"] is not None and _agg_cache["key"][0] == key[0]
        if have and ((_agg_cache["key"] == key and now - _agg_cache["at"] < _AGG_TTL_S)
                     or refresh_running()):
            return copy.deepcopy(_agg_cache["value"])
    value = (
        db.get_feed_report_counts(),
        db.get_feed_exclusive_counts(),
        db.get_feed_first_report_counts(since=_iso_ago(days=FIRST_REPORT_WINDOW_DAYS)),
        db.get_feed_new_counts(since=_iso_ago(hours=NEW_WINDOW_HOURS)),
        db.get_feed_overlap(),
    )
    with _agg_lock:
        _agg_cache.update(key=key, at=now, value=value)
    return copy.deepcopy(value)     # callers annotate the overlap dicts in place


def invalidate_cache() -> None:
    with _agg_lock:
        _agg_cache.update(key=None, at=0.0, value=None)


def feed_telemetry(db: Database) -> Dict[str, Any]:
    """Per-feed contribution and health, plus notable feed pairs.

    Returns rows sorted by exclusive contribution: the feeds you would miss
    most if you removed them come first.
    """
    feeds = {f.name: f for f in db.get_feed_sources()}
    stats = {s.feed_name: s for s in db.get_feed_stats()}
    reported, exclusive, firsts, new, overlap = _aggregates(db)
    is_refreshing = refresh_running()

    rows = []
    for name, feed in feeds.items():
        stat = stats.get(name)
        total = reported.get(name, 0)
        if is_refreshing and total == 0 and stat is not None and stat.status == "success" and (stat.total_indicators or 0) > 0:
            total = stat.total_indicators
        excl = exclusive.get(name, 0)
        rows.append({
            "name": name,
            "enabled": feed.enabled,
            # Indicator kind this feed contributes ('ip'/'domain'). Overlap,
            # exclusivity, and twins are structurally within-kind already (an
            # IP value can never equal a domain value), but the kind is needed
            # to GROUP the dashboard table and split the overlap matrices.
            "kind": getattr(feed, "indicator_kind", "ip") or "ip",
            "indicators": total,
            "exclusive": excl,
            # Share of this feed's own reports that no other feed corroborates.
            "exclusive_pct": round(excl / total * 100) if total else 0,
            "first_reports": firsts.get(name, 0),
            "new": new.get(name, 0),
            "health": _health(feed, stat, new.get(name, 0), refreshing=is_refreshing),
        })
    rows.sort(key=lambda r: (-r["exclusive"], -r["indicators"], r["name"]))

    # Overlap as a share of the SMALLER feed: "how much of the little list is
    # already inside the big one". Ratio-to-smaller is the meaningful direction
    # — a 1,600-entry feed fully contained in a 24,000-entry one is redundant;
    # the big feed is not.
    by_pair: Dict[tuple, int] = {}
    for pair in overlap:
        smaller = min(reported.get(pair["a"], 0), reported.get(pair["b"], 0))
        pair["pct"] = round(pair["n"] / smaller * 100) if smaller else 0
        by_pair[(pair["a"], pair["b"])] = pair["pct"]
        by_pair[(pair["b"], pair["a"])] = pair["pct"]

    # The same shares with the direction spelled out: ``pct`` percent of
    # ``smaller`` is also in ``larger``. Enabled feeds only, strongest first.
    pairs = []
    for pair in overlap:
        a, b = pair["a"], pair["b"]
        if not all(n in feeds and feeds[n].enabled for n in (a, b)):
            continue
        smaller, larger = (a, b) if reported.get(a, 0) <= reported.get(b, 0) else (b, a)
        if reported.get(smaller, 0) >= MIN_REDUNDANT_SIZE:
            pairs.append({"smaller": smaller, "larger": larger, "pct": pair["pct"],
                          "kind": getattr(feeds[smaller], "indicator_kind", "ip") or "ip"})
    pairs.sort(key=lambda p: (-p["pct"], p["smaller"], p["larger"]))

    # A feed's closest twin, recorded on the SMALLER feed only: it is the one
    # whose removal would cost you almost nothing.
    twins: Dict[str, Dict[str, Any]] = {}
    redundant = []
    for pair in overlap:
        a, b = pair["a"], pair["b"]
        smaller, larger = (a, b) if reported.get(a, 0) <= reported.get(b, 0) else (b, a)
        # A switched-off feed doesn't vote, so being inside one costs nothing.
        if larger in feeds and not feeds[larger].enabled:
            continue
        if (pair["pct"] < REDUNDANT_OVERLAP * 100
                or reported.get(smaller, 0) < MIN_REDUNDANT_SIZE):
            continue
        redundant.append(pair)
        if pair["pct"] > twins.get(smaller, {}).get("pct", 0):
            twins[smaller] = {"name": larger, "pct": pair["pct"]}
    redundant.sort(key=lambda p: -p["pct"])
    for row in rows:
        row["twin"] = twins.get(row["name"])

    # Square matrix for the heatmap: ordered like the rows so the grid and the
    # feeds table read in the same sequence. Enabled feeds only: the others
    # don't vote, and their old listings made up most of the grid.
    names = [r["name"] for r in rows if r["enabled"]]
    matrix = [
        {"name": a,
         "cells": [{"other": b, "pct": (None if a == b else by_pair.get((a, b), 0))}
                   for b in names]}
        for a in names
    ]

    def _kind_matrix(kind: str):
        """Per-kind overlap block (D9): cross-kind overlap is structurally
        zero, so a mixed grid wastes most of its cells on guaranteed blanks.
        One block per kind, ordered like the (kind-filtered) rows."""
        knames = [r["name"] for r in rows if r["kind"] == kind and r["enabled"]]
        kmatrix = [
            {"name": a,
             "cells": [{"other": b, "pct": (None if a == b else by_pair.get((a, b), 0))}
                       for b in knames]}
            for a in knames
        ]
        return {
            "kind": kind,
            "names": knames,
            "matrix": kmatrix,
            "pairs": [p for p in pairs if p["kind"] == kind and p["pct"] >= NOTABLE_OVERLAP],
            "has_overlap": any(c["pct"] for r in kmatrix for c in r["cells"] if c["pct"]),
        }

    kinds_present = []
    for kind in ("ip", "domain"):
        if any(r["kind"] == kind for r in rows):
            kinds_present.append(_kind_matrix(kind))

    return {
        "rows": rows,
        "overlap": sorted(overlap, key=lambda p: -p["n"]),
        "redundant_pairs": redundant,
        "pairs": pairs,
        "matrix": matrix,
        "names": names,
        # Per-kind overlap blocks for the dashboard (only kinds with feeds).
        "kinds": kinds_present,
        # True only when at least one real pair reports any shared indicators.
        # A grid full of zeros is noise — the overlap map earns its pixels only
        # when some cells actually carry signal.
        "has_overlap": any(c["pct"] for r in matrix for c in r["cells"] if c["pct"]),
        "first_report_window_days": FIRST_REPORT_WINDOW_DAYS,
        "new_window_hours": NEW_WINDOW_HOURS,
    }
