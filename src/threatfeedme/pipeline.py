"""Shared ingestion -> scoring -> export pipeline.

Used by both the CLI (main.py) and the dashboard's manual/scheduled refresh so
they behave identically. Feed sources are read from the database (the runtime
source of truth), not directly from config.
"""
import copy
import logging
import os
import queue
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from threatfeedme import jobs
from threatfeedme.database import (Database, MEMBERSHIP_STAMP_KEY,
                                   SHRINK_ACCEPTED_KEY, SHRINK_STREAK_KEY)
from threatfeedme.feed_ingestor import FeedIngestor
from threatfeedme.scorer import ConfidenceScorer, current_votes_enabled, vote_grace_days
from threatfeedme.safety import SafetyFilter
from threatfeedme.exporter import _write_text, _write_csv, _write_json, is_included
from threatfeedme.models import ConfidenceTier, CUMULATIVE_TIERS, FeedSource

logger = logging.getLogger(__name__)


# ---- Pipeline helpers ----

def scorer_config(db: Database, config: Dict) -> Dict:
    """Build the scorer's config, sourcing per-feed reputation weights from the
    database feeds (which may differ from the seed config after edits)."""
    return {
        'scoring': config.get('scoring', {}),
        # predictor block must ride along: the scorer gates its
        # predictor_weight on predictor.enabled (Task 8)
        'predictor': config.get('predictor', {}),
        'feeds': [
            {'name': f.name, 'weight': f.weight}
            for f in db.get_feed_sources()
        ],
        # The CONFIGURED feed URLs: the trust anchor domain authority is
        # verified against (scorer.authoritative_sources). 'feeds' above is
        # rebuilt from the DB and carries no URL, so without this every
        # authoritative feed failed verification and live domain HIGH would
        # have silently emptied (caught before release, v2.5.0).
        'config_feed_urls': {f.get('name'): f.get('url')
                             for f in config.get('feeds', []) or [] if isinstance(f, dict)},
    }


def feed_schedule(db: Database, default_interval_seconds: int) -> Dict[str, Tuple[int, float]]:
    """{name: (interval_s, seconds until due)} for enabled feeds; <= 0 = due now.
    Each feed runs on its own clock, so this is the one place the dashboard's
    countdowns and the scheduler agree on."""
    last_updates = db.get_feed_last_updates()
    now = datetime.now(timezone.utc)
    out: Dict[str, Tuple[int, float]] = {}
    for feed in db.get_feed_sources(enabled_only=True):
        interval = feed.update_interval if (feed.update_interval or 0) > 0 else default_interval_seconds
        try:
            last = datetime.fromisoformat(last_updates.get(feed.name) or "")
        except (ValueError, TypeError):
            out[feed.name] = (interval, 0.0)          # never fetched (or unreadable): due
            continue
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        out[feed.name] = (interval, interval - (now - last).total_seconds())
    return out


def due_feeds(db: Database, default_interval_seconds: int) -> List[str]:
    """Names of enabled feeds that are currently due for a refresh."""
    return [n for n, (_i, left) in feed_schedule(db, default_interval_seconds).items() if left <= 0]


def failing_feeds(db: Database) -> List[str]:
    """Enabled feeds whose latest fetch failed, whichever refresh fetched them.
    The logo's warning state reads this: most refreshes fetch only the feeds
    that are due, so judging by the last run alone turned the logo green while
    a feed fetched in an earlier run was still failing."""
    enabled = {f.name for f in db.get_feed_sources(enabled_only=True)}
    return sorted(s.feed_name for s in db.get_feed_stats()
                  if s.feed_name in enabled and s.status == "error")


def next_due(db: Database, default_interval_seconds: int) -> Optional[Dict]:
    """The soonest feed to come due: {"feed", "in_s", "late"}; late = more than
    a full interval past due (the scheduler has fallen behind)."""
    sched = feed_schedule(db, default_interval_seconds)
    if not sched:
        return None
    name, (interval, left) = min(sched.items(), key=lambda kv: kv[1][1])
    return {"feed": name, "in_s": max(0, int(left)), "late": left < -interval}


def resolve_retain_submitted_url(config) -> bool:
    """The feeds.retain_submitted_url switch, read the one way (issue #17).

    Absent means ON: the retained URL is the point of the feature, and an
    operator who wants the old, metadata-minimal behaviour has to say so.

    The name is the documented one; the placement has to work around the
    shipped shape of the config. `feeds:` is the feed ROSTER — a list of feed
    dicts — so a settings key cannot live inside it. It lives in the sibling
    `feeds_settings:` block instead, and the dotted top-level spelling
    (`"feeds.retain_submitted_url": false`) is accepted as well so the
    documented name is never a dead key.
    """
    cfg = config or {}
    feeds = cfg.get('feeds')
    for block in (cfg.get('feeds_settings'), feeds if isinstance(feeds, dict) else None):
        if isinstance(block, dict) and 'retain_submitted_url' in block:
            return bool(block['retain_submitted_url'])
    if 'feeds.retain_submitted_url' in cfg:
        return bool(cfg['feeds.retain_submitted_url'])
    return True


def resolve_ingest_ipv6(config) -> bool:
    """Global opt-in for IPv6 extraction on plain-text IP feeds (default False
    so IPv4-only firewalls polling bare /feeds/*.txt are never surprised on
    upgrade). Accepts feeds_settings.ingest_ipv6 or top-level 'feeds.ingest_ipv6'."""
    cfg = config or {}
    feeds = cfg.get('feeds')
    for block in (cfg.get('feeds_settings'), feeds if isinstance(feeds, dict) else None):
        if isinstance(block, dict) and 'ingest_ipv6' in block:
            return bool(block['ingest_ipv6'])
    if 'feeds.ingest_ipv6' in cfg:
        return bool(cfg['feeds.ingest_ipv6'])
    return False


def build_ingestor(db: Database, config: Dict, *, fetch_db=None) -> FeedIngestor:
    """Construct a FeedIngestor using the full production policy and settings.

    ``fetch_db`` allows read-only callers (such as Blast Radius Preview) to
    supply a stateless cache stub while reading CrowdSec settings from ``db``.
    """
    safety_cfg = (config or {}).get('safety', {}) or {}
    from threatfeedme.credentials import KeyPolicy
    from threatfeedme import crowdsec
    from threatfeedme.scorer import resolve_shared_platforms
    return FeedIngestor(
        fetch_db if fetch_db is not None else db,
        safety=SafetyFilter.from_config(config),
        allow_private_urls=bool(safety_cfg.get('allow_private_feed_urls', False)),
        key_policy=KeyPolicy.from_config(config),
        crowdsec_lapi=crowdsec.lapi_url(db, config),
        crowdsec_console_id=crowdsec.console_integration_id(db, config),
        crowdsec_verify_ssl=bool(crowdsec.effective_block(db, config).get('verify_ssl', True)),
        # Same key the tier guard reads, resolved once here.
        shared_platforms=resolve_shared_platforms(config),
        retain_submitted_url=resolve_retain_submitted_url(config),
        ingest_ipv6=resolve_ingest_ipv6(config),
    )


_PARALLEL_DOWNLOADS = 4
_MAX_PARALLEL_DOWNLOADS = 8


def parallel_downloads(config: Dict) -> int:
    """feeds_settings.parallel_downloads, 1 to 8; 1 fetches one at a time."""
    block = (config or {}).get('feeds_settings')
    raw = block.get('parallel_downloads') if isinstance(block, dict) else None
    if isinstance(raw, bool) or not isinstance(raw, int):
        return _PARALLEL_DOWNLOADS
    return max(1, min(raw, _MAX_PARALLEL_DOWNLOADS))


def _site(feed: FeedSource) -> Optional[str]:
    """What the one-download-per-site limit counts by: the last two labels of
    the host, so raw. and gist.githubusercontent.com share a turn (GitHub
    rate-limits a caller across both). None for uploads."""
    if feed.local_file:
        return None
    try:
        host = (urlsplit(feed.url).hostname or '').lower()
    except ValueError:
        return None         # not a URL: its own download reports that
    return '.'.join(host.split('.')[-2:]) or None


def _downloads(ingestor: FeedIngestor, feeds: List[FeedSource], limit: int):
    """Yield (ingestor, feed, download) as downloads finish: at most `limit`
    at once and one per site. A finished one keeps its place until the caller
    comes back for the next, which bounds the content held in memory.

    Daemon threads rather than an executor: Python waits for an executor's
    threads at exit, so one slow feed would hold up a shutdown."""
    waiting = list(feeds)
    busy: Dict[str, Optional[str]] = {}
    done: queue.Queue = queue.Queue()

    def run(own, feed):
        try:
            content, error = own.download_feed(feed), None
        except BaseException as e:      # the caller must always hear back
            content, error = None, e
        done.put((own, feed, content, error))

    while waiting or busy:
        for feed in list(waiting):
            if len(busy) >= limit:
                break
            site = _site(feed)
            if site is not None and site in busy.values():
                continue
            waiting.remove(feed)
            busy[feed.name] = site
            # Its own copy: a download leaves its validators on the instance.
            threading.Thread(target=run, args=(copy.copy(ingestor), feed),
                             name=f"fetch-{feed.name}", daemon=True).start()
        own, feed, content, error = done.get()

        def download(_feed, content=content, error=error):
            if error is not None:
                raise error
            return content

        yield own, feed, download
        del busy[feed.name]


def fetch_feeds(db: Database, config: Dict, only: Optional[List[str]] = None,
                collect_values: Optional[Dict] = None) -> Dict:
    """Fetch and ingest enabled feeds (optionally a subset by name).

    `collect_values`, when given, is filled with {feed_name: set(values)} for
    every feed whose fetch fully succeeded with fresh content (not-modified
    and errored feeds leave no entry) — the churn log's clean-snapshot input.
    Kept out of the returned results dict on purpose: that dict is stored as
    refresh status and serialized to the dashboard, where a half-million-value
    set has no business being."""
    ingestor = build_ingestor(db, config)
    feeds = db.get_feed_sources(enabled_only=True)
    if only is not None:
        wanted = set(only)
        feeds = [f for f in feeds if f.name in wanted]

    # Only downloads overlap. Parsing and storing stay on this thread: SQLite
    # takes one writer, and parsing holds the interpreter lock anyway.
    results: Dict[str, Dict] = {f.name: {} for f in feeds}      # in feed order
    for own, feed, download in _downloads(ingestor, feeds, parallel_downloads(config)):
        try:
            count = own.ingest_feed(feed, download)
            results[feed.name] = {'status': 'success', 'count': count}
            logger.info(f"[ok] {feed.name}: {count} indicators")
        except Exception as e:
            results[feed.name] = {'status': 'error', 'error': str(e)}
            logger.error(f"[fail] {feed.name}: {e}")
    if collect_values is not None:
        collect_values.update(ingestor.ingested_values)
        ingestor.ingested_values.clear()
    return results


# The two small writes in recalculate open their own connections inside
# database.py at the default 5 s busy_timeout. The write lock covers the
# in-process writers, but the offline predict pass (another container) can hold
# the WAL writer lock for a chunk, so these retry on "locked" for a bounded
# time. Both are idempotent, so a retry is safe. (The 120 s path is set per
# connection in scorer._write_changes, which these calls don't reach.)
_LOCKED_RETRIES = 6
_LOCKED_BACKOFF_S = 2.0


def _retry_on_locked(fn, *args):
    for attempt in range(_LOCKED_RETRIES):
        try:
            return fn(*args)
        except sqlite3.OperationalError as e:
            if "locked" not in str(e).lower() or attempt == _LOCKED_RETRIES - 1:
                raise
            time.sleep(_LOCKED_BACKOFF_S * (attempt + 1))


def recalculate(db: Database, config: Dict) -> int:
    """Recalculate confidence scores for all indicators. Serialized with every
    other heavy writer (jobs.write_lock): a request-triggered rescore waits
    for a running one instead of racing it with stale reads."""
    with jobs.write_lock:
        # The grace lives in source_left's contents, so expire it first:
        # otherwise a recalc between refreshes scores last hour's grace.
        _retry_on_locked(db.prune_left_memberships, vote_grace_days(config))
        scorer = ConfidenceScorer(db, scorer_config(db, config))
        count = scorer.recalculate_all_scores()
        # Tiers and scores changed in place — invisible to row counts — so tell
        # the feed cache its bodies are stale (feed_cache.serve_fingerprint).
        from threatfeedme.feed_cache import mark_scores_changed
        _retry_on_locked(mark_scores_changed, db)
        return count


# ---- Export (inlined from the Exporter class) ----

def _export_tier(db: Database, tier: ConfidenceTier, output_dir: str,
                 format: str = "text", kind: str = "ip") -> str:
    """Export a single confidence-tier file (cumulative: the medium file
    contains every high- or medium-tier indicator). Returns filepath.

    One file per kind: the historical *_confidence_ips files stay IP-only
    (a FortiGate address import errors on a hostname), domains get their own
    *_confidence_domains files."""
    # Generator end to end: rows stream from SQLite through the whitelist
    # filter into the file writer without ever materializing the tier.
    wl_map = db.get_whitelist_map()
    indicators = (i for i in db.iter_indicators_by_tiers(CUMULATIVE_TIERS[tier], kind=kind)
                  if is_included(i, wl_map, tier=tier))

    suffix = "ips" if kind == "ip" else "domains"
    filename = f"{tier.value}_confidence_{suffix}.{format}"
    filepath = os.path.join(output_dir, filename)
    os.makedirs(output_dir, exist_ok=True)

    if format == "text":
        _write_text(indicators, filepath)
    elif format == "csv":
        _write_csv(indicators, filepath)
    elif format == "json":
        _write_json(indicators, tier, filepath)
    else:
        raise ValueError(f"Unsupported format: {format}")
    return filepath


# Background export machinery: whitelist/feedback endpoints must not pay for
# a full tier-file rebuild inside the request (3 formats x 4 cumulative tiers
# = 12 full-table loads — the UI froze for the duration). The LIVE feed URLs
# don't need the files at all (the whitelist matcher applies at serve time);
# only the on-disk exports do, and those can lag by a second.
#
# One worker at a time; a change landing mid-export sets the dirty flag so
# the worker runs once more and the files always reflect the last change.
_export_dirty = threading.Event()
_export_state_lock = threading.Lock()
_export_running = False


def export_tiers_async(db: Database, config: Dict) -> None:
    """Schedule export_tiers on a daemon thread, coalescing bursts."""
    global _export_running
    _export_dirty.set()
    with _export_state_lock:
        if _export_running:
            return  # active worker will observe the dirty flag and rerun
        _export_running = True

    def _run():
        global _export_running
        try:
            while _export_dirty.is_set():
                _export_dirty.clear()
                try:
                    export_tiers(db, config)
                except Exception:
                    logger.exception("background tier export failed")
                # A whitelist change must reach a configured UniFi gateway
                # too — "this block is hurting us, stop NOW" can't wait for
                # the next refresh cycle. Gated on push_ready (enabled +
                # host + credentials all non-empty) so deployments without
                # UniFi skip this entirely; diff-aware, so a no-op push is
                # one login and one read. Same coalescing as the exports.
                try:
                    from threatfeedme.pusher_unifi import push_ready, push_to_unifi
                    if push_ready(db, config):
                        push_to_unifi(db, config)
                except Exception:
                    logger.exception("[unifi] push after whitelist/export change failed")
                _push_crowdsec(db, config)
        finally:
            with _export_state_lock:
                _export_running = False
            # A change that landed exactly as the loop exited would be lost;
            # re-schedule so its export still happens.
            if _export_dirty.is_set():
                export_tiers_async(db, config)

    threading.Thread(target=_run, name="tier-export", daemon=True).start()


def export_tiers(db: Database, config: Dict) -> Dict:
    """Export all tiers to every configured format, one file set per kind
    (*_confidence_ips.* and *_confidence_domains.*)."""
    output_dir = config.get('output', {}).get('base_dir', './output')
    formats = config.get('output', {}).get('formats', ['text'])
    results = {}
    with jobs.write_lock:   # never interleave with a rescore rewriting tiers
        for fmt in formats:
            tier_results = {}
            for tier in ConfidenceTier:
                tier_results[tier.value] = _export_tier(db, tier, output_dir, format=fmt, kind="ip")
                tier_results[f"{tier.value}_domains"] = _export_tier(
                    db, tier, output_dir, format=fmt, kind="domain")
            results[fmt] = tier_results
    return results


# ---- Retention ----

RETENTION_MAX_AGE_KEY = "retention_max_age_days"
DEFAULT_RETENTION_DAYS = 14  # fallback if neither the DB setting nor config sets it (see config.yaml)

# Settings key holding the scoring-input fingerprint (scoring_input_key) as of
# the last rescore, so run_refresh can skip the full recompute when nothing
# that affects scores/tiers has changed. Stored in the DB so it is
# per-deployment and survives restarts.
_RESCORE_KEY = "last_scored_corpus_key"

# Stamped by the offline predict pass when it writes fresh predictive_scores,
# so the next refresh rescores and actually consumes them.
PREDICT_STAMP_KEY = "predict_pass_stamp"


def scoring_input_key(db: Database, config: Dict) -> str:
    """Fingerprint of EVERYTHING that changes scores or tiers.

    The gate used to key on three row counts alone, so these changes never
    rescored until some unrelated corpus change happened to come along
    (review 2026-09-22): a scoring-config edit (the documented "force a
    recalc" gotcha), a feed weight or enabled toggle, a whitelist change, and
    fresh predict-pass scores. The corpus part stays cheap counts; the rest is
    small (config block, a ~30-row catalog, the whitelist) and is hashed."""
    import hashlib
    import json as _json
    from threatfeedme.scorer import predictor_live

    pcfg = (config.get('predictor') or {})
    model_path = pcfg.get('model_path', 'data/predictor_model.txt')
    try:
        model_mtime = os.path.getmtime(model_path) if predictor_live(config) else None
    except OSError:
        model_mtime = None
    catalog = sorted((f.name, bool(f.enabled), float(f.weight), f.feed_type.value,
                      f.url, bool(f.local_file))
                     for f in db.get_feed_sources())
    whitelist = sorted((w.ip, w.feed_name, w.reason_code, str(w.expires_at))
                       for w in db.get_whitelist())
    blob = _json.dumps({
        "scoring": config.get('scoring') or {},
        "predictor": {"enabled": bool(pcfg.get('enabled')), "model_mtime": model_mtime},
        "catalog": catalog,
        "whitelist": whitelist,
        "predict_stamp": db.get_setting(PREDICT_STAMP_KEY),
        # With current-listing votes a leave removes a vote without touching
        # any attribution row. Only then: some feed churns almost every
        # refresh, so folding it in unconditionally would disable the gate.
        "membership": (db.get_setting(MEMBERSHIP_STAMP_KEY)
                       if current_votes_enabled(config) else None),
    }, sort_keys=True, default=str)
    digest = hashlib.sha256(blob.encode()).hexdigest()[:16]
    return ",".join(str(n) for n in db.corpus_change_key()) + ":" + digest


def retention_max_age_days(db: Database, config: Dict) -> int:
    """Effective retention window in days.

    A runtime DB setting (editable from the dashboard) takes precedence; the
    config's ``retention.max_age_days`` is the seed default. Returns 0 to mean
    "keep forever" (purge disabled). Invalid values fall back to the default.
    """
    val = db.get_setting(RETENTION_MAX_AGE_KEY)
    if val is None or val == "":
        val = (config.get('retention', {}) or {}).get('max_age_days', DEFAULT_RETENTION_DAYS)
    try:
        return max(0, int(val))
    except (ValueError, TypeError):
        return DEFAULT_RETENTION_DAYS


# ---- Full refresh ----

def _push_crowdsec(db: Database, config: Dict) -> None:
    """Publish to the operator's CrowdSec LAPI when configured. Guarded like
    the UniFi push: an unreachable LAPI never breaks a refresh or an export,
    and unconfigured deployments skip it without a login attempt."""
    try:
        from threatfeedme import crowdsec
        if crowdsec.push_ready(db, config):
            crowdsec.push_to_crowdsec(db, config)
    except Exception:
        logger.exception("[crowdsec] push failed (the served lists are unaffected)")


def churn_log_exclude(config: Dict) -> set:
    """Feed names whose churn transitions should NOT be written to `sightings`.

    Set via `retention.churn_log_exclude` in config. For wholesale-rotating
    feeds — the list rewrites nearly every refresh, so a "leave" says nothing
    about the IP's behavior — logging churn costs disk and poisons the
    predictor's positive class. Live-measured on the deploy DB: cins_army
    wrote 74% of all transitions and accounted for 51% of churn "positives"
    while its 'stayed' population was 5 of 91k (pure rotation). Source state
    still syncs for excluded feeds, so re-enabling later diffs cleanly.
    """
    names = (config.get('retention', {}) or {}).get('churn_log_exclude', []) or []
    return {str(n) for n in names}


# Shrink guard. A plain feed that serves an HTML error page, an empty body, or
# a truncated file still parses "successfully" — to a handful of stray matches
# or nothing — and diffing that against its membership records a MASS LEAVE,
# then a mass return when the feed recovers. Past the 6h gap floor those are
# exactly the leave->return labels the predictor learns from. A collapse below
# _COLLAPSE_FRACTION of a membership of at least _COLLAPSE_MIN_PRIOR is held
# back from the churn log; if it persists _COLLAPSE_ACCEPT_AFTER fetches in a
# row it is accepted as the feed's real new size, so a genuine permanent
# shrink can't freeze the state forever.
_COLLAPSE_FRACTION = 0.05
_COLLAPSE_MIN_PRIOR = 100
_COLLAPSE_ACCEPT_AFTER = 3
# A feed whose collapse was accepted is "back" when it relists at least this
# share of its pre-collapse size. Higher than the collapse threshold on
# purpose: a list that genuinely shrank to 3% and then grows to 6% is not
# recovering, and its arrivals are real churn; a stub giving way to the full
# list jumps straight to ~100%.
_RECOVERY_FRACTION = 0.5


def _collapsed_fetch(db: Database, name: str, n_values: int) -> bool:
    key = SHRINK_STREAK_KEY.format(name)
    prior = db.source_state_count(name)
    if prior >= _COLLAPSE_MIN_PRIOR and n_values < _COLLAPSE_FRACTION * prior:
        streak = int(db.get_setting(key) or 0) + 1
        if streak < _COLLAPSE_ACCEPT_AFTER:
            db.set_setting(key, str(streak))
            # The held fetch's validators must not survive it. A 304 on the
            # next refresh touches source_state (the OLD, pre-collapse list),
            # so the streak never advances and the feed keeps voting for its
            # old membership forever. Clearing forces an unconditional
            # re-fetch, which is what the streak is counting.
            db.set_feed_http_cache(name, None, None)
            logger.warning(
                f"[churn] {name}: list collapsed {prior} -> {n_values} "
                f"({streak}/{_COLLAPSE_ACCEPT_AFTER}); treating as a bad fetch, "
                f"churn NOT recorded")
            return True
        logger.warning(f"[churn] {name}: collapse persisted {streak} fetches; "
                       f"accepting {n_values} as its real size")
        # Remember the accepted collapse. When the feed relists at the
        # threshold again, that refill is recovery, not churn, and must not be
        # recorded as a mass return (see _regrew_after_collapse).
        db.set_setting(SHRINK_ACCEPTED_KEY.format(name), str(prior))
    if db.get_setting(key) not in (None, "", "0"):
        db.set_setting(key, "0")
    return False


def _regrew_after_collapse(db: Database, name: str, n_values: int) -> bool:
    """True once a feed whose collapse was ACCEPTED lists at least the collapse
    threshold again. Consumes the flag. The refill is the feed recovering from
    a stub the guard already let through; recording it would replay the stub's
    mass leave as a mass return, and the leave->return pairs are predictor
    positives that never happened."""
    key = SHRINK_ACCEPTED_KEY.format(name)
    pre = db.get_setting(key)
    if not pre:
        return False
    if n_values >= _RECOVERY_FRACTION * int(pre):
        db.set_setting(key, "")
        logger.info(f"[churn] {name}: relisted {n_values} (was {pre} before an "
                    f"accepted collapse); re-baselined without churn events")
        return True
    return False


def run_refresh(db: Database, config: Dict, only: Optional[List[str]] = None) -> Dict:
    """Full refresh: fetch -> score -> export -> push. Returns per-feed fetch
    results."""
    fetched_values: Dict = {}
    fetched = fetch_feeds(db, config, only=only, collect_values=fetched_values)
    # Network fetching stays outside the write lock (a slow feed must never
    # block a rescore or a whitelist export); everything from here rewrites
    # scoring state, so it runs serialized with the other heavy writers.
    with jobs.write_lock:
        return _after_fetch(db, config, fetched, fetched_values)


def _after_fetch(db: Database, config: Dict, fetched: Dict, fetched_values: Dict) -> Dict:
    """run_refresh's post-fetch phase (caller holds jobs.write_lock)."""
    tick = datetime.now(timezone.utc).isoformat()
    # Churn ground truth, transition format: diff each cleanly-fetched
    # source's ACTUAL ingested values against its last snapshot and record
    # only arrivals/leaves (see Database.update_source_sightings — an
    # unchanged refetch writes nothing). Only feeds present in fetched_values
    # had a complete fresh parse; errored and not-modified feeds are absent,
    # so a partial refresh can never fake a mass-leave. Diffing the fetched
    # values (not indicator_sources, which is add-only attribution) is what
    # makes leaves observable at all — attribution never shrinks.
    for name in list(fetched_values):
        values = fetched_values.pop(name)
        if fetched.get(name, {}).get("status") != "success":
            continue
        if _collapsed_fetch(db, name, len(values)):
            fetched[name]["warning"] = (
                "list collapsed to %d entries; churn not recorded" % len(values))
            continue
        stats = db.update_source_sightings(
            name, values, tick, record=name not in churn_log_exclude(config),
            rebaseline=_regrew_after_collapse(db, name, len(values)))
        if stats["arrived"] or stats["left"]:
            logger.info(f"[churn] {name}: +{stats['arrived']} arrived, "
                        f"-{stats['left']} left")
    max_age_days = retention_max_age_days(db, config)
    # Ring-prune the churn log so sightings can't grow without bound (one row
    # per source per ip per tick). Keep well beyond the indicator retention
    # window so a leave-then-return WITHIN that window stays observable; floor
    # at 30d so a disabled/short retention still leaves usable churn history.
    db.prune_sightings(max(2 * max_age_days, 30) if max_age_days > 0 else 30)
    # Expire drops past the vote grace BEFORE the gate key is read: an expiry
    # is a vote change with no attribution change, and must force the rescore.
    db.prune_left_memberships(vote_grace_days(config))
    # Re-apply the safety filter to what is already stored: a filter fix or a
    # new operator known-good entry must take effect now, not when the rows age
    # out. A non-empty sweep changes the corpus key, so it forces the rescore.
    try:
        from threatfeedme.safety import SafetyFilter
        unsafe = db.purge_unsafe_indicators(SafetyFilter.from_config(config))
        if unsafe:
            logger.warning(f"[safety] removed stored indicators the filter now refuses: {unsafe}")
    except Exception:
        logger.exception("[safety] retroactive sweep failed (refresh continues)")
    if max_age_days > 0:
        # Pass the whitelist map so operator-whitelisted IPs are never aged
        # out — whitelist is operator intent, not feed state.
        purged = db.purge_stale_indicators(max_age_days, db.get_whitelist_map())
        logger.info(f"[retention] purged {purged} stale indicators (> {max_age_days}d)")
    # After the leaves, their grace and the purges: a network no feed lists
    # any more goes back to the bare address. Before the gate key is read.
    db.settle_cidrs()
    # Gate the expensive full-corpus rescore + export + push on an actual
    # change to scoring inputs since the LAST rescore. A fast feed coming due
    # (openphish 15m, dshield 30m) otherwise drags a ~90s recompute of the
    # whole corpus every time, even when it refetched byte-identical content.
    # The key is compared against the value stored at the last rescore rather
    # than this refresh's start, so a change made between refreshes (e.g. an FP
    # flag, which only re-exports) still forces the rescore it needs.
    # Tradeoff: pure age-decay drift between real changes isn't reapplied until
    # the next change; the roster changes often enough to keep this current.
    key = scoring_input_key(db, config)
    if key == db.get_setting(_RESCORE_KEY):
        logger.info("[refresh] no scoring-relevant change; skipped rescore/export/push")
        # CrowdSec decisions EXPIRE (UniFi groups don't): an unchanged corpus
        # must still be re-published before its duration runs out. The push
        # is a no-op until then.
        _push_crowdsec(db, config)
        return fetched
    recalculate(db, config)
    export_tiers(db, config)
    # Push integrations (UniFi has no poll-a-URL feature, so we push instead).
    # Guarded: an unreachable gateway must never break the refresh — the
    # served block lists are already updated at this point either way.
    # push_ready gates on the integration variables being set and non-empty,
    # so unconfigured deployments skip the attempt silently.
    try:
        from threatfeedme.pusher_unifi import push_ready, push_to_unifi
        if push_ready(db, config):
            push_to_unifi(db, config)
    except Exception:
        logger.exception("[unifi] push failed (refresh itself succeeded)")
    _push_crowdsec(db, config)
    db.set_setting(_RESCORE_KEY, key)
    return fetched
