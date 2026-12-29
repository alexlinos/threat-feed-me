"""SQLite database layer for Threat Feed Me!
"""
import heapq
import logging
import sqlite3
import zlib
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from typing import List, Optional, Dict, Any, Set, Tuple
import json
import os

logger = logging.getLogger(__name__)

from threatfeedme.models import (ThreatIndicator, WhitelistEntry, ConfidenceTier, FeedStats,
                    FeedSource, FeedType, ALL_FEEDS, QUICK_BLOCK_SOURCE, REASON_FALSE_POSITIVE, REASON_OTHER,
                    WhitelistMatcher, NeverBlockEntry, NeverBlockMatcher)
from .geo.data import CountryBuckets


def _epoch(tick: str) -> int:
    """Churn-log tick (the refresh's ISO-8601 UTC time) -> epoch seconds."""
    t = datetime.fromisoformat(tick)
    return int((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp())


def _utcnow_iso_days_ago(days: int) -> str:
    """ISO stamp `days` in the past, for retention cutoffs."""
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def _utcnow_iso() -> str:
    """Timezone-aware UTC timestamp as an ISO string."""
    return datetime.now(timezone.utc).isoformat()


def _meta_cidr(meta: Dict) -> str:
    """Return the CIDR string from metadata, or None."""
    return meta.get('cidr') if meta else None


# Feed fields that are mechanics (bug-fixable plumbing) rather than operator
# preferences. sync_default_feeds applies shipped changes to these on any
# seed-provenance row; enabled/weight/update_interval are never synced.
# indicator_kind is plumbing: what a feed's lines parse as is a property of
# the upstream source, not an operator preference — and syncing it heals
# databases whose domain feeds were seeded as 'ip' before the column was
# threaded through this layer.
_PLUMBING_FIELDS = ('url', 'feed_type', 'requires_auth', 'auth_env',
                    'auth_header', 'local_file', 'scraper', 'indicator_kind', 'include_ipv6')


def _plumbing_differs(a: FeedSource, b: FeedSource) -> bool:
    return any(getattr(a, f) != getattr(b, f) for f in _PLUMBING_FIELDS)


def _fingerprint_value(fp: Optional[str], key: str):
    """The value a seed fingerprint recorded for key, or None."""
    try:
        return json.loads(fp).get(key) if fp else None
    except (ValueError, TypeError, AttributeError):
        return None


def _feed_fingerprint(feed: FeedSource) -> str:
    """Stable digest of a feed definition's seedable fields.

    Its role since the plumbing/preference split: a NON-NULL value marks the
    row as seed/sync/restore provenance, whose PLUMBING (url/scraper/auth/
    type) follows shipped defaults on upgrade. A dashboard add/override
    stores NULL (see add_feed), freezing the row — that is the operator's
    way of owning a feed's plumbing. Weight is never synced; enabled and the
    interval are, but only while they still equal the values recorded here
    (the operator never changed them)."""
    return json.dumps({
        'url': feed.url,
        'feed_type': feed.feed_type.value,
        'weight': feed.weight,
        'update_interval': feed.update_interval,
        'requires_auth': bool(feed.requires_auth),
        'auth_env': feed.auth_env,
        'auth_header': feed.auth_header or 'Authorization',
        'local_file': bool(feed.local_file),
        'scraper': feed.scraper,
        'enabled': bool(feed.enabled),
        'indicator_kind': feed.indicator_kind or 'ip',
    }, sort_keys=True)


# A feed's VOTE on an indicator lasts while the feed lists it and for a short
# grace after it drops it (v2.5.0, scoring.vote_grace_days, default 3).
# indicator_sources is add-only attribution history: it never forgets an IP a
# feed has since dropped, so before this a feed that listed an IP once kept
# corroborating it until retention aged the row out — for a windowed feed
# (honeydb 24h, abuseipdb 3d), 14 days of votes for an IP it stopped
# reporting after one. A HARD cut was measured on prod first and rejected:
# most feeds publish short windows, so most real corroboration is two feeds
# seeing an IP days apart (IP HIGH 36.8k -> 5.0k). The grace keeps that and
# ends the long tail. source_state is each feed's membership as of its last
# clean fetch and source_left holds what it dropped within the grace (pruned
# each refresh, so presence there IS "inside the grace"). An attribution
# counts when (a) the feed's state holds the value, (b) the feed dropped it
# within the grace, or (c) the feed was never seeded (source_seeded) —
# never cleanly fetched since the transition log shipped, or the 'manual'
# pseudo-source — where history is the only evidence there is. A feed whose
# list is now EMPTY is seeded and votes for nothing. Errors, 304s and the collapse
# guard never touch source_state, so a bad fetch can't strip votes.
# Attribution itself is kept: it drives "who ever reported this", first-
# reporter telemetry and FP-rate denominators, which are history by design.
# Both probes are primary-key lookups.
CURRENT_ATTRIBUTION_SQL = (
    "(EXISTS (SELECT 1 FROM source_state ss "
    "WHERE ss.source_name = s.source_name AND ss.ip = i.ip) "
    "OR EXISTS (SELECT 1 FROM source_left sl "
    "WHERE sl.source_name = s.source_name AND sl.ip = i.ip) "
    "OR NOT EXISTS (SELECT 1 FROM source_seeded sd "
    "WHERE sd.source_name = s.source_name))")

# Strongest first, for every list that can be cut short (?limit=N, the push
# caps). Tier leads: the score also carries recency, so a fresh Low could
# outrank an older High and push it off a capped list.
_STRONGEST_FIRST_SQL = (
    "CASE i.tier WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, "
    "i.confidence_score DESC, i.effective_votes DESC, i.ip")


def _sources_sql(current: bool) -> str:
    """Correlated subquery producing an indicator row's comma-joined sources
    (all attribution, or only current listings). Internal constants only."""
    extra = f" AND {CURRENT_ATTRIBUTION_SQL}" if current else ""
    return ("(SELECT GROUP_CONCAT(s.source_name) FROM indicator_sources s "
            f"WHERE s.indicator_id = i.id{extra})")


# Upgrade backfill horizon for source_left: comfortably past any sane grace;
# the first refresh's prune trims it to the configured one.
_BACKFILL_DAYS = 14

# Settings key bumped whenever any feed's current membership changes, so the
# refresh's rescore gate sees a leave even when no attribution row moved.
MEMBERSHIP_STAMP_KEY = "membership_stamp"

# Per-feed shrink-guard settings (pipeline._collapsed_fetch): the streak of
# held-back fetches, and the size of a collapse accepted as the feed's real
# list (cleared once the feed relists at the collapse threshold again).
SHRINK_STREAK_KEY = "shrink_guard:{}"
SHRINK_ACCEPTED_KEY = "shrink_accepted:{}"


class Database:
    def __init__(self, db_path: str = "./data/threatfeedme.db"):
        self.db_path = db_path
        self._guard_config: Optional[dict] = None
        self._quick_filter = None      # built from _guard_config on first use
        # The churn log (sightings) lives in its own file beside the main DB
        # (v2.5.0): it was 69% of prod's database, and every backup, VACUUM
        # and read of the main file paid for it. Attached as `churn` on every
        # connection, so queries still see one database.
        self.churn_path = os.path.splitext(db_path)[0] + "-churn.db"
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_schema()

    def _get_connection(self, any_thread: bool = False) -> sqlite3.Connection:
        """any_thread=True is for connections owned by a GENERATOR (the
        streaming iterators below): the web server resumes a streamed
        response on whichever worker thread is free and may finalize it on
        another, so SQLite's same-thread check made a resumed stream fail and
        an abandoned one leak its connection and read snapshot (v2.5.0
        canary). A generator is consumed strictly sequentially, never
        concurrently, which is all that check protects."""
        conn = sqlite3.connect(self.db_path, check_same_thread=not any_thread)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("ATTACH DATABASE ? AS churn", (self.churn_path,))
        return conn

    @contextmanager
    def _cursor(self):
        """Acquire cursor, commit on success, always close."""
        conn = self._get_connection()
        try:
            yield conn.cursor()
            conn.commit()
        finally:
            conn.close()

    # ---- Factory helpers ----

    @staticmethod
    def _row_to_indicator(row, tier_override=None) -> ThreatIndicator:
        """Build a ThreatIndicator from a SQLite row (with sources_str or
        separate source query)."""
        meta = json.loads(row['metadata']) if row['metadata'] else {}
        sources_str = row['sources_str'] if 'sources_str' in row.keys() else ''
        sources = sources_str.split(',') if sources_str else []
        tier = tier_override if tier_override is not None else ConfidenceTier(row['tier'])
        kind_val = row['kind'] if 'kind' in row.keys() else 'ip'
        return ThreatIndicator(
            ip=row['ip'],
            sources=sources,
            first_seen=row['first_seen'],
            last_seen=row['last_seen'],
            confidence_score=row['confidence_score'],
            tier=tier,
            metadata=meta,
            effective_votes=(row['effective_votes']
                            if 'effective_votes' in row.keys() else None),
            kind=kind_val,
        )

    # ==================== SCHEMA ====================

    def _init_schema(self):
        conn = self._get_connection()
        try:
            cursor = conn.cursor()

            cursor.execute("PRAGMA journal_mode = WAL")

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS indicators (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT UNIQUE NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    confidence_score REAL DEFAULT 0.0,
                    tier TEXT DEFAULT 'low',
                    metadata TEXT DEFAULT '{}',
                    effective_votes REAL,
                    kind TEXT NOT NULL DEFAULT 'ip'
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS indicator_sources (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    indicator_id INTEGER NOT NULL,
                    source_name TEXT NOT NULL,
                    reported_at TEXT NOT NULL,
                    FOREIGN KEY (indicator_id) REFERENCES indicators(id) ON DELETE CASCADE,
                    UNIQUE(indicator_id, source_name)
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS whitelist (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    feed_name TEXT NOT NULL DEFAULT '*',
                    reason TEXT NOT NULL,
                    added_by TEXT NOT NULL,
                    added_at TEXT NOT NULL,
                    expires_at TEXT,
                    UNIQUE(ip, feed_name)
                )
            """)

            # Operator-owned never-block list — a global emission veto, not a
            # whitelist (see models.NeverBlockMatcher). Separate table so its
            # values can never be read as false positives or feed state.
            # Idempotent CREATE runs on every init, so existing DBs pick it up
            # on upgrade with no migration stamp.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS never_block (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    value TEXT NOT NULL UNIQUE,
                    kind TEXT NOT NULL DEFAULT 'ip',
                    reason TEXT NOT NULL DEFAULT '',
                    added_by TEXT NOT NULL DEFAULT 'dashboard',
                    added_at TEXT NOT NULL
                )
            """)

            # Application lists (issue #26, 2.6 slice 1): vendor allow-lists
            # served at /lists/*, POLICY NOT INTEL. Own tables keep them
            # structurally out of the indicator corpus, votes, telemetry and
            # the predictor — no query in those modules joins these names.
            # Idempotent CREATEs, so upgrades pick them up with no stamp.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS application_lists (
                    name TEXT PRIMARY KEY,
                    source_url TEXT NOT NULL,
                    format TEXT NOT NULL DEFAULT 'list',
                    filter_expr TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    update_interval INTEGER NOT NULL DEFAULT 21600,
                    min_v4_prefix INTEGER NOT NULL DEFAULT 8,
                    min_v6_prefix INTEGER NOT NULL DEFAULT 20,
                    change_threshold_pct REAL NOT NULL DEFAULT 50.0,
                    last_refresh_at TEXT,
                    last_status TEXT,
                    http_etag TEXT,
                    entry_count INTEGER NOT NULL DEFAULT 0,
                    entry_version INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS application_list_entries (
                    list_name TEXT NOT NULL,
                    entry TEXT NOT NULL,
                    PRIMARY KEY (list_name, entry)
                ) WITHOUT ROWID
            """)
            # Per-refresh +/- diff, kept 30 days (prune_application_history):
            # "why did Teams break yesterday" is the first question anyone
            # asks of an allow-list, and it is unanswerable without a diff.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS application_list_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    list_name TEXT NOT NULL,
                    refreshed_at TEXT NOT NULL,
                    added INTEGER NOT NULL,
                    removed INTEGER NOT NULL,
                    count_after INTEGER NOT NULL,
                    added_sample TEXT NOT NULL DEFAULT '[]',
                    removed_sample TEXT NOT NULL DEFAULT '[]'
                )
            """)
            # A refresh the change guard held: last approved version keeps
            # serving until the operator approves or discards this blob.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS application_list_pending (
                    list_name TEXT PRIMARY KEY,
                    received_at TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    added INTEGER NOT NULL,
                    removed INTEGER NOT NULL,
                    added_sample TEXT NOT NULL DEFAULT '[]',
                    removed_sample TEXT NOT NULL DEFAULT '[]',
                    entries TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS feed_stats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    feed_name TEXT NOT NULL,
                    total_indicators INTEGER DEFAULT 0,
                    last_update TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error_message TEXT
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS feeds (
                    name TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    feed_type TEXT NOT NULL DEFAULT 'custom',
                    weight REAL NOT NULL DEFAULT 0.5,
                    update_interval INTEGER NOT NULL DEFAULT 3600,
                    requires_auth INTEGER NOT NULL DEFAULT 0,
                    auth_env TEXT,
                    auth_header TEXT DEFAULT 'Authorization',
                    local_file INTEGER NOT NULL DEFAULT 0,
                    scraper TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    added_by TEXT,
                    added_at TEXT,
                    seed_fingerprint TEXT,
                    include_ipv6 INTEGER NOT NULL DEFAULT 0
                )
            """)

            # Tombstones for deliberately removed default feeds, so an app
            # update (sync_default_feeds) never resurrects a feed the operator
            # deleted. Cleared when the feed is explicitly re-added.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS deleted_feeds (
                    name TEXT PRIMARY KEY,
                    deleted_at TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT
                )
            """)

            # Quick Block: addresses an operator forced onto every IP list.
            # Its own table, never the indicators: an entry has no votes, no
            # score and no feed, so it cannot move a tier or an overlap. The
            # served streams below merge it in (_quick_rows).
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS quick_block (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    cidr TEXT NOT NULL DEFAULT '',
                    note TEXT NOT NULL DEFAULT '',
                    added_by TEXT NOT NULL DEFAULT 'dashboard',
                    added_at TEXT NOT NULL,
                    expires_at TEXT,
                    UNIQUE(ip, cidr)
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS feed_feedback (
                    feed_name TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(feed_name, ip)
                )
            """)

            # Churn log, in the attached churn file. One WITHOUT ROWID b-tree
            # keyed (source, ip, tick) with the tick as integer epoch seconds:
            # the old rowid table, its UNIQUE autoindex and a tick index held
            # the same three columns three times (1,281 MB on prod for 6.6M
            # rows), and the ISO tick alone was 32 bytes a row.
            cursor.execute("PRAGMA churn.journal_mode = WAL")
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS churn.sightings (
                    source_name TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    tick INTEGER NOT NULL,
                    present INTEGER NOT NULL,
                    PRIMARY KEY (source_name, ip, tick)
                ) WITHOUT ROWID
            """)

            # Per-source membership as of the last successful snapshot — the
            # baseline update_source_sightings diffs against so the sightings
            # log records TRANSITIONS (arrivals/leaves) instead of re-recording
            # every present value every tick. Bounded by the live corpus: rows
            # are inserted on arrival and deleted on leave, never accumulated.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS source_state (
                    source_name TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    PRIMARY KEY (source_name, ip)
                ) WITHOUT ROWID
            """)
            # Which sources HAVE a membership baseline. "Has state rows" can't
            # answer that: a feed whose list empties has none left and would
            # read as never-fetched — and the never-fetched fallback (history
            # counts) would hand it back every stale vote. Backfilled once from
            # source_state for deployments upgrading from 2.4.x.
            had_seeded = cursor.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                "AND name = 'source_seeded'").fetchone()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS source_seeded (
                    source_name TEXT PRIMARY KEY
                ) WITHOUT ROWID
            """)
            if not had_seeded:
                cursor.execute("INSERT OR IGNORE INTO source_seeded "
                               "SELECT DISTINCT source_name FROM source_state")
            legacy_log = cursor.execute(
                "SELECT 1 FROM main.sqlite_master WHERE type = 'table' "
                "AND name = 'sightings'").fetchone()
            migrated = False
            if legacy_log:
                cursor.execute("SELECT value FROM settings WHERE key = 'sightings_format'")
                fmt = cursor.fetchone()
                if fmt and fmt[0] == 'transitions':
                    # Upgrading from a 2.4.9+ main-file log: carry the history
                    # over (the predictor trains on it; dropping it would leave
                    # the model unable to retrain for weeks). Said up front:
                    # this and the VACUUM are the minutes a first start takes.
                    rows = cursor.execute("SELECT COUNT(*) FROM main.sightings").fetchone()[0]
                    logger.info(f"[migration] one-time upgrade: moving the churn log ({rows:,} rows) "
                                f"to {os.path.basename(self.churn_path)} and compacting the database. "
                                "The dashboard starts when this finishes (a few minutes on large databases).")
                    cursor.execute(
                        "INSERT OR IGNORE INTO churn.sightings (source_name, ip, tick, present) "
                        "SELECT source_name, ip, CAST(strftime('%s', tick) AS INTEGER), present "
                        "FROM main.sightings")
                    logger.info(f"[migration] churn log moved to {os.path.basename(self.churn_path)}: "
                                f"{cursor.rowcount} transitions")
                else:
                    # 2.4.2-2.4.8 presence snapshots: incompatible with the
                    # transition queries (the v2.4.9 rule). Nothing to keep,
                    # and the membership baselines built from them go too.
                    cursor.execute("DELETE FROM source_state")
                    cursor.execute("DELETE FROM source_seeded")
                cursor.execute("DROP TABLE main.sightings")
                migrated = True
            cursor.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES ('sightings_format', 'transitions')")
            # What each source dropped, and when: the vote grace window (see
            # CURRENT_ATTRIBUTION_SQL). Bounded by prune_left_memberships.
            had_left = cursor.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                "AND name = 'source_left'").fetchone()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS source_left (
                    source_name TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    left_at TEXT NOT NULL,
                    PRIMARY KEY (source_name, ip)
                ) WITHOUT ROWID
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_source_left_at "
                           "ON source_left(left_at)")
            if not had_left:
                # Upgrading: recover recent leave times from the churn log so
                # the grace applies from day one. Feeds excluded from the log
                # (churn_log_exclude) have no events; their old drops simply
                # get no grace, and new ones are tracked from here. The
                # refresh's prune trims this to the configured grace.
                cutoff = int((datetime.now(timezone.utc) - timedelta(days=_BACKFILL_DAYS)).timestamp())
                cursor.execute(
                    "INSERT OR IGNORE INTO source_left (source_name, ip, left_at) "
                    "SELECT sg.source_name, sg.ip, "
                    "strftime('%Y-%m-%dT%H:%M:%S+00:00', MAX(sg.tick), 'unixepoch') "
                    "FROM churn.sightings sg "
                    "WHERE sg.present = 0 AND sg.tick >= ? AND NOT EXISTS "
                    "(SELECT 1 FROM source_state ss WHERE ss.source_name = sg.source_name "
                    "AND ss.ip = sg.ip) GROUP BY sg.source_name, sg.ip", (cutoff,))

            # Legacy whitelist migration
            existing_cols = [r[1] for r in cursor.execute("PRAGMA table_info(whitelist)").fetchall()]
            if existing_cols and 'feed_name' not in existing_cols:
                try:
                    cursor.executescript("""
                        ALTER TABLE whitelist RENAME TO whitelist_legacy;
                        CREATE TABLE whitelist (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            ip TEXT NOT NULL,
                            feed_name TEXT NOT NULL DEFAULT '*',
                            reason TEXT NOT NULL,
                            added_by TEXT NOT NULL,
                            added_at TEXT NOT NULL,
                            expires_at TEXT,
                            UNIQUE(ip, feed_name)
                        );
                        INSERT INTO whitelist (id, ip, feed_name, reason, added_by, added_at, expires_at)
                            SELECT id, ip, '*', reason, added_by, added_at, expires_at FROM whitelist_legacy;
                        DROP TABLE whitelist_legacy;
                    """)
                except sqlite3.OperationalError:
                    cols = [r[1] for r in cursor.execute("PRAGMA table_info(whitelist)").fetchall()]
                    if 'feed_name' not in cols:
                        raise

            # Additive migrations
            wl_cols = [r[1] for r in cursor.execute("PRAGMA table_info(whitelist)").fetchall()]
            if wl_cols and 'reason_code' not in wl_cols:
                try:
                    cursor.execute("ALTER TABLE whitelist ADD COLUMN reason_code TEXT NOT NULL DEFAULT 'other'")
                except sqlite3.OperationalError:
                    pass

            fs_cols = [r[1] for r in cursor.execute("PRAGMA table_info(feed_stats)").fetchall()]
            for col in ('etag', 'last_modified', 'content_hash', 'last_content_change_at'):
                if fs_cols and col not in fs_cols:
                    try:
                        cursor.execute(f"ALTER TABLE feed_stats ADD COLUMN {col} TEXT")
                    except sqlite3.OperationalError:
                        pass

            f_cols = [r[1] for r in cursor.execute("PRAGMA table_info(feeds)").fetchall()]
            if f_cols and 'scraper' not in f_cols:
                try:
                    cursor.execute("ALTER TABLE feeds ADD COLUMN scraper TEXT")
                except sqlite3.OperationalError:
                    pass
            # Upgrade migration: pre-existing databases get the fingerprint
            # column with NULL values, which sync_default_feeds treats as
            # "possibly customized" — existing rows are never auto-updated,
            # only genuinely new defaults are added.
            if f_cols and 'seed_fingerprint' not in f_cols:
                try:
                    cursor.execute("ALTER TABLE feeds ADD COLUMN seed_fingerprint TEXT")
                except sqlite3.OperationalError:
                    pass

            # Defensive: every released version ships reported_at in the CREATE TABLE
            # above (since v1.0.0), so no real upgrade lacks it. This keeps the block
            # uniform with the other additive column adds and covers a hand-built or
            # hand-repaired database. Backfilled rows get NULL, which the telemetry
            # freshness window filters out (NULL >= ? is false); fetches fill it going
            # forward.
            is_cols = [r[1] for r in cursor.execute("PRAGMA table_info(indicator_sources)").fetchall()]
            if is_cols and 'reported_at' not in is_cols:
                try:
                    cursor.execute("ALTER TABLE indicator_sources ADD COLUMN reported_at TEXT")
                except sqlite3.OperationalError:
                    pass

            # Upgrade migration: overlap-discounted vote count per indicator
            # (v1.8 effective-votes tiering). NULL until the first rescore.
            i_cols = [r[1] for r in cursor.execute("PRAGMA table_info(indicators)").fetchall()]
            if i_cols and 'effective_votes' not in i_cols:
                try:
                    cursor.execute("ALTER TABLE indicators ADD COLUMN effective_votes REAL")
                except sqlite3.OperationalError:
                    pass

            # Domain intel v2.0: additive `kind` column on indicators ('ip'
            # default, 'domain'). The value stays in the existing `ip` column
            # (documented as "the indicator value"), so every UNIQUE and index
            # keeps working without a table rebuild. Existing rows default to
            # 'ip' so IP-only databases upgrade untouched.
            if i_cols and 'kind' not in i_cols:
                try:
                    cursor.execute("ALTER TABLE indicators ADD COLUMN kind TEXT NOT NULL DEFAULT 'ip'")
                except sqlite3.OperationalError:
                    pass

            # Domain intel v2.0: feeds declare their indicator kind. Existing
            # rows default to 'ip' (the historical behaviour; IP feeds are the
            # vast majority, and a freshly-created table already carries the
            # column via the CREATE TABLE above).
            f_cols = [r[1] for r in cursor.execute("PRAGMA table_info(feeds)").fetchall()]
            if f_cols and 'indicator_kind' not in f_cols:
                try:
                    cursor.execute("ALTER TABLE feeds ADD COLUMN indicator_kind TEXT NOT NULL DEFAULT 'ip'")
                except sqlite3.OperationalError:
                    pass
            if f_cols and 'include_ipv6' not in f_cols:
                try:
                    cursor.execute("ALTER TABLE feeds ADD COLUMN include_ipv6 INTEGER NOT NULL DEFAULT 0")
                except sqlite3.OperationalError:
                    pass

            # `ip` is UNIQUE, so SQLite already keeps an index on it; this one
            # duplicated it (24 MB on prod) and cost every insert twice.
            cursor.execute("DROP INDEX IF EXISTS idx_indicators_ip")
            # Likewise: UNIQUE(indicator_id, source_name) on indicator_sources
            # and UNIQUE(ip, feed_name) on whitelist already index their
            # leftmost columns (`indicator_id` and `ip`).
            cursor.execute("DROP INDEX IF EXISTS idx_sources_indicator")
            cursor.execute("DROP INDEX IF EXISTS idx_whitelist_ip")
            # The indicators page orders by score with LIMIT/OFFSET; without
            # this index every page request re-sorts the whole table (multi-
            # second at 600k+ rows, live-observed struggling on prod).
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_score ON indicators(confidence_score DESC, ip)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_tier ON indicators(tier)")
            # The pulse row's "new in 24h" range count. first_seen is written
            # on insert only, so upserts of existing rows never touch it.
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_first_seen ON indicators(first_seen)")
            # Which network each source lists an address as. The row holds one
            # `cidr`, and whichever feed was fetched last used to set it, so
            # two feeds listing 45.90.0.0 as /16 and /24 flipped the served
            # network on every refresh, and it was never taken back once no
            # feed listed a network (2.8.4). See _resolve_cidrs.
            had_cidrs = cursor.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                "AND name = 'source_cidrs'").fetchone()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS source_cidrs (
                    source_name TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    cidr TEXT NOT NULL,
                    PRIMARY KEY (source_name, ip)
                ) WITHOUT ROWID
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_source_cidrs_ip ON source_cidrs(ip)")
            if not had_cidrs:
                # Credit the stored network to every source on the row; each
                # one's next full fetch corrects its own claim. (A feed that
                # answers 304 for weeks must not lose its networks meanwhile.)
                cursor.execute(
                    "INSERT OR IGNORE INTO source_cidrs (source_name, ip, cidr) "
                    "SELECT s.source_name, i.ip, json_extract(i.metadata, '$.cidr') "
                    "FROM indicators i JOIN indicator_sources s ON s.indicator_id = i.id "
                    "WHERE i.kind = 'ip' AND json_extract(i.metadata, '$.cidr') IS NOT NULL")

            # Per-fetch metadata (v2.5.0): feed_type, feed_weight and
            # fetched_at were rewritten into every row on every fetch and read
            # by nothing (94 MB on prod). Strip them once; the VACUUM below
            # reclaims the space along with the moved churn log.
            cursor.execute("SELECT value FROM settings WHERE key = 'metadata_slim'")
            if not cursor.fetchone():
                cursor.execute(
                    "UPDATE indicators SET metadata = json_remove(metadata, "
                    "'$.feed_type', '$.feed_weight', '$.fetched_at') "
                    "WHERE metadata LIKE '%fetched_at%'")
                migrated = migrated or cursor.rowcount > 0
                cursor.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('metadata_slim', '1')")
            # The VACUUM is retry-safe. `vacuum_pending` is committed in the
            # same transaction as the migration flags above, and cleared only
            # after VACUUM commits. Without it, a kill during VACUUM left the
            # flags committed and the file at its old size forever: the
            # migration never ran again to reach the VACUUM.
            cursor.execute("SELECT 1 FROM settings WHERE key = 'vacuum_pending'")
            pending = cursor.fetchone() is not None
            if migrated:
                cursor.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('vacuum_pending', '1')")
                pending = True
            conn.commit()
            if pending:
                # A DROP only frees pages inside the file; without this the
                # main file (and every backup) stays at its old size.
                logger.info("[migration] VACUUM to reclaim the space (one-time, may take minutes)...")
                conn.execute("VACUUM")
                logger.info("[migration] VACUUM done")
                conn.execute("DELETE FROM settings WHERE key = 'vacuum_pending'")
                conn.commit()

            conn.commit()
        finally:
            conn.close()

    # ==================== INDICATOR OPERATIONS ====================

    def add_indicator(self, ip: str, source: str, metadata: Dict = None, kind: str = "ip") -> int:
        """Add or update an indicator from a feed source"""
        now = _utcnow_iso()
        meta_json = json.dumps(metadata or {})
        with self._cursor() as cur:
            cur.execute(
                "SELECT id, kind FROM indicators WHERE ip = ?",
                (ip,),
            )
            row = cur.fetchone()
            if row:
                indicator_id = row[0]
                # Preserve the existing row's kind on update: an IP row stays
                # an IP row, a domain row stays a domain row. The value in the
                # `ip` column is the indicator value either way.
                cur.execute(
                    "UPDATE indicators SET last_seen = ?, metadata = json_patch(COALESCE(metadata, '{}'), json_remove(?, '$.cidr')), kind = ? WHERE ip = ?",
                    (now, meta_json, row[1], ip),
                )
            else:
                cur.execute(
                    "INSERT INTO indicators (ip, first_seen, last_seen, metadata, kind) VALUES (?, ?, ?, ?, ?)",
                    (ip, now, now, meta_json, kind),
                )
                indicator_id = cur.lastrowid
            cur.execute(
                "INSERT OR IGNORE INTO indicator_sources (indicator_id, source_name, reported_at) VALUES (?, ?, ?)",
                (indicator_id, source, now),
            )
            if (row[1] if row else kind) == "ip":
                self._record_cidrs(cur, source, [(ip, metadata)])
            return indicator_id

    def _record_cidrs(self, cur, source: str, rows) -> None:
        """Store what `source` lists these addresses as (a network or a bare
        address) and settle the served network of each one affected."""
        listed = {ip: (m or {}).get("cidr") for ip, m in rows}
        # A feed's networks are few (a few thousand at most); its rows aren't.
        known = {ip: c for ip, c in cur.execute(
            "SELECT ip, cidr FROM source_cidrs WHERE source_name = ?", (source,)).fetchall()
            if ip in listed}
        now_bare = [ip for ip in known if not listed[ip]]
        nets = {ip: c for ip, c in listed.items() if c}
        cur.executemany("DELETE FROM source_cidrs WHERE source_name = ? AND ip = ?",
                        [(source, ip) for ip in now_bare])
        cur.executemany(
            "INSERT OR REPLACE INTO source_cidrs (source_name, ip, cidr) VALUES (?, ?, ?)",
            [(source, ip, c) for ip, c in nets.items() if known.get(ip) != c])
        touched = now_bare + list(nets)
        if touched:
            self._resolve_cidrs(cur, touched)

    def _resolve_cidrs(self, cur, ips: Optional[List[str]] = None) -> int:
        """Set each row's served network from what the enabled sources list:
        the widest one, so the result doesn't depend on fetch order and no
        feed's coverage is lost; the bare address when none lists a network.
        A change moves the served lists and the netblock votes, so it bumps
        both stamps. `ips` limits it to those rows; None settles them all."""
        claims_sql = (
            "SELECT ip, cidr FROM source_cidrs WHERE source_name NOT IN "
            "(SELECT name FROM feeds WHERE enabled = 0)")
        stored_sql = ("SELECT ip, json_extract(metadata, '$.cidr') AS cidr FROM indicators "
                      "WHERE kind = 'ip' AND json_extract(metadata, '$.cidr') IS NOT NULL")
        want: Dict[str, str] = {}
        stored: Dict[str, str] = {}

        def _collect(where: str, params: list) -> None:
            for ip, cidr in cur.execute(claims_sql + where, params).fetchall():
                best = want.get(ip)
                if best is None or int(cidr.rsplit("/", 1)[1]) < int(best.rsplit("/", 1)[1]):
                    want[ip] = cidr
            stored.update(tuple(r) for r in cur.execute(stored_sql + where, params).fetchall())

        if ips is None:
            _collect("", [])
        else:
            for i in range(0, len(ips), 500):
                sub = ips[i:i + 500]
                _collect(f" AND ip IN ({','.join('?' * len(sub))})", sub)
        changed = 0
        for ip in want.keys() | stored.keys():
            cidr = want.get(ip)
            if cidr == stored.get(ip):
                continue
            if cidr:
                cur.execute("UPDATE indicators SET metadata = json_set(COALESCE(metadata, '{}'), "
                            "'$.cidr', ?) WHERE ip = ? AND kind = 'ip'", (cidr, ip))
            else:
                cur.execute("UPDATE indicators SET metadata = json_remove(metadata, '$.cidr') "
                            "WHERE ip = ?", (ip,))
            changed += cur.rowcount
        if changed:
            cur.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('serve_stamp', ?)",
                        (_utcnow_iso(),))
            self._bump_membership_stamp(cur)
        return changed

    def settle_cidrs(self) -> int:
        """Drop network claims that no longer stand (the row is gone, or the
        source stopped listing it and its vote grace is over), then settle
        every served network. Run once per refresh, after the leaves."""
        with self._cursor() as cur:
            cur.execute(
                "DELETE FROM source_cidrs WHERE ip NOT IN (SELECT ip FROM indicators) OR ("
                "EXISTS (SELECT 1 FROM source_seeded sd WHERE sd.source_name = source_cidrs.source_name) "
                "AND NOT EXISTS (SELECT 1 FROM source_state ss WHERE "
                "ss.source_name = source_cidrs.source_name AND ss.ip = source_cidrs.ip) "
                "AND NOT EXISTS (SELECT 1 FROM source_left sl WHERE "
                "sl.source_name = source_cidrs.source_name AND sl.ip = source_cidrs.ip))")
            return self._resolve_cidrs(cur)

    def guarded_ips(self, guard) -> List[str]:
        """Stored IP rows the ownership guard withholds, found through the ip
        index by address prefix (~1k range lookups) rather than by testing
        every row: this runs for the dashboard's counts."""
        if not guard.enabled:
            return []
        found: Dict[str, Optional[str]] = {}
        base = ("SELECT ip, json_extract(metadata, '$.cidr') AS cidr FROM indicators "
                "WHERE kind = 'ip' AND ")
        with self._cursor() as cur:
            for prefix in guard.v4_text_prefixes():
                # '/' sorts right after '.', closing the prefix range
                found.update(tuple(r) for r in cur.execute(
                    base + "ip >= ? AND ip < ?", (prefix, prefix[:-1] + "/")).fetchall())
            # IPv6 rows are few; a network can start outside the prefix it covers
            found.update(tuple(r) for r in cur.execute(
                base + "(ip GLOB '*:*' OR json_extract(metadata, '$.cidr') IS NOT NULL)").fetchall())
        return [ip for ip, cidr in found.items() if guard.match(cidr or ip) is not None]

    # Chunk size for bulk ingest commits: large enough that a 90k-row feed
    # costs ~9 fsyncs instead of 90k, small enough to bound WAL growth and
    # release the write lock periodically for other writers.
    BULK_CHUNK = 10_000

    def add_indicators_bulk(self, rows: List[tuple], source: str, kind: str = "ip") -> int:
        """Add or update many indicators from one feed source.

        `rows` is a list of (ip, metadata) tuples. Semantically identical to
        calling add_indicator() per row — first_seen preserved on update,
        metadata json_patch-merged, earliest reported_at kept — but on a
        single connection with chunked commits. add_indicator() commits
        (fsyncs) per call, which wedged the refresh on large feeds.
        """
        if not rows:
            return 0
        now = _utcnow_iso()
        conn = self._get_connection()
        try:
            cur = conn.cursor()
            for start in range(0, len(rows), self.BULK_CHUNK):
                chunk = rows[start:start + self.BULK_CHUNK]
                # Kind is set on INSERT only — the update arm deliberately
                # leaves it alone, matching add_indicator: an existing row's
                # kind never flips. Without this, a value both parsers accept
                # (e.g. the leading-zero shape 01.2.3.4 before it was
                # rejected) ping-ponged between /feeds/* and /feeds/domains/*
                # on alternating fetches.
                cur.executemany(
                    "INSERT INTO indicators (ip, first_seen, last_seen, metadata, kind) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(ip) DO UPDATE SET last_seen = excluded.last_seen, "
                    "metadata = json_patch(COALESCE(metadata, '{}'), json_remove(excluded.metadata, '$.cidr'))",
                    [(ip, now, now, json.dumps(meta or {}), kind) for ip, meta in chunk],
                )
                cur.executemany(
                    "INSERT OR IGNORE INTO indicator_sources (indicator_id, source_name, reported_at) "
                    "SELECT id, ?, ? FROM indicators WHERE ip = ?",
                    [(source, now, ip) for ip, _meta in chunk],
                )
                if kind == "ip":
                    self._record_cidrs(cur, source, chunk)
                conn.commit()
            return len(rows)
        finally:
            conn.close()

    def update_source_sightings(self, source_name: str, current_values: Set[str],
                                tick: str, record: bool = True,
                                rebaseline: bool = False) -> Dict[str, int]:
        """Record a source's churn as TRANSITIONS, not presence snapshots.

        `record=False` (churn_log: false on a feed) diffs and syncs
        source_state but writes NO sightings rows: the state stays correct so
        a later re-enable diffs cleanly, while a wholesale-rotating feed stops
        flooding the churn log and its indexes (cins_army alone wrote ~74% of
        all transitions and 51% of churn "positives" were its list rotation,
        not repeat-offender behavior).

        Diffs `current_values` (the values a clean, complete fetch actually
        ingested) against source_state (this source's membership as of its
        last snapshot) and writes only the changes: present=1 rows for
        arrivals, present=0 rows for leaves. An unchanged refetch writes
        NOTHING — this is what keeps the log at churn volume (~tens of
        thousands of rows/day) instead of corpus x tick volume (the
        2.4.2-2.4.8 presence format wrote ~50M rows/day, live-measured, and
        filled the prod disk in days).

        The clean-snapshot gate lives at the caller: run_refresh only calls
        this for sources whose fetch fully succeeded (errors and not-modified
        are skipped), so a partial refresh can never manufacture a fake
        mass-leave.

        First observation of a source seeds source_state WITHOUT writing
        arrival events: a baseline is a censoring boundary, not churn, and
        recording it would flood the log with one corpus-sized wave per feed
        (and pollute return-detection with meaningless "arrivals").

        `rebaseline=True` is for a feed refilling after an accepted collapse
        (pipeline._regrew_after_collapse). Its arrivals are the list coming
        back from a stub the guard already accepted, not new churn: state is
        synced and no arrival rows are written, so no leave->return pair
        is manufactured. Leaves still record normally.

        Returns {"arrived": n, "left": n, "baseline": n}.
        """
        with self._cursor() as cur:
            cur.execute("SELECT ip FROM source_state WHERE source_name = ?",
                        (source_name,))
            prior = {row["ip"] for row in cur.fetchall()}
            # A clean fetch, even an empty one, is a baseline: from here on
            # this source votes by membership, not history (source_seeded).
            newly_seeded = cur.execute(
                "INSERT OR IGNORE INTO source_seeded (source_name) VALUES (?)",
                (source_name,)).rowcount > 0

            # Empty prior (first sight, or a list that emptied and is back):
            # re-baseline without events. A refill after an accepted collapse
            # is the feed recovering, not a wave of genuine returns.
            if not prior:
                if current_values:
                    cur.executemany(
                        "INSERT OR IGNORE INTO source_state (source_name, ip) VALUES (?, ?)",
                        [(source_name, v) for v in current_values])
                    cur.executemany(
                        "DELETE FROM source_left WHERE source_name = ? AND ip = ?",
                        [(source_name, v) for v in current_values])
                if current_values or newly_seeded:
                    self._bump_membership_stamp(cur)
                return {"arrived": 0, "left": 0, "baseline": len(current_values)}

            arrived = current_values - prior
            left = prior - current_values
            if arrived:
                if record and not rebaseline:
                    cur.executemany(
                        "INSERT OR REPLACE INTO churn.sightings (source_name, ip, tick, present) "
                        "VALUES (?, ?, ?, 1)",
                        [(source_name, v, _epoch(tick)) for v in arrived])
                cur.executemany(
                    "INSERT OR IGNORE INTO source_state (source_name, ip) VALUES (?, ?)",
                    [(source_name, v) for v in arrived])
                cur.executemany(      # back on the list: no longer in grace
                    "DELETE FROM source_left WHERE source_name = ? AND ip = ?",
                    [(source_name, v) for v in arrived])
            if left:
                if record:
                    cur.executemany(
                        "INSERT OR REPLACE INTO churn.sightings (source_name, ip, tick, present) "
                        "VALUES (?, ?, ?, 0)",
                        [(source_name, v, _epoch(tick)) for v in left])
                cur.executemany(
                    "DELETE FROM source_state WHERE source_name = ? AND ip = ?",
                    [(source_name, v) for v in left])
                cur.executemany(
                    "INSERT OR REPLACE INTO source_left (source_name, ip, left_at) "
                    "VALUES (?, ?, ?)",
                    [(source_name, v, tick) for v in left])
            if arrived or left:
                self._bump_membership_stamp(cur)
            return {"arrived": len(arrived), "left": len(left), "baseline": 0}

    @staticmethod
    def _bump_membership_stamp(cur) -> None:
        """Membership moved: votes (CURRENT_ATTRIBUTION_SQL) moved with it. A leave
        deletes no attribution row, so corpus_change_key alone would let the
        rescore gate skip exactly the rescore that drops the stale vote."""
        cur.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = "
            "CAST(COALESCE(CAST(settings.value AS INTEGER), 0) + 1 AS TEXT)",
            (MEMBERSHIP_STAMP_KEY, "1"))

    def detect_leaves(self, source_name: str, window_days: int) -> Dict[str, List[str]]:
        """Churn labels from the transition log.

        Events are written only on clean snapshots (see
        update_source_sightings), so a leave event is a real disappearance
        from the source's list, never a partial-fetch artifact. All within
        THIS source's events — another feed's cadence cannot pollute the
        signal.

        Returns {"left": [...], "returned": [...]}:
        - `left`     = ips whose LATEST event for this source is a leave
                       (present=0) within `window_days` — currently out.
        - `returned` = ips with an arrival (present=1) within `window_days`
                       that follows an earlier leave — the leave-then-return
                       label the predictor trains on. A first appearance is
                       seeded as baseline state, not an arrival event, so it
                       can never read as a return.
        """
        cutoff = int((datetime.now(timezone.utc) - timedelta(days=window_days)).timestamp())
        with self._cursor() as cur:
            cur.execute(
                "SELECT DISTINCT ip FROM churn.sightings s1 "
                "WHERE s1.source_name = ? AND s1.present = 0 AND s1.tick >= ? "
                "AND NOT EXISTS (SELECT 1 FROM churn.sightings s2 "
                "  WHERE s2.source_name = s1.source_name AND s2.ip = s1.ip "
                "  AND s2.tick > s1.tick)",
                (source_name, cutoff))
            left = sorted(row["ip"] for row in cur.fetchall())
            cur.execute(
                "SELECT DISTINCT ip FROM churn.sightings s1 "
                "WHERE s1.source_name = ? AND s1.present = 1 AND s1.tick >= ? "
                "AND EXISTS (SELECT 1 FROM churn.sightings s2 "
                "  WHERE s2.source_name = s1.source_name AND s2.ip = s1.ip "
                "  AND s2.present = 0 AND s2.tick < s1.tick)",
                (source_name, cutoff))
            returned = sorted(row["ip"] for row in cur.fetchall())
        return {"left": left, "returned": returned}

    def prune_left_memberships(self, grace_days: float) -> int:
        """Expire drops older than the vote grace. Presence in source_left is
        what CURRENT_ATTRIBUTION_SQL reads as "inside the grace", so this runs
        before every rescore; an expiry changes votes without touching any
        attribution row, so it bumps the membership stamp for the rescore
        gate. grace_days <= 0 is a hard cut (every drop expires at once)."""
        cutoff = (datetime.now(timezone.utc)
                  - timedelta(days=max(0.0, grace_days))).isoformat()
        with self._cursor() as cur:
            cur.execute("DELETE FROM source_left WHERE left_at < ?", (cutoff,))
            n = cur.rowcount
            if n:
                self._bump_membership_stamp(cur)
            return n

    def prune_sightings(self, keep_days: int) -> int:
        """Ring-window prune of the churn log: drop transition events older
        than keep_days. The transition format grows at churn rate, so this is
        a light guard rather than the load-bearing bound it was for the old
        presence-snapshot format. tick is epoch seconds.

        ponytail: no tick index, so this scans the log (~6.6M rows on prod,
        about a second). The key is (source, ip, tick) for the per-IP reads;
        add an index on tick if the prune ever shows up in refresh timings.
        """
        if keep_days <= 0:
            return 0
        cutoff = int((datetime.now(timezone.utc) - timedelta(days=keep_days)).timestamp())
        with self._cursor() as cur:
            cur.execute("DELETE FROM churn.sightings WHERE tick < ?", (cutoff,))
            return cur.rowcount

    def corpus_change_key(self) -> Tuple[int, ...]:
        """Cheap fingerprint of the stored scoring inputs: indicator rows,
        source attributions, and false-positive feedback rows. Count AND
        max(id) per table — counts alone let an equal number of adds and
        purges in one refresh cancel out and skip a rescore that was needed.
        Deliberately excludes last_seen, which bumps on every no-op re-report
        and would defeat the point.

        This covers only the corpus. Config, the feed catalog (weights,
        enabled), the whitelist, and predict-pass output also change scores;
        pipeline.scoring_input_key folds those in. (This docstring used to say
        feed weight/enable edits rescore on their own path; they never did.)"""
        with self._cursor() as cur:
            parts = []
            # rowid, not id: feed_feedback has no id column (all three are
            # ordinary rowid tables; indicators.id aliases rowid). Table names
            # are internal constants, never request input.
            for table in ("indicators", "indicator_sources", "feed_feedback"):
                n, top = cur.execute(
                    f"SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM {table}").fetchone()
                parts.extend((n, top))
        return tuple(parts)

    # ==================== QUICK BLOCK ====================

    def quick_block_entries(self) -> List[dict]:
        """Every entry that has not expired, newest first."""
        with self._cursor() as cur:
            cur.execute("SELECT id, ip, cidr, note, added_by, added_at, expires_at "
                        "FROM quick_block WHERE expires_at IS NULL OR expires_at > ? "
                        "ORDER BY id DESC", (_utcnow_iso(),))
            return [dict(r) for r in cur.fetchall()]

    def quick_block_add(self, values, note: str, added_by: str,
                        expires_at: Optional[str], max_total: int) -> List[str]:
        """Add (ip, cidr) pairs in one transaction; returns the values that
        were new. ValueError when the list would pass max_total."""
        now = datetime.now(timezone.utc)
        added = []
        with self._cursor() as cur:
            cur.execute("BEGIN IMMEDIATE")
            for n, (ip, cidr) in enumerate(values):
                # A microsecond apart: TAXII pages on (time, address), and two
                # ranges with one network address would tie and lose a row.
                at = (now + timedelta(microseconds=n)).isoformat()
                cur.execute("INSERT OR IGNORE INTO quick_block "
                            "(ip, cidr, note, added_by, added_at, expires_at) "
                            "VALUES (?, ?, ?, ?, ?, ?)",
                            (ip, cidr or "", note, added_by, at, expires_at))
                if cur.rowcount:
                    added.append(cidr or ip)
            total = cur.execute("SELECT COUNT(*) FROM quick_block").fetchone()[0]
            if added and total > max_total:
                raise ValueError(f"Quick Block holds at most {max_total:,} entries")
        return added

    def quick_block_extend(self, values: List[str], expires_at: Optional[str]) -> List[str]:
        """Move the expiry of entries already on the list; returns the values
        that moved. Only ever later (None = until removed): pasting a mixed
        list with the short default must not cut short a longer block."""
        extended = []
        with self._cursor() as cur:
            cur.execute("BEGIN IMMEDIATE")
            for value in values:
                ip, _, prefix = value.partition("/")
                cur.execute("UPDATE quick_block SET expires_at = ? WHERE ip = ? AND cidr = ? "
                            "AND expires_at IS NOT NULL AND (? IS NULL OR expires_at < ?)",
                            (expires_at, ip, value if prefix else "", expires_at, expires_at))
                if cur.rowcount:
                    extended.append(value)
        return extended

    def quick_block_remove(self, entry_id: Optional[int] = None) -> int:
        """Remove one entry, or all of them when no id is given."""
        with self._cursor() as cur:
            if entry_id is None:
                cur.execute("DELETE FROM quick_block")
            else:
                cur.execute("DELETE FROM quick_block WHERE id = ?", (entry_id,))
            return cur.rowcount

    def quick_block_expire(self) -> int:
        """Delete entries past their expiry (the outputs already skip them)."""
        now = _utcnow_iso()
        with self._cursor() as cur:
            if not cur.execute("SELECT 1 FROM quick_block WHERE expires_at <= ? LIMIT 1",
                               (now,)).fetchone():
                return 0
            cur.execute("DELETE FROM quick_block WHERE expires_at <= ?", (now,))
            return cur.rowcount

    def _quick_safety(self):
        """The output safety check for Quick Block. Feed rows are swept from
        the store on every refresh; these are checked as they are served, so
        a new known-good entry takes effect at once here too."""
        if self._quick_filter is None:
            from threatfeedme.safety import SafetyFilter
            self._quick_filter = SafetyFilter.from_config(self._guard_config or {})
        return self._quick_filter

    def quick_block_rows(self) -> List[dict]:
        """Active entries in the shape the lists serve, strongest first. Each
        carries what the feeds hold under the same value (`feed_*`), so a
        merged row keeps their names and a count can tell a new line from
        one that was on the list already.

        last_seen moves on by whole days since the entry was added: TAXII
        clients expire an indicator VALID_DAYS after it, and an entry that
        stays until removed must not lapse in a SIEM."""
        now = datetime.now(timezone.utc)
        with self._cursor() as cur:
            cur.execute(
                "SELECT q.id, q.ip, q.cidr, q.added_at, q.expires_at, "
                "i.tier AS feed_tier, i.first_seen AS feed_first, i.metadata AS feed_meta, "
                "i.effective_votes AS feed_votes, "
                "(SELECT GROUP_CONCAT(source_name) FROM indicator_sources "
                " WHERE indicator_id = i.id) AS feed_sources "
                "FROM quick_block q LEFT JOIN indicators i ON i.ip = q.ip "
                "AND COALESCE(json_extract(i.metadata, '$.cidr'), '') = q.cidr "
                "WHERE q.expires_at IS NULL OR q.expires_at > ? ORDER BY q.id",
                (now.isoformat(),))
            rows = [dict(r) for r in cur.fetchall()]
        safety = self._quick_safety() if rows else None
        out = []
        for r in rows:
            value = r["cidr"] or r["ip"]
            if safety.excluded_reason(value):
                continue
            added = datetime.fromisoformat(r["added_at"])
            days = max(0, (now - added).days)
            feeds = r["feed_sources"].split(",") if r["feed_sources"] else []
            out.append({**r, "value": value, "cidr": r["cidr"] or None,
                        "feed_sources": feeds, "sources": [QUICK_BLOCK_SOURCE] + feeds,
                        "first_seen": min(r["feed_first"] or r["added_at"], r["added_at"]),
                        "last_seen": (added + timedelta(days=days)).isoformat()})
        return out

    def _quick_for(self, kind: Optional[str], tiers) -> List[dict]:
        """Quick Block rows for one served stream: IP lists only, and every
        one of them, since they all include High."""
        if kind == "domain" or ConfidenceTier.HIGH not in tuple(tiers):
            return []
        return self.quick_block_rows()

    @staticmethod
    def _quick_tuple(r: dict) -> tuple:
        return (r["ip"], r["cidr"], list(r["sources"]), 1.0,
                ConfidenceTier.HIGH.value, r["first_seen"], r["last_seen"])

    def iter_served_rows(self, kind: str, tiers, batch: int = 5000, quick: bool = True):
        """The rows a list serves: Quick Block entries first, so no entry cap
        can drop them, then the feeds' own (_iter_feed_rows) without the
        values already sent. quick=False gives the feeds' rows alone."""
        rows = self._quick_for(kind, tiers) if quick else []
        for r in rows:
            yield self._quick_tuple(r)
        sent = {r["value"] for r in rows}
        for row in self._iter_feed_rows(kind, tiers, batch):
            if not sent or (row[1] or row[0]) not in sent:
                yield row

    def _iter_feed_rows(self, kind: str, tiers, batch: int = 5000):
        """Lean stream for the firewall feed URLs: plain tuples
        (ip, cidr, sources, confidence_score, tier, first_seen, last_seen) in
        strongest-first order — no ThreatIndicator object and no json.loads of every
        row's metadata. Building a model per row made a /feeds/low.txt poll
        over ~560k IPs peak around 1.6 GB, so two overlapping polls could
        exceed the container's memory cap (review 2026-09-22). `ip` breaks
        score ties so ?limit=N is deterministic."""
        values = [t.value for t in tiers]
        marks = ",".join("?" * len(values))
        conn = self._get_connection(any_thread=True)
        conn.row_factory = None
        try:
            cur = conn.execute(
                "SELECT i.ip, json_extract(i.metadata, '$.cidr'), "
                "(SELECT GROUP_CONCAT(source_name) FROM indicator_sources "
                " WHERE indicator_id = i.id), "
                "i.confidence_score, i.tier, i.first_seen, i.last_seen "
                f"FROM indicators i WHERE i.kind = ? AND i.tier IN ({marks}) "
                f"ORDER BY {_STRONGEST_FIRST_SQL}",
                [kind] + values)
            while True:
                rows = cur.fetchmany(batch)
                if not rows:
                    return
                for ip, cidr, srcs, score, tier, first, last in rows:
                    yield (ip, cidr, srcs.split(",") if srcs else [],
                           score, tier, first, last)
        finally:
            conn.close()

    def iter_served_rows_by_added(self, kind: str, tiers, after=None, batch: int = 2000):
        """iter_served_rows in TAXII order, Quick Block entries merged in."""
        rows = self._quick_for(kind, tiers)
        sent = {r["value"] for r in rows}
        quick = sorted((self._quick_tuple(r) for r in rows), key=lambda t: (t[6], t[0]))
        if after:
            quick = [t for t in quick if (t[6], t[0]) > tuple(after)]
        feeds = (row for row in self._iter_feed_rows_by_added(kind, tiers, after, batch)
                 if not sent or (row[1] or row[0]) not in sent)
        yield from heapq.merge(quick, feeds, key=lambda t: (t[6], t[0]))

    def _iter_feed_rows_by_added(self, kind: str, tiers, after=None, batch: int = 2000):
        """The iter_served_rows tuples in TAXII "date added" order: last_seen,
        then value, starting strictly after the keyset `after` =
        (last_seen, ip). last_seen is when the indicator was last re-affirmed
        by a feed, so a poll with added_after gets everything still being
        reported since then. No index on purpose: last_seen is rewritten for
        every re-seen row on every refresh, and an index would tax each of
        those writes; the sort measured ~250 ms per page at 312k rows."""
        values = [t.value for t in tiers]
        marks = ",".join("?" * len(values))
        seen, ip = after if after else ("", "")
        conn = self._get_connection(any_thread=True)
        conn.row_factory = None
        try:
            cur = conn.execute(
                "SELECT i.ip, json_extract(i.metadata, '$.cidr'), "
                "(SELECT GROUP_CONCAT(source_name) FROM indicator_sources "
                " WHERE indicator_id = i.id), "
                "i.confidence_score, i.tier, i.first_seen, i.last_seen "
                f"FROM indicators i WHERE i.kind = ? AND i.tier IN ({marks}) "
                "AND (i.last_seen > ? OR (i.last_seen = ? AND i.ip > ?)) "
                "ORDER BY i.last_seen, i.ip",
                [kind] + values + [seen, seen, ip])
            while True:
                rows = cur.fetchmany(batch)
                if not rows:
                    return
                for r_ip, cidr, srcs, score, tier, first, last in rows:
                    yield (r_ip, cidr, srcs.split(",") if srcs else [],
                           score, tier, first, last)
        finally:
            conn.close()

    def serve_fingerprint(self, quick: bool = True) -> str:
        """quick=False leaves Quick Block out, for a cache of the feeds' part.

        Cheap version of everything a served feed contains, so a cached
        body is reused until something it depends on changes: indicator rows
        (count + max rowid catch adds, purges and sweeps), the rescore stamp
        (tiers and scores change in place), the live whitelist, and which
        feeds are switched off (their own entries are not served)."""
        with self._cursor() as cur:
            n, top = cur.execute(
                "SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM indicators").fetchone()
            stamp = cur.execute(
                "SELECT value FROM settings WHERE key = 'serve_stamp'").fetchone()
            wl = cur.execute(
                "SELECT COUNT(*), COALESCE(MAX(rowid), 0), "
                "COALESCE(MIN(expires_at), '') FROM whitelist "
                "WHERE expires_at IS NULL OR expires_at > ?", (_utcnow_iso(),)).fetchone()
            # Count and top id of the live entries: an add, a removal and an
            # expiry by the clock each move one of them (ids never repeat).
            qb = cur.execute(
                "SELECT COUNT(*), COALESCE(MAX(id), 0), COALESCE(SUM(id), 0) FROM quick_block "
                "WHERE expires_at IS NULL OR expires_at > ?", (_utcnow_iso(),)).fetchone()
        off = zlib.crc32("\n".join(sorted(self.disabled_feed_names())).encode())
        return f"{n}:{top}:{stamp[0] if stamp else ''}:{wl[0]}:{wl[1]}:{wl[2]}:{off:x}" + (
            f":{qb[0]}.{qb[1]}.{qb[2]}" if quick else "")

    def get_indicators_by_kind_and_tiers(self, kind: str, tiers,
                                         batch: int = 5000) -> List[ThreatIndicator]:
        """Indicators of a specific kind in one or more tiers (cumulative
        serving). Streams in batches; mid-tier rows are collected here."""
        out = []
        marks = ",".join("?" * len(tiers))
        with self._cursor() as cur:
            cur.execute(
                "SELECT i.*, (SELECT GROUP_CONCAT(source_name) FROM indicator_sources "
                "WHERE indicator_id = i.id) AS sources_str "
                f"FROM indicators i WHERE i.kind = ? AND i.tier IN ({marks}) "
                f"ORDER BY {_STRONGEST_FIRST_SQL}",
                (kind,) + tuple(t.value for t in tiers),
            )
            for r in cur.fetchall():
                out.append(self._row_to_indicator(r))
        return out

    def get_domain_tld_counts(self) -> list:
        """Count BLOCKED domain indicators by TLD (last label after the final
        dot). Returns [(tld, count), ...] sorted by count descending, used by
        the dashboard TLD panel (ranked bars).

        Globally-whitelisted domains are excluded — the panel is labeled
        "blocked domains" and every neighboring count (matrix cells, exports)
        is whitelist-scoped, so counting suppressed domains here would be a
        quiet lie (an operator whitelists their own domain, D4's motivating
        case, and it still reads as "problematic").

        Counted in Python: SQLite's INSTR finds the FIRST dot, so a pure-SQL
        SUBSTR turns "evil.co.uk" into "co.uk" — not a TLD. The domain corpus
        is small enough (~100k) that a single-column scan is cheap.
        """
        wl_map = self.get_whitelist_map()
        counts: Dict[str, int] = {}
        with self._cursor() as cur:
            cur.execute("SELECT ip FROM indicators WHERE kind = 'domain'")
            for row in cur.fetchall():
                value = row["ip"]
                if ALL_FEEDS in wl_map.scoped_feeds(value):
                    continue
                _, _, tld = value.rpartition('.')
                if not tld:
                    continue
                counts[tld] = counts.get(tld, 0) + 1
        return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))

    def get_indicator(self, ip: str, current_sources: bool = False) -> Optional[ThreatIndicator]:
        """Get a single indicator by its value (IP address or domain).
        `current_sources` restricts .sources to feeds still listing it (see
        CURRENT_ATTRIBUTION_SQL); the default is full attribution history."""
        with self._cursor() as cur:
            cur.execute(
                f"SELECT i.*, {_sources_sql(current_sources)} AS sources_str "
                "FROM indicators i WHERE i.ip = ?", (ip,))
            row = cur.fetchone()
            if not row:
                return None
            return self._row_to_indicator(row)

    def lookup_rows(self, values: List[str]) -> List[tuple]:
        """(ip, cidr, sources, current_sources, score, tier, votes,
        first_seen, last_seen) for the rows stored under any of `values`.
        A range is stored under its network address, so a caller that passes
        an address's network at every prefix length finds the ranges holding
        it with primary-key probes instead of a scan (lookup.candidates)."""
        marks = ",".join("?" * len(values))
        with self._cursor() as cur:
            cur.execute(
                "SELECT i.ip, json_extract(i.metadata, '$.cidr'), "
                f"{_sources_sql(False)}, {_sources_sql(True)}, "
                "i.confidence_score, i.tier, i.effective_votes, "
                "i.first_seen, i.last_seen "
                f"FROM indicators i WHERE i.ip IN ({marks})", list(values))
            return [(r[0], r[1], r[2].split(",") if r[2] else [],
                     r[3].split(",") if r[3] else [], *tuple(r)[4:])
                    for r in cur.fetchall()]

    def iter_indicators_by_tiers(self, tiers, batch: int = 5000, kind: str = None,
                                 current_sources: bool = False):
        """The files and the UniFi/CrowdSec pushes read this: Quick Block
        entries first, then the feeds' indicators without those values."""
        rows = self._quick_for(kind, tiers)
        for r in rows:
            meta = json.loads(r["feed_meta"]) if r["feed_meta"] else {}
            if r["cidr"]:
                meta["cidr"] = r["cidr"]
            yield ThreatIndicator(
                ip=r["ip"], sources=list(r["sources"]), first_seen=r["first_seen"],
                last_seen=r["last_seen"], confidence_score=1.0, tier=ConfidenceTier.HIGH,
                metadata=meta, effective_votes=r["feed_votes"], kind="ip")
        sent = {r["value"] for r in rows}
        for ind in self._iter_feed_indicators(tiers, batch, kind, current_sources):
            if not sent or (ind.metadata.get("cidr") or ind.ip) not in sent:
                yield ind

    def _iter_feed_indicators(self, tiers, batch: int = 5000, kind: str = None,
                              current_sources: bool = False):
        """Stream indicators whose tier is in `tiers`, in deterministic score
        order: confidence score, then effective (independent-vote) count, then
        the value.

        The tie-break matters for anyone who truncates this stream. When only
        ``confidence_score DESC`` was used, indicators tied at the same score
        came back in whatever order the b-tree happened to hold them, so a
        truncation (the UniFi gateway-group cap, the export ``?limit`` path)
        kept an unstable subset that rotated as rows were rewritten each
        refresh — a real deployment silently lost ~24% of the High tier to
        shuffle (issue #20). Scoring the tail deterministically (strongest
        corroboration, then value) makes every truncation keep the same, and
        the best, members. NULL effective_votes sorts last on DESC, so
        not-yet-scored rows are the weakest, not the tie-breaking wildcard.

        Generator so the tier-file exports never hold the whole table as
        model objects — a full materialized list is hundreds of MB at 100k+
        indicators, which OOMed small (2 GB) container deployments when
        exports overlapped with a dashboard load or rescore.

        `kind` filters to one indicator kind ('ip' or 'domain'); None streams
        both. The on-disk tier exports pass it so the *_ips files never
        contain a domain and vice versa (same never-bleed rule as the URLs).

        `current_sources` (the scorer's read) restricts each row's sources to
        feeds that still list it; see CURRENT_ATTRIBUTION_SQL.
        """
        values = [t.value for t in tiers]
        marks = ",".join("?" * len(values))
        kind_sql = " AND i.kind = ?" if kind is not None else ""
        if kind is not None:
            values = values + [kind]
        conn = self._get_connection(any_thread=True)
        try:
            cur = conn.cursor()
            cur.execute(
                f"SELECT i.*, {_sources_sql(current_sources)} AS sources_str "
                f"FROM indicators i WHERE i.tier IN ({marks}){kind_sql} "
                f"ORDER BY {_STRONGEST_FIRST_SQL}",
                values)
            while True:
                rows = cur.fetchmany(batch)
                if not rows:
                    return
                for r in rows:
                    yield self._row_to_indicator(r)
        finally:
            conn.close()

    def iter_scoring_rows(self, current_sources: bool = False, batch: int = 5000):
        """Every indicator as a plain tuple for the rescore: (ip, kind,
        last_seen, metadata, score, tier, votes, sources). No ORDER BY and no
        model objects, because the rescore needs neither and both were slow.
        Anything that may be cut short needs iter_indicators_by_tiers."""
        conn = self._get_connection(any_thread=True)
        conn.row_factory = None
        try:
            cur = conn.execute(
                "SELECT i.ip, i.kind, i.last_seen, i.metadata, i.confidence_score, "
                f"i.tier, i.effective_votes, {_sources_sql(current_sources)} "
                "FROM indicators i")
            while True:
                rows = cur.fetchmany(batch)
                if not rows:
                    return
                for ip, kind, seen, meta, score, tier, votes, srcs in rows:
                    yield (ip, kind or 'ip', seen,
                           json.loads(meta) if meta and meta != '{}' else {},
                           score, tier, votes, srcs.split(',') if srcs else [])
        finally:
            conn.close()

    def iter_scoring_pages(self, current_sources: bool = False, page_size: int = 25000):
        """Yield pages of scoring tuples via primary-key keyset pagination.

        Each page opens and closes its own read connection, so the rescore can
        flush changed rows in bounded memory after every page without holding a
        long-lived read snapshot open across writes (which would bloat the WAL
        and block rollback-journal writers). Keyset order on INTEGER PRIMARY
        KEY walks the rowid B-tree directly with no temp-B-tree sort."""
        if page_size <= 0:
            raise ValueError("page_size must be positive")
        last_id = None
        first_sql = (
            "SELECT i.id, i.ip, i.kind, i.last_seen, i.metadata, "
            "i.confidence_score, i.tier, i.effective_votes, "
            f"{_sources_sql(current_sources)} "
            "FROM indicators i ORDER BY i.id LIMIT ?"
        )
        next_sql = (
            "SELECT i.id, i.ip, i.kind, i.last_seen, i.metadata, "
            "i.confidence_score, i.tier, i.effective_votes, "
            f"{_sources_sql(current_sources)} "
            "FROM indicators i WHERE i.id > ? ORDER BY i.id LIMIT ?"
        )
        while True:
            conn = self._get_connection(any_thread=True)
            conn.row_factory = None
            try:
                if last_id is None:
                    raw = conn.execute(first_sql, (page_size,)).fetchall()
                else:
                    raw = conn.execute(next_sql, (last_id, page_size)).fetchall()
            finally:
                conn.close()
            if not raw:
                return
            last_id = raw[-1][0]
            page = [
                (ip, kind or 'ip', seen,
                 json.loads(meta) if meta and meta != '{}' else {},
                 score, tier, votes, srcs.split(',') if srcs else [])
                for _id, ip, kind, seen, meta, score, tier, votes, srcs in raw
            ]
            short = len(raw) < page_size
            del raw
            yield page
            if short:
                return

    def query_indicators(self, q: str = None, limit: int = 50, offset: int = 0,
                         include_whitelisted: bool = False) -> Dict:
        """Paginated/searchable view of merged indicators.

        Excludes globally-whitelisted (removed) IPs by default. Returns
        {'total': int, 'rows': [{ip, value, tier, confidence_score, sources,
        submitted_url}]}. submitted_url is the URL a URL-shaped feed line
        submitted (issue #17), or None — the metadata is parsed here anyway,
        so surfacing it costs nothing and triage stops needing SQL.
        """
        now = _utcnow_iso()
        where, params = [], []
        if not include_whitelisted:
            where.append(
                "i.ip NOT IN (SELECT ip FROM whitelist WHERE feed_name = ? "
                "AND (expires_at IS NULL OR expires_at > ?))"
            )
            params.extend([ALL_FEEDS, now])
        if q:
            # Escaped: a bare "%" or "_" searched the whole corpus, and
            # "a_b.com" matched "axb.com" (QA, 2026-09-27).
            where.append("i.ip LIKE ? ESCAPE '!'")
            params.append("%" + q.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%")
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""

        matcher = None
        if not include_whitelisted:
            matcher = self.get_whitelist_map()
        # A globally-scoped RANGE entry (CIDR or domain wildcard) can't be
        # expressed in the SQL NOT IN, so its presence switches to the
        # match-in-Python slow path below.
        has_global_range = matcher is not None and (
            any(ALL_FEEDS in feeds for _net, feeds in matcher.cidr_rules)
            or any(ALL_FEEDS in feeds for _apex, feeds in matcher.wildcard_rules))

        select_sql = f"""
            SELECT i.ip, i.confidence_score, i.tier, i.metadata, i.effective_votes,
                   (SELECT GROUP_CONCAT(source_name) FROM indicator_sources
                    WHERE indicator_id = i.id) AS sources_str
            FROM indicators i{where_sql}
            ORDER BY i.confidence_score DESC, i.ip
        """

        with self._cursor() as cur:
            if not has_global_range:
                # A global bare-IP whitelist entry (addr_rules) can overlap a
                # CIDR indicator stored under its network address. Check only
                # the small set of CIDR indicators before counting/paging so
                # total and LIMIT/OFFSET stay exact without putting 800k-row
                # searches on the Python slow path.
                if matcher is not None and any(ALL_FEEDS in feeds for _addr, feeds in matcher.addr_rules):
                    cur.execute(
                        "SELECT i.ip, json_extract(i.metadata, '$.cidr') AS cidr "
                        "FROM indicators i WHERE i.kind = 'ip' "
                        "AND json_extract(i.metadata, '$.cidr') IS NOT NULL"
                    )
                    excluded_cidr_ips = [
                        r['ip'] for r in cur.fetchall()
                        if ALL_FEEDS in matcher.scoped_feeds(r['cidr'])
                    ]
                    if excluded_cidr_ips:
                        where.append(f"i.ip NOT IN ({','.join('?' * len(excluded_cidr_ips))})")
                        params.extend(excluded_cidr_ips)
                        where_sql = " WHERE " + " AND ".join(where)
                        select_sql = f"""
                            SELECT i.ip, i.confidence_score, i.tier, i.metadata, i.effective_votes,
                                   (SELECT GROUP_CONCAT(source_name) FROM indicator_sources
                                    WHERE indicator_id = i.id) AS sources_str
                            FROM indicators i{where_sql}
                            ORDER BY i.confidence_score DESC, i.ip
                        """
                cur.execute(f"SELECT COUNT(*) FROM indicators i{where_sql}", params)
                total = cur.fetchone()[0]
                cur.execute(select_sql + " LIMIT ? OFFSET ?", params + [limit, offset])
                page_rows = cur.fetchall()
            else:
                # A global RANGE entry can't be expressed in the SQL, but the
                # old fallback ran select_sql — a correlated GROUP_CONCAT
                # subquery per row — over the FULL table and materialized
                # every row (~5s CPU and ~120 MB per request at 280k rows,
                # re-fired by every dashboard search keystroke: one wildcard
                # whitelist entry turned the browse box into a self-DoS).
                # Two cheap phases instead: scan just the values in sort
                # order, filter+page in Python, then hydrate only the page.
                cur.execute(
                    f"SELECT i.ip, json_extract(i.metadata, '$.cidr') AS cidr "
                    f"FROM indicators i{where_sql} "
                    "ORDER BY i.confidence_score DESC, i.ip",
                    params)
                surviving = [r['ip'] for r in cur.fetchall()
                             if ALL_FEEDS not in matcher.scoped_feeds(r['cidr'] or r['ip'])]
                total = len(surviving)
                page_ips = surviving[offset:offset + limit]
                if page_ips:
                    marks = ",".join("?" * len(page_ips))
                    cur.execute(
                        "SELECT i.ip, i.confidence_score, i.tier, i.metadata, i.effective_votes, "
                        "(SELECT GROUP_CONCAT(source_name) FROM indicator_sources "
                        " WHERE indicator_id = i.id) AS sources_str "
                        f"FROM indicators i WHERE i.ip IN ({marks}) "
                        "ORDER BY i.confidence_score DESC, i.ip",
                        page_ips)
                    page_rows = cur.fetchall()
                else:
                    page_rows = []

            rows = []
            for row in page_rows:
                ip = row['ip']
                meta = json.loads(row['metadata']) if row['metadata'] else {}
                cidr = _meta_cidr(meta)
                if matcher is not None and ALL_FEEDS in matcher.scoped_feeds(cidr or ip):
                    continue
                rows.append({
                    "ip": ip,
                    "value": cidr or ip,
                    "tier": row['tier'],
                    "confidence_score": round(row['confidence_score'], 3),
                    "effective_votes": (round(row['effective_votes'], 2)
                                        if row['effective_votes'] is not None else None),
                    "sources": (row['sources_str'] or '').split(',') if row['sources_str'] else [],
                    "submitted_url": meta.get('url'),
                })
            return {"total": total, "rows": rows}

    def get_cidr_indicators(self) -> List[ThreatIndicator]:
        """Return IP indicators whose metadata carries a 'cidr' netblock.
        Netblocks are a tiny fraction of the corpus (~1.5k vs 800k+ hosts),
        so callers checking host-vs-netblock overlap can scan just these."""
        with self._cursor() as cur:
            cur.execute(
                f"SELECT i.*, {_sources_sql(False)} AS sources_str "
                "FROM indicators i WHERE i.kind = 'ip' "
                "AND json_extract(i.metadata, '$.cidr') IS NOT NULL"
            )
            return [self._row_to_indicator(row) for row in cur.fetchall()]


    def country_counts(self) -> list:
        """Bucket all stored indicator IPs by country using the compact
        geo table. Returns [(iso2, count), ...] sorted by count desc.

        Read-only aggregation — never hits a network and stores nothing.
        """
        try:
            buckets = CountryBuckets.load()
        except Exception:
            return []
        with self._cursor() as cur:
            # kind gate (D1): domains never geo-map. Declared here rather
            # than relying on ip-parse failures downstream — and it keeps a
            # 167k-domain corpus out of the scan entirely.
            cur.execute("SELECT ip FROM indicators WHERE kind = 'ip'")
            rows = cur.fetchall()
        from .geo.buckets import bucket_ip_strings
        return bucket_ip_strings((r["ip"] for r in rows), buckets)

    def geo_cache_key(self) -> tuple:
        """Fingerprint of the indicator corpus for the geo cache.

        Returns (total, max_last_seen). Every auto-refresh touches indicators
        via touch_feed_indicators(), so max_last_seen changes whenever the
        corpus is rewritten — including a rotation that keeps the total the
        same, which a bare count would miss. Two aggregate rows over the whole
        table; no index on last_seen, so COUNT and MAX are full scans, but
        cheap enough to run on every geo request."""
        with self._cursor() as cur:
            # Same kind gate as country_counts: a domain-only refresh must
            # not invalidate the geo cache (the map can't change).
            cur.execute("SELECT COUNT(*), COALESCE(MAX(last_seen), 0) FROM indicators WHERE kind = 'ip'")
            total, max_last = cur.fetchone()
        return (total or 0, max_last or 0)
    def set_indicator_score(self, ip: str, score: float, tier: str,
                            votes: float = None) -> None:
        """Persist a single indicator's recalculated score/tier (and, when
        provided, its overlap-discounted effective-vote count).

        An in-place tier change is invisible to serve_fingerprint's row count
        and rowid, so this bumps the serve stamp in the same transaction:
        otherwise a manual re-add or whitelist edit that moves an EXISTING row
        between tiers left cached feed bodies (and their ETags) serving the
        old list until the next full rescore."""
        with self._cursor() as cur:
            cur.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('serve_stamp', ?)",
                        (_utcnow_iso(),))
            if votes is None:
                cur.execute(
                    "UPDATE indicators SET confidence_score = ?, tier = ? WHERE ip = ?",
                    (score, tier, ip),
                )
            else:
                cur.execute(
                    "UPDATE indicators SET confidence_score = ?, tier = ?, effective_votes = ? WHERE ip = ?",
                    (score, tier, votes, ip),
                )

    def delete_indicator(self, ip: str) -> bool:
        """Delete an indicator (and, via cascade, its source rows)."""
        with self._cursor() as cur:
            cur.execute("DELETE FROM indicators WHERE ip = ?", (ip,))
            return cur.rowcount > 0

    def purge_stale_indicators(self, max_age_days: int,
                                whitelist_map: Optional["WhitelistMatcher"] = None) -> int:
        """Delete indicators whose last_seen is older than max_age_days.

        Never purged: manually-curated entries (any indicator with a 'manual'
        source), and operator-whitelisted IPs — exact and feed-scoped
        whitelist entries, matched by value (whitelist is operator intent,
        not feed state). NOTE: CIDR/wildcard whitelist entries are not
        expanded here, so an indicator merely *covered* by a whitelisted CIDR
        can still be purged; serve-time filtering still excludes it — this
        governs only row retention. Returns rows deleted.
        """
        if max_age_days <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).isoformat()
        protected = set()
        if whitelist_map is not None:
            protected.update(self.get_whitelisted_ips())
            for ip in self.get_whitelist():
                scoped = whitelist_map.scoped_feeds(ip.ip)
                if scoped:
                    protected.add(ip.ip)
        # The protected set goes through a temp table, not an `ip IN (?,?,...)`
        # list: a whitelist past SQLite's bound-variable limit (32,766 here)
        # made this DELETE raise "too many SQL variables", and the refresh
        # that calls it failed on every run. Same set, same expiry and scoping.
        conn = self._get_connection()
        try:
            conn.execute("CREATE TEMP TABLE IF NOT EXISTS purge_protected (ip TEXT PRIMARY KEY)")
            conn.execute("DELETE FROM temp.purge_protected")
            conn.executemany("INSERT OR IGNORE INTO temp.purge_protected (ip) VALUES (?)",
                             ((ip,) for ip in protected))
            cur = conn.execute(
                "DELETE FROM indicators "
                "WHERE last_seen < ? "
                "AND id NOT IN (SELECT DISTINCT indicator_id FROM indicator_sources "
                "WHERE source_name = 'manual') "
                "AND ip NOT IN (SELECT ip FROM temp.purge_protected)",
                (cutoff,))
            deleted = cur.rowcount
            conn.commit()
            return deleted
        finally:
            conn.close()

    def source_state_count(self, source_name: str) -> int:
        """Size of a feed's membership as of its last clean fetch."""
        with self._cursor() as cur:
            return cur.execute("SELECT COUNT(*) FROM source_state WHERE source_name = ?",
                               (source_name,)).fetchone()[0]

    def purge_unsafe_indicators(self, safety, chunk: int = 5000) -> Dict[str, int]:
        """Delete stored indicators the safety filter now refuses; returns
        {reason_prefix: count}. The filter normally runs only at the write
        boundaries, which left two gaps: a filter FIX never reached rows stored
        before it (e.g. a supernet that slipped past the old is_private check),
        and an operator's new known-good entry kept being served until the rows
        aged out. The store is meant to never hold a value the filter refuses,
        so this re-establishes that invariant on every refresh. Streams the
        table and deletes in chunked transactions (FK cascade clears
        indicator_sources)."""
        doomed: List[int] = []
        reasons: Dict[str, int] = {}
        conn = self._get_connection()
        try:
            for row in conn.execute(
                    "SELECT id, ip, kind, json_extract(metadata, '$.cidr') AS cidr "
                    "FROM indicators"):
                reason = safety.stored_value_reason(
                    row["ip"], row["kind"] or "ip", row["cidr"])
                if reason:
                    doomed.append(row["id"])
                    key = reason.split(" (")[0]
                    reasons[key] = reasons.get(key, 0) + 1
        finally:
            conn.close()
        for i in range(0, len(doomed), chunk):
            batch = doomed[i:i + chunk]
            with self._cursor() as cur:
                cur.execute("DELETE FROM indicators WHERE id IN ({0})".format(
                    ",".join("?" * len(batch))), batch)
        return reasons

    def touch_feed_indicators(self, feed_name: str) -> int:
        """Refresh last_seen on the indicators a feed CURRENTLY lists, for a
        304 (content unchanged) fetch.

        This used to touch every indicator ATTRIBUTED to the feed, but
        indicator_sources is add-only — it never forgets an IP the feed has
        since dropped. So one 304 inside the retention window kept every IP the
        feed ever listed alive indefinitely, and kept that feed's stale vote on
        it; "0 indicators past the window" was a symptom, not evidence retention
        worked (found in review 2026-09-22). source_state is the feed's true
        membership as of its last clean fetch (synced for every feed, including
        churn_log_exclude ones), and a 304 means that membership is unchanged,
        so it is exactly the set to keep current.

        Fallback: a feed never seeded (never cleanly fetched since the
        transition log shipped) keeps the old attribution-based touch —
        refreshing nothing would age out everything it still serves. Keyed on
        source_seeded, not "has state rows": a feed whose list emptied has no
        rows, and the fallback would have revived everything it ever listed."""
        now = _utcnow_iso()
        with self._cursor() as cur:
            seeded = cur.execute(
                "SELECT 1 FROM source_seeded WHERE source_name = ?",
                (feed_name,)).fetchone()
            if seeded:
                cur.execute(
                    "UPDATE indicators SET last_seen = ? WHERE ip IN "
                    "(SELECT ip FROM source_state WHERE source_name = ?)",
                    (now, feed_name),
                )
            else:
                cur.execute(
                    "UPDATE indicators SET last_seen = ? "
                    "WHERE id IN (SELECT indicator_id FROM indicator_sources "
                    "WHERE source_name = ?)",
                    (now, feed_name),
                )
            return cur.rowcount

    # ==================== WHITELIST OPERATIONS ====================

    def add_to_whitelist(self, ip: str, reason: str, added_by: str,
                         expires_at: datetime = None, feed_name: str = ALL_FEEDS,
                         reason_code: str = REASON_OTHER) -> bool:
        """Add (or update) a whitelist entry."""
        now = _utcnow_iso()
        if expires_at is not None:
            exp_utc = (expires_at.astimezone(timezone.utc) if expires_at.tzinfo
                       else expires_at.replace(tzinfo=timezone.utc))
            expires = exp_utc.isoformat()
        else:
            expires = None
        feed_name = feed_name or ALL_FEEDS
        with self._cursor() as cur:
            cur.execute("""
                INSERT INTO whitelist (ip, feed_name, reason, added_by, added_at, expires_at, reason_code)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip, feed_name) DO UPDATE SET
                    reason = excluded.reason,
                    added_at = excluded.added_at,
                    expires_at = excluded.expires_at,
                    reason_code = excluded.reason_code
            """, (ip, feed_name, reason, added_by, now, expires, reason_code))
            return True

    def get_whitelisted_ips(self) -> Set[str]:
        """Set of IPs whitelisted from ALL feeds (globally), non-expired."""
        now = _utcnow_iso()
        with self._cursor() as cur:
            cur.execute(
                "SELECT ip FROM whitelist WHERE feed_name = ? AND (expires_at IS NULL OR expires_at > ?)",
                (ALL_FEEDS, now),
            )
            return {row['ip'] for row in cur.fetchall()}

    def set_ownership_guard_config(self, config: Optional[dict]) -> None:
        self._guard_config = config
        self._quick_filter = None

    def get_ownership_guard(self):
        from threatfeedme.ownership_guard import OwnershipGuard
        return OwnershipGuard.from_config(self._guard_config, db=self)

    def get_whitelist_map(self) -> WhitelistMatcher:
        """Map of ip -> set of whitelisted feed names (may include ALL_FEEDS)."""
        now = _utcnow_iso()
        mapping = WhitelistMatcher()
        with self._cursor() as cur:
            cur.execute(
                "SELECT ip, feed_name FROM whitelist WHERE expires_at IS NULL OR expires_at > ?",
                (now,),
            )
            for row in cur.fetchall():
                mapping.setdefault(row['ip'], set()).add(row['feed_name'])
        mapping.add_cidr_rules_from_keys()
        # Thread the never-block veto and ownership guard onto the same map so
        # every surface that already applies this matcher at emission enforces
        # both — the gate lives in row_included, so no caller can forget them.
        mapping.never_block = self.get_never_block_matcher()
        mapping.ownership_guard = self.get_ownership_guard()
        mapping.disabled_feeds = self.disabled_feed_names()
        return mapping

    # ==================== NEVER-BLOCK (operator hard exclusion) ====================

    def get_never_block_matcher(self) -> NeverBlockMatcher:
        """The never-block list as a matcher, loaded from its own table."""
        with self._cursor() as cur:
            cur.execute("SELECT value FROM never_block")
            return NeverBlockMatcher(row['value'] for row in cur.fetchall())

    def add_never_block(self, value: str, kind: str, reason: str = "",
                        added_by: str = "dashboard") -> bool:
        """Add (or update) a never-block entry keyed on its stored value."""
        now = _utcnow_iso()
        with self._cursor() as cur:
            cur.execute("""
                INSERT INTO never_block (value, kind, reason, added_by, added_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(value) DO UPDATE SET
                    kind = excluded.kind,
                    reason = excluded.reason,
                    added_by = excluded.added_by,
                    added_at = excluded.added_at
            """, (value, kind, reason, added_by, now))
            return True

    def remove_never_block(self, value: str) -> bool:
        with self._cursor() as cur:
            cur.execute("DELETE FROM never_block WHERE value = ?", (value,))
            return cur.rowcount > 0

    def get_never_block(self) -> List[NeverBlockEntry]:
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM never_block ORDER BY added_at DESC")
            return [NeverBlockEntry(
                value=row['value'], kind=row['kind'], reason=row['reason'],
                added_by=row['added_by'], added_at=row['added_at'],
            ) for row in cur.fetchall()]

    # ---- Application lists (issue #26). Deliberately no coupling to the
    # indicator/vote/telemetry side: these methods only touch application_*
    # tables, and nothing outside applications.py and its router calls them.

    def add_application_list(self, name: str, source_url: str, fmt: str = "list",
                             filter_expr: str = "", update_interval: int = 21600,
                             min_v4_prefix: int = 8, min_v6_prefix: int = 20,
                             change_threshold_pct: float = 50.0) -> None:
        with self._cursor() as cur:
            cur.execute(
                "INSERT INTO application_lists (name, source_url, format, filter_expr,"
                " enabled, update_interval, min_v4_prefix, min_v6_prefix,"
                                " change_threshold_pct, created_at) VALUES (?,?,?,?,1,?,?,?,?,?)",
                (name, source_url, fmt, filter_expr, int(update_interval),
                 int(min_v4_prefix), int(min_v6_prefix),
                 float(change_threshold_pct), _utcnow_iso()))

    def update_application_list(self, name: str, fields: Dict) -> bool:
        """Partial update of the operator-settable columns only."""
        allowed = {"source_url", "format", "filter_expr", "enabled",
                   "update_interval", "min_v4_prefix", "min_v6_prefix",
                   "change_threshold_pct"}
        cols = {k: v for k, v in fields.items() if k in allowed}
        if not cols:
            return False
        sets = ", ".join(f"{k} = ?" for k in cols)  # keys are from `allowed`, not input
        with self._cursor() as cur:
            cur.execute(
                f"UPDATE application_lists SET {sets} WHERE name = ?",
                (*cols.values(), name))
            return cur.rowcount > 0

    def delete_application_list(self, name: str) -> bool:
        with self._cursor() as cur:
            cur.execute("DELETE FROM application_lists WHERE name = ?", (name,))
            affected = cur.rowcount
            cur.execute("DELETE FROM application_list_entries WHERE list_name = ?", (name,))
            cur.execute("DELETE FROM application_list_history WHERE list_name = ?", (name,))
            cur.execute("DELETE FROM application_list_pending WHERE list_name = ?", (name,))
            return affected > 0

    def get_application_list(self, name: str) -> Optional[Dict]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM application_lists WHERE name = ?", (name,))
            row = cur.fetchone()
            return dict(row) if row else None

    def get_application_lists(self, enabled_only: bool = False) -> List[Dict]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM application_lists"
                        + (" WHERE enabled = 1" if enabled_only else "")
                        + " ORDER BY name")
            return [dict(r) for r in cur.fetchall()]

    def set_application_list_state(self, name: str, status: str,
                                   etag: Optional[str] = None) -> None:
        with self._cursor() as cur:
            if etag is not None:
                cur.execute(
                    "UPDATE application_lists SET last_status=?, last_refresh_at=?,"
                    " http_etag=? WHERE name=?",
                    (status, _utcnow_iso(), etag, name))
            else:
                cur.execute(
                    "UPDATE application_lists SET last_status=?, last_refresh_at=?"
                    " WHERE name=?", (status, _utcnow_iso(), name))

    def reset_application_list_fetch(self, name: str) -> None:
        """Drop the vendor validator and any held refresh after an operator edit.

        A settings change (source, format, filter, or prefix floors) means the
        previously served entries and a pending blob were produced under the
        old rules; keeping the ETag lets a 304 hide them, and the pending row
        could still be approved from the old source. NULLing last_refresh_at
        makes the scheduler treat the list as due on its next tick.
        """
        with self._cursor() as cur:
            cur.execute(
                "UPDATE application_lists SET http_etag = NULL, last_refresh_at = NULL"
                " WHERE name = ?", (name,))
            cur.execute(
                "DELETE FROM application_list_pending WHERE list_name = ?", (name,))

    def get_entries(self, name: str) -> List[str]:
        with self._cursor() as cur:
            cur.execute("SELECT entry FROM application_list_entries WHERE list_name = ?"
                        " ORDER BY entry", (name,))
            return [r["entry"] for r in cur.fetchall()]

    def replace_entries(self, name: str, entries: List[str], added: int, removed: int,
                        added_sample: List[str], removed_sample: List[str]) -> None:
        """Swap the served set and record the diff, atomically. A half-swapped
        set would serve a mix of two vendor versions, so the entries write,
        the counter, the version bump and the history row share one txn."""
        with self._cursor() as cur:
            self._replace_entries_tx(cur, name, entries, added, removed,
                                     added_sample, removed_sample)

    def _replace_entries_tx(self, cur, name: str, entries: List[str],
                            added: int, removed: int,
                            added_sample: List[str],
                            removed_sample: List[str]) -> None:
        """replace_entries' body, inside a transaction the caller holds.
        Split out so approve_pending can fold the swap, the status update and
        the pending delete into one transaction: otherwise a pending row
        written between them could be dropped unseen."""
        cur.execute("DELETE FROM application_list_entries WHERE list_name = ?", (name,))
        cur.executemany(
            "INSERT OR IGNORE INTO application_list_entries (list_name, entry)"
            " VALUES (?,?)", [(name, e) for e in entries])
        cur.execute(
            "UPDATE application_lists SET entry_count=?, entry_version=entry_version+1"
            " WHERE name=?", (len(entries), name))
        cur.execute(
            "INSERT INTO application_list_history (list_name, refreshed_at, added,"
            " removed, count_after, added_sample, removed_sample)"
            " VALUES (?,?,?,?,?,?,?)",
            (name, _utcnow_iso(), added, removed, len(entries),
             json.dumps(added_sample), json.dumps(removed_sample)))

    def application_lists_changed_at(self) -> Dict[str, str]:
        """list name -> when its served content last changed. History gets a
        row per real swap and the prune always keeps each list's newest."""
        with self._cursor() as cur:
            cur.execute("SELECT list_name, MAX(refreshed_at) AS at"
                        " FROM application_list_history GROUP BY list_name")
            return {r["list_name"]: r["at"] for r in cur.fetchall()}

    def get_history(self, name: str, limit: int = 50) -> List[Dict]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM application_list_history WHERE list_name = ?"
                        " ORDER BY refreshed_at DESC, id DESC LIMIT ?", (name, limit))
            rows = []
            for r in cur.fetchall():
                d = dict(r)
                d["added_sample"] = json.loads(d["added_sample"])
                d["removed_sample"] = json.loads(d["removed_sample"])
                rows.append(d)
            return rows

    def prune_application_history(self, days: int, keep_rows: int) -> int:
        """Drop history older than `days`, but never the newest `keep_rows`
        per list (audit stays useful on a vendor that never changes)."""
        cutoff = _utcnow_iso_days_ago(days)
        with self._cursor() as cur:
            cur.execute(
                "DELETE FROM application_list_history WHERE refreshed_at < ?"
                " AND id NOT IN (SELECT id FROM ("
                "   SELECT id, ROW_NUMBER() OVER (PARTITION BY list_name"
                "     ORDER BY refreshed_at DESC, id DESC) rn FROM application_list_history"
                " ) WHERE rn <= ?)", (cutoff, keep_rows))
            return cur.rowcount

    def add_pending(self, name: str, entries: List[str], added_sample: List[Dict],
                    removed_sample: List[Dict], reason: str,
                    added_count: Optional[int] = None,
                    removed_count: Optional[int] = None) -> None:
        # The counts are the diff's true size; the samples are capped for
        # display. Defaulting to the sample length would record the cap
        # (500) as the count on any larger diff, and approve_pending writes
        # these numbers into the permanent history.
        with self._cursor() as cur:
            cur.execute(
                "INSERT OR REPLACE INTO application_list_pending"
                " (list_name, received_at, reason, added, removed,"
                "  added_sample, removed_sample, entries) VALUES (?,?,?,?,?,?,?,?)",
                (name, _utcnow_iso(), reason,
                 len(added_sample) if added_count is None else added_count,
                 len(removed_sample) if removed_count is None else removed_count,
                 json.dumps(added_sample), json.dumps(removed_sample),
                 json.dumps(entries)))

    def get_pending(self, name: str) -> Optional[Dict]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM application_list_pending WHERE list_name = ?", (name,))
            row = cur.fetchone()
            if not row:
                return None
            d = dict(row)
            d["entries"] = json.loads(d["entries"])
            d["added_sample"] = json.loads(d["added_sample"])
            d["removed_sample"] = json.loads(d["removed_sample"])
            return d

    def approve_pending(self, name: str) -> Optional[Dict]:
        """Serve the held version. The approved swap records history like a
        normal refresh so the 30-day diff stays complete. BEGIN IMMEDIATE holds
        the write lock from the initial SELECT so a pending row written
        meanwhile is never overwritten and deleted unseen."""
        conn = self._get_connection()
        conn.isolation_level = None
        try:
            cur = conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                cur.execute("SELECT * FROM application_list_pending WHERE list_name = ?", (name,))
                row = cur.fetchone()
                if not row:
                    cur.execute("ROLLBACK")
                    return None
                pending = dict(row)
                pending["entries"] = json.loads(pending["entries"])
                pending["added_sample"] = json.loads(pending["added_sample"])
                pending["removed_sample"] = json.loads(pending["removed_sample"])
                self._replace_entries_tx(cur, name, pending["entries"], pending["added"],
                                         pending["removed"],
                                         [s["e"] for s in pending["added_sample"]],
                                         [s["e"] for s in pending["removed_sample"]])
                cur.execute("UPDATE application_lists SET last_status='approved held refresh'"
                            " WHERE name=?", (name,))
                cur.execute("DELETE FROM application_list_pending WHERE list_name = ?", (name,))
                cur.execute("COMMIT")
            except BaseException:
                cur.execute("ROLLBACK")
                raise
        finally:
            conn.close()
        return pending

    def reject_pending(self, name: str) -> bool:
        """Discard the held version and stop re-holding on every poll: the
        baseline stays the last approved set and the next refresh diffs
        against it again."""
        with self._cursor() as cur:
            cur.execute("DELETE FROM application_list_pending WHERE list_name = ?", (name,))
            return cur.rowcount > 0

    def touch_serve_stamp(self) -> None:
        """Bump the serve stamp so cached feed bodies (and their ETags) rebuild
        on the next request. Used after a never-block change, which affects
        what is served but not what is scored."""
        with self._cursor() as cur:
            cur.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('serve_stamp', ?)",
                        (_utcnow_iso(),))

    def get_whitelist(self) -> List[WhitelistEntry]:
        """Get all active whitelist entries"""
        now = _utcnow_iso()
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM whitelist WHERE expires_at IS NULL OR expires_at > ? ORDER BY added_at DESC",
                (now,),
            )
            results = []
            for row in cur.fetchall():
                results.append(WhitelistEntry(
                    ip=row['ip'],
                    reason=row['reason'],
                    added_by=row['added_by'],
                    added_at=row['added_at'],
                    expires_at=row['expires_at'],
                    feed_name=row['feed_name'],
                    reason_code=row['reason_code'] if 'reason_code' in row.keys() else REASON_OTHER,
                ))
            return results

    def remove_from_whitelist(self, ip: str, feed_name: str = None) -> bool:
        """Remove whitelist entries for an IP.

        feed_name=None removes every scope for the IP; otherwise only the given
        scope (use ALL_FEEDS to remove just the global entry).
        """
        with self._cursor() as cur:
            if feed_name is None:
                cur.execute("DELETE FROM whitelist WHERE ip = ?", (ip,))
            else:
                cur.execute(
                    "DELETE FROM whitelist WHERE ip = ? AND feed_name = ?", (ip, feed_name)
                )
            return cur.rowcount > 0

    # ==================== FEED FALSE-POSITIVE FEEDBACK ====================

    def record_false_positive(self, ip: str, feeds: List[str]) -> None:
        """Attribute a false-positive report of `ip` to each of `feeds`."""
        if not feeds:
            return
        now = _utcnow_iso()
        with self._cursor() as cur:
            cur.executemany(
                "INSERT INTO feed_feedback (feed_name, ip, reason_code, created_at) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT(feed_name, ip) DO UPDATE SET created_at = excluded.created_at",
                [(feed, ip, REASON_FALSE_POSITIVE, now) for feed in feeds],
            )

    def clear_feedback(self, ip: str, feed_name: str = None) -> None:
        """Remove false-positive attributions for an IP.

        feed_name=None clears every feed's attribution for the IP; pass a feed
        name to clear only that one.
        """
        with self._cursor() as cur:
            if feed_name and feed_name != ALL_FEEDS:
                cur.execute(
                    "DELETE FROM feed_feedback WHERE ip = ? AND feed_name = ?", (ip, feed_name)
                )
            else:
                cur.execute("DELETE FROM feed_feedback WHERE ip = ?", (ip,))

    def get_feed_false_positives(self, feed_name: str) -> List[Dict[str, Any]]:
        """False positives attributed to one feed, newest first.

        `whitelisted` reports whether the IP still has a whitelist entry: a
        False here means the attribution is orphaned (the whitelist entry that
        justified it is gone) and the penalty should not still apply.
        """
        with self._cursor() as cur:
            cur.execute(
                "SELECT f.ip, f.created_at, "
                "       EXISTS(SELECT 1 FROM whitelist w WHERE w.ip = f.ip) AS whitelisted "
                "FROM feed_feedback f "
                "WHERE f.feed_name = ? AND f.reason_code = ? "
                "ORDER BY f.created_at DESC",
                (feed_name, REASON_FALSE_POSITIVE),
            )
            return [
                {"ip": r["ip"], "created_at": r["created_at"],
                 "whitelisted": bool(r["whitelisted"])}
                for r in cur.fetchall()
            ]

    def clear_feed_feedback(self, feed_name: str) -> int:
        """Drop every false-positive attribution against one feed, restoring
        its reputation. Returns the number of attributions removed."""
        with self._cursor() as cur:
            cur.execute("DELETE FROM feed_feedback WHERE feed_name = ?", (feed_name,))
            return cur.rowcount

    def purge_orphaned_feedback(self) -> int:
        """Delete false-positive attributions whose whitelist entry no longer
        exists, and return how many were removed.

        The FP penalty is meant to last exactly as long as the whitelist entry
        that justified it ("self-heals when the entry is removed"). Rows can
        outlive their entry — notably from the pre-fix bug where removing a
        tier-scoped entry cleared feedback by the literal 'tier:...' scope and
        matched nothing. Runs at startup so existing databases self-heal
        without operator action.
        """
        with self._cursor() as cur:
            cur.execute(
                "DELETE FROM feed_feedback "
                "WHERE NOT EXISTS (SELECT 1 FROM whitelist w WHERE w.ip = feed_feedback.ip)"
            )
            return cur.rowcount

    def get_feed_fp_counts(self) -> Dict[str, int]:
        """Distinct false-positive IP count per feed."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT feed_name, COUNT(DISTINCT ip) AS n FROM feed_feedback WHERE reason_code = ? GROUP BY feed_name",
                (REASON_FALSE_POSITIVE,),
            )
            return {row['feed_name']: row['n'] for row in cur.fetchall()}

    def get_feed_report_counts(self) -> Dict[str, int]:
        """Distinct indicators reported per feed (denominator for FP rate)."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT source_name, COUNT(DISTINCT indicator_id) AS n FROM indicator_sources GROUP BY source_name"
            )
            return {row['source_name']: row['n'] for row in cur.fetchall()}

    # ==================== FEED TELEMETRY ====================
    # Which feeds are actually earning their keep. All of this is derived from
    # data already on disk — indicator_sources carries a per-(indicator, feed)
    # `reported_at` that is written INSERT OR IGNORE, so it preserves the first
    # time that feed reported that IP. No history table, no cold start.

    def get_feed_exclusive_counts(self) -> Dict[str, int]:
        """Indicators only this feed reports. A feed with a high exclusive
        count is pulling weight no other feed covers; near-zero means it is
        contributing nothing you don't already have."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT s.source_name, COUNT(*) AS n FROM indicator_sources s "
                "JOIN (SELECT indicator_id FROM indicator_sources "
                "      GROUP BY indicator_id HAVING COUNT(*) = 1) solo "
                "  ON solo.indicator_id = s.indicator_id "
                "GROUP BY s.source_name"
            )
            return {r['source_name']: r['n'] for r in cur.fetchall()}

    def get_feed_first_report_counts(self, since: Optional[str] = None) -> Dict[str, int]:
        """How often each feed was the FIRST to report an indicator — i.e. who
        gives you early warning versus who confirms what you already knew.

        `since` (ISO timestamp) restricts to indicators first seen in a window.
        Use it: a feed added last week cannot have been first for anything
        older, so an all-time count unfairly favours long-installed feeds.
        """
        params: List[Any] = []
        window = ""
        if since:
            window = "WHERE t >= ?"
            params.append(since)
        with self._cursor() as cur:
            cur.execute(
                "WITH firsts AS ("
                "  SELECT indicator_id, MIN(reported_at) AS t "
                "  FROM indicator_sources GROUP BY indicator_id"
                f") SELECT s.source_name, COUNT(*) AS n "
                "FROM indicator_sources s "
                f"JOIN (SELECT * FROM firsts {window}) f "
                "  ON s.indicator_id = f.indicator_id AND s.reported_at = f.t "
                "GROUP BY s.source_name",
                params,
            )
            return {r['source_name']: r['n'] for r in cur.fetchall()}

    def get_feed_new_counts(self, since: str) -> Dict[str, int]:
        """Indicators each feed reported for the first time since `since` —
        the feed's churn / freshness. A feed whose new count is flat at zero
        for days is serving a stale list (or silently 304ing forever)."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT source_name, COUNT(*) AS n FROM indicator_sources "
                "WHERE reported_at >= ? GROUP BY source_name",
                (since,),
            )
            return {r['source_name']: r['n'] for r in cur.fetchall()}

    def get_new_indicator_counts(self, since: str) -> Dict[str, int]:
        """{kind: n} of indicators NEW TO THE CORPUS since `since`. Distinct
        by construction; summing get_feed_new_counts instead counted an ip
        once per feed that newly reported it."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT COALESCE(kind, 'ip') AS k, COUNT(*) AS n FROM indicators "
                "WHERE first_seen >= ? GROUP BY k", (since,))
            return {r['k']: r['n'] for r in cur.fetchall()}

    def get_tier_kind_counts(self) -> Dict:
        """{(kind, tier): count} in one SQL aggregation. The dashboard's
        matrix-count fast path: counting 600k+ rows in C instead of walking
        them through Python whitelist checks (which took ~10s per page view
        on prod once the domain corpus landed)."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT COALESCE(kind, 'ip') AS k, tier, COUNT(*) AS n "
                "FROM indicators GROUP BY k, tier"
            )
            return {(r['k'], r['tier']): r['n'] for r in cur.fetchall()}

    def get_feed_overlap(self) -> List[Dict[str, Any]]:
        """Pairwise overlap: how many indicators each pair of feeds both
        report. Two feeds overlapping near-totally are not two independent
        votes — several public feeds aggregate each other (Emerging Threats
        bundles Spamhaus/DShield, BBcan177 aggregates other lists), so this
        is how you tell real corroboration from an echo."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT a.source_name AS x, b.source_name AS y, COUNT(*) AS n "
                "FROM indicator_sources a "
                "JOIN indicator_sources b "
                "  ON a.indicator_id = b.indicator_id AND a.source_name < b.source_name "
                "GROUP BY a.source_name, b.source_name"
            )
            return [{"a": r['x'], "b": r['y'], "n": r['n']} for r in cur.fetchall()]

    def get_listing_overlap(self, current: bool = True, exclude=()):
        """(sizes, pairs) for the scorer: indicators per feed, and per pair of
        feeds, over what feeds list now plus the vote grace (or all history
        when `current` is false). Feeds in `exclude` are left out. Rows are
        counted by feed combination, of which there are a few hundred."""
        combos: Counter = Counter()
        where = f" WHERE {CURRENT_ATTRIBUTION_SQL}" if current else ""
        with self._cursor() as cur:
            cur.execute(
                "SELECT GROUP_CONCAT(s.source_name) AS srcs FROM indicators i "
                f"JOIN indicator_sources s ON s.indicator_id = i.id{where} GROUP BY i.id")
            for row in cur:
                combos[row['srcs']] += 1
        sizes: Counter = Counter()
        pairs: Counter = Counter()
        for srcs, n in combos.items():
            names = sorted(set(srcs.split(",")) - set(exclude))
            for i, a in enumerate(names):
                sizes[a] += n
                for b in names[i + 1:]:
                    pairs[a, b] += n
        return dict(sizes), dict(pairs)

    def disabled_feed_names(self) -> set:
        with self._cursor() as cur:
            return {r['name'] for r in cur.execute("SELECT name FROM feeds WHERE enabled = 0")}

    def disabled_only_rows(self, disabled) -> list:
        """(ip, kind, tier) of rows no feed outside `disabled` ever listed:
        what row_included leaves out for them."""
        if not disabled:
            return []
        marks = ",".join("?" * len(disabled))
        with self._cursor() as cur:
            cur.execute(
                "SELECT i.ip, i.kind, i.tier FROM indicators i WHERE i.id IN "
                f"(SELECT indicator_id FROM indicator_sources WHERE source_name IN ({marks})) "
                "AND NOT EXISTS (SELECT 1 FROM indicator_sources s WHERE s.indicator_id = i.id "
                f"AND s.source_name NOT IN ({marks}))", list(disabled) * 2)
            return [tuple(r) for r in cur.fetchall()]

    def get_source_counts(self, kind: str = None) -> Dict[str, int]:
        """How many indicators each source currently reports. Together with
        get_feed_overlap this normalizes pair counts into overlap ratios
        (|A∩B| / min(|A|,|B|)) for effective-vote scoring.

        `kind` restricts the count to attributions on indicators of one kind
        — the scorer's per-kind roster fingerprint uses this so IP-feed churn
        can't trip a DOMAIN break recompute (and vice versa)."""
        with self._cursor() as cur:
            if kind is None:
                cur.execute(
                    "SELECT source_name, COUNT(*) AS n FROM indicator_sources GROUP BY source_name"
                )
            else:
                cur.execute(
                    "SELECT s.source_name, COUNT(*) AS n FROM indicator_sources s "
                    "JOIN indicators i ON i.id = s.indicator_id "
                    "WHERE i.kind = ? GROUP BY s.source_name",
                    (kind,),
                )
            return {r['source_name']: r['n'] for r in cur.fetchall()}

    # ==================== FEED STATS ====================

    def update_feed_stats(self, feed_name: str, total_indicators: int, status: str, error_message: str = None):
        """Update or create feed statistics"""
        now = _utcnow_iso()
        with self._cursor() as cur:
            cur.execute("SELECT id FROM feed_stats WHERE feed_name = ?", (feed_name,))
            row = cur.fetchone()
            if row:
                cur.execute(
                    "UPDATE feed_stats SET total_indicators = ?, last_update = ?, status = ?, error_message = ? WHERE feed_name = ?",
                    (total_indicators, now, status, error_message, feed_name),
                )
            else:
                cur.execute(
                    "INSERT INTO feed_stats (feed_name, total_indicators, last_update, status, error_message) VALUES (?, ?, ?, ?, ?)",
                    (feed_name, total_indicators, now, status, error_message),
                )

    def get_feed_http_cache(self, feed_name: str) -> Tuple[Optional[str], Optional[str]]:
        """Stored HTTP validators (etag, last_modified) for a feed."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT etag, last_modified FROM feed_stats WHERE feed_name = ?", (feed_name,)
            )
            row = cur.fetchone()
            return (row['etag'], row['last_modified']) if row else (None, None)

    def set_feed_http_cache(self, feed_name: str, etag: Optional[str],
                            last_modified: Optional[str]) -> None:
        """Store (or clear, with Nones) a feed's HTTP validators."""
        with self._cursor() as cur:
            cur.execute(
                "UPDATE feed_stats SET etag = ?, last_modified = ? WHERE feed_name = ?",
                (etag, last_modified, feed_name),
            )

    def record_feed_content_hash(self, feed_name: str, content_hash: str) -> bool:
        """Update stored membership hash and bump last_content_change_at only on change."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT content_hash, last_content_change_at FROM feed_stats WHERE feed_name = ?",
                (feed_name,),
            )
            row = cur.fetchone()
        if row is None:
            return False
        if row["content_hash"] == content_hash and row["last_content_change_at"]:
            return False
        # A first hash is not a change: the date is when the list last
        # brought something new, which the attribution log already knows.
        changed_at = (_utcnow_iso() if row["content_hash"]
                      else self._last_new_entry_at(feed_name) or _utcnow_iso())
        with self._cursor() as cur:
            cur.execute(
                "UPDATE feed_stats SET content_hash = ?, last_content_change_at = ? WHERE feed_name = ?",
                (content_hash, changed_at, feed_name),
            )
        return True

    def _last_new_entry_at(self, feed_name: str) -> Optional[str]:
        """When this feed last listed something it had not listed before."""
        with self._cursor() as cur:
            cur.execute("SELECT MAX(reported_at) AS t FROM indicator_sources "
                        "WHERE source_name = ?", (feed_name,))
            return cur.fetchone()["t"]

    def start_content_clock(self, feed_name: str) -> None:
        """Date a feed that has only ever answered 304 since the column was
        added. Without a date it could never be flagged as frozen, and a
        list unchanged since 2021 showed as healthy (bbcan177, 2026-12-28)."""
        with self._cursor() as cur:
            cur.execute("SELECT 1 FROM feed_stats WHERE feed_name = ? "
                        "AND last_content_change_at IS NULL", (feed_name,))
            if cur.fetchone() is None:
                return
        changed_at = self._last_new_entry_at(feed_name) or _utcnow_iso()
        with self._cursor() as cur:
            cur.execute("UPDATE feed_stats SET last_content_change_at = ? "
                        "WHERE feed_name = ? AND last_content_change_at IS NULL",
                        (changed_at, feed_name))

    def get_feed_last_updates(self) -> Dict[str, str]:
        """Raw {feed_name: last_update} strings from feed_stats."""
        with self._cursor() as cur:
            cur.execute("SELECT feed_name, last_update FROM feed_stats")
            return {row['feed_name']: row['last_update'] for row in cur.fetchall()}

    def get_feed_stats(self) -> List[FeedStats]:
        """Get statistics for all feeds"""
        with self._cursor() as cur:
            cur.execute("SELECT * FROM feed_stats ORDER BY last_update DESC")
            return [FeedStats(
                feed_name=row['feed_name'],
                total_indicators=row['total_indicators'],
                last_update=row['last_update'],
                status=row['status'],
                error_message=row['error_message'],
                content_hash=row['content_hash'] if 'content_hash' in row.keys() else None,
                last_content_change_at=row['last_content_change_at'] if 'last_content_change_at' in row.keys() else None,
            ) for row in cur.fetchall()]

    # ==================== FEED SOURCE MANAGEMENT ====================

    @staticmethod
    def _row_to_feed(row) -> FeedSource:
        return FeedSource(
            name=row['name'],
            url=row['url'],
            feed_type=FeedType(row['feed_type']),
            weight=row['weight'],
            update_interval=row['update_interval'],
            requires_auth=bool(row['requires_auth']),
            auth_env=row['auth_env'],
            auth_header=row['auth_header'] or 'Authorization',
            local_file=bool(row['local_file']),
            scraper=row['scraper'],
            enabled=bool(row['enabled']),
            # Kind drives parser dispatch and which URLs serve the feed's
            # data; without reading it back every feed degraded to 'ip'.
            # Unknown stored values (a pre-validation junk row) coerce to
            # 'ip' so loading the roster can't crash.
            indicator_kind=(lambda k: k if k in ('ip', 'domain') else 'ip')(
                row['indicator_kind'] if 'indicator_kind' in row.keys() else 'ip'),
            include_ipv6=bool(row['include_ipv6']) if 'include_ipv6' in row.keys() else False,
        )

    def seed_feeds_from_config(self, config: Dict) -> int:
        """Populate the feeds table from config.yaml on first run only."""
        with self._cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM feeds")
            if cur.fetchone()[0] > 0:
                return 0
            now = _utcnow_iso()
            seeded = 0
            for feed_cfg in config.get('feeds', []):
                try:
                    feed = FeedSource(**feed_cfg)
                except Exception:
                    continue
                cur.execute(
                    "INSERT OR IGNORE INTO feeds "
                    "(name, url, feed_type, weight, update_interval, requires_auth, "
                    "auth_env, auth_header, local_file, scraper, enabled, added_by, "
                    "added_at, seed_fingerprint, indicator_kind, include_ipv6) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'seed', ?, ?, ?, ?)",
                    (feed.name, feed.url, feed.feed_type.value, feed.weight,
                     feed.update_interval, int(feed.requires_auth), feed.auth_env,
                     feed.auth_header, int(feed.local_file), feed.scraper,
                     int(feed.enabled), now, _feed_fingerprint(feed),
                     feed.indicator_kind or 'ip', int(feed.include_ipv6)),
                )
                seeded += 1
            return seeded

    @staticmethod
    def _reset_feed_url_state(cur, feed_name: str) -> None:
        """Clear HTTP validators, membership baseline, and shrink-guard state
        when a feed's URL changes so the new source isn't diffed against the
        old list."""
        cur.execute(
            "UPDATE feed_stats SET etag = NULL, last_modified = NULL, "
            "content_hash = NULL, last_content_change_at = NULL WHERE feed_name = ?",
            (feed_name,),
        )
        cur.execute("DELETE FROM source_state WHERE source_name = ?", (feed_name,))
        cur.execute("DELETE FROM source_seeded WHERE source_name = ?", (feed_name,))
        cur.execute("DELETE FROM source_left WHERE source_name = ?", (feed_name,))
        cur.execute("DELETE FROM source_cidrs WHERE source_name = ?", (feed_name,))
        cur.execute(
            "DELETE FROM settings WHERE key IN (?, ?)",
            (SHRINK_STREAK_KEY.format(feed_name), SHRINK_ACCEPTED_KEY.format(feed_name)),
        )

    def sync_default_feeds(self, config: Dict) -> Dict[str, List[str]]:
        """Merge the shipped default feeds into an existing database on app
        update, without touching user data or customizations.

        Runs on every startup. For each feed in config:
          - tombstoned (operator deleted it)     -> skipped, stays deleted
          - missing from the DB                  -> added (a new default)
          - present with seed provenance and
            shipped PLUMBING changed (url,
            scraper, auth, type)                 -> plumbing updated in place;
                                                    enabled/weight
                                                    (preferences) untouched
          - present with seed provenance and an
            update_interval / enabled still
            equal to what it was seeded with,
            where the shipped value has changed -> follows the ship
                                                    (untouched preference)
          - operator-overridden row (dashboard
            add nulls seed_fingerprint)          -> left exactly as-is
          - seeded before fingerprints existed
            and still on the shipped plumbing    -> gets a fingerprint, no
                                                    other change; follows
                                                    LATER shipped changes

        Indicators, whitelist entries, feedback, scores, and HTTP validators
        are never modified here — accumulated state (e.g. a multi-day rolling
        union of DShield netblocks) survives updates.
        """
        actions = {"added": [], "updated": [], "skipped_deleted": []}
        existing = {f.name: f for f in self.get_feed_sources()}
        with self._cursor() as cur:
            cur.execute("SELECT name FROM deleted_feeds")
            tombstoned = {r['name'] for r in cur.fetchall()}
            fingerprints, added_by = {}, {}
            for r in cur.execute("SELECT name, seed_fingerprint, added_by FROM feeds").fetchall():
                fingerprints[r['name']] = r['seed_fingerprint']
                added_by[r['name']] = r['added_by']
        for feed_cfg in config.get('feeds', []):
            try:
                feed = FeedSource(**feed_cfg)
            except Exception:
                continue
            if feed.name in tombstoned:
                actions["skipped_deleted"].append(feed.name)
                continue
            new_fp = _feed_fingerprint(feed)
            if feed.name not in existing:
                self.add_feed(feed, added_by='sync-defaults', seed_fingerprint=new_fp)
                actions["added"].append(feed.name)
                continue
            # Plumbing follows the ship; preferences belong to the operator
            # — unless the operator never set them.
            #
            # url/scraper/auth/type are MECHANICS — when a shipped default's
            # mechanics change it is a bug fix (an upstream endpoint died),
            # and it must reach every deployment using the feed. The old
            # whole-row fingerprint gate froze a feed the moment the operator
            # merely ENABLED it, which guaranteed opt-in feeds (OTX ships
            # disabled) could never receive their own fixes.
            #
            # enabled/weight/interval are PREFERENCES — weight is never
            # synced on an existing row; enabled and update_interval follow
            # the ship only while the operator has never changed them (below).
            #
            # A non-NULL seed_fingerprint marks the row as seed/sync/restore
            # provenance; a dashboard add/override nulls it (see add_feed),
            # which is the one way an operator can change plumbing — those
            # rows stay frozen, protecting deliberate URL overrides.
            # An interval the operator never changed follows a new shipped
            # default (2.5.6: OTX hourly -> 6 h). The fingerprint records the
            # interval the row was seeded or last synced with; if the row still
            # holds exactly that, nobody chose it, so the old default was just
            # an old default. A changed interval differs from the fingerprint
            # and stays the operator's. enabled follows the same rule (issue
            # #7): a shipped deprecation (urlhaus_hostfile, 410 Gone upstream)
            # switches the feed off on installs that never touched the switch,
            # while one the operator re-enabled or disabled stays theirs.
            # Weight is never touched.
            # Decided BEFORE the plumbing update, which rewrites the
            # fingerprint and would otherwise make an untouched value look
            # customized from then on.
            row = existing[feed.name]
            fp = fingerprints.get(feed.name)
            if fp is None and added_by.get(feed.name) == 'seed' and not _plumbing_differs(row, feed):
                # Seeded before fingerprints existed (2026-07-30), so no
                # shipped fix or switch-off ever reached it (15 feeds on one
                # install, Talos among them). Recording the shipped values
                # changes nothing now, and a switch or interval that differs
                # from them stays the operator's.
                with self._cursor() as cur:
                    cur.execute("UPDATE feeds SET seed_fingerprint = ? "
                                "WHERE name = ? AND seed_fingerprint IS NULL",
                                (new_fp, feed.name))
                continue
            seeded = _fingerprint_value(fp, 'update_interval')
            interval = (feed.update_interval
                        if seeded is not None and row.update_interval == seeded
                        else row.update_interval)
            seeded = _fingerprint_value(fp, 'enabled')
            enabled = (feed.enabled
                       if seeded is not None and row.enabled == bool(seeded)
                       else row.enabled)
            if fingerprints.get(feed.name) and _plumbing_differs(row, feed):
                with self._cursor() as cur:
                    cur.execute(
                        "UPDATE feeds SET url = ?, feed_type = ?, requires_auth = ?, "
                        "auth_env = ?, auth_header = ?, local_file = ?, scraper = ?, "
                        "indicator_kind = ?, include_ipv6 = ?, update_interval = ?, enabled = ?, "
                        "seed_fingerprint = ? WHERE name = ?",
                        (feed.url, feed.feed_type.value, int(feed.requires_auth),
                         feed.auth_env, feed.auth_header, int(feed.local_file),
                         feed.scraper, feed.indicator_kind or 'ip', int(feed.include_ipv6),
                         interval, int(enabled), new_fp, feed.name),
                    )
                    if row.url != feed.url or row.include_ipv6 != feed.include_ipv6:
                        # The same list reads differently with IPv6 on, and a
                        # saved ETag would answer 304 and hide it.
                        self._reset_feed_url_state(cur, feed.name)
                actions["updated"].append(feed.name)
            elif interval != row.update_interval or enabled != row.enabled:
                with self._cursor() as cur:
                    cur.execute("UPDATE feeds SET update_interval = ?, enabled = ?, "
                                "seed_fingerprint = ? WHERE name = ?",
                                (interval, int(enabled), new_fp, feed.name))
                actions["updated"].append(feed.name)
        return actions

    def restore_default_feeds(self, config: Dict) -> List[str]:
        """Add any config feeds that are not already configured (merge, no
        clobber). Explicit user action: restores even tombstoned defaults."""
        existing = {f.name for f in self.get_feed_sources()}
        added = []
        for feed_cfg in config.get('feeds', []):
            try:
                feed = FeedSource(**feed_cfg)
            except Exception:
                continue
            if feed.name in existing:
                continue
            self.add_feed(feed, added_by='restore-defaults',
                          seed_fingerprint=_feed_fingerprint(feed))
            added.append(feed.name)
        return added

    def get_feed_sources(self, enabled_only: bool = False) -> List[FeedSource]:
        """Return configured feed sources, optionally only enabled ones."""
        with self._cursor() as cur:
            if enabled_only:
                cur.execute("SELECT * FROM feeds WHERE enabled = 1 ORDER BY name")
            else:
                cur.execute("SELECT * FROM feeds ORDER BY name")
            return [self._row_to_feed(r) for r in cur.fetchall()]

    def get_feed_source(self, name: str) -> Optional[FeedSource]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM feeds WHERE name = ?", (name,))
            row = cur.fetchone()
            return self._row_to_feed(row) if row else None

    def local_file_feed_names(self) -> set:
        """Names of static (uploaded) feeds. A local_file feed is re-read from
        an operator-uploaded file, not fetched from a changing source, so it
        has no organic churn — its only 'transitions' are re-uploads, which are
        operator edits, not indicator recidivism. The recurrence predictor
        excludes these (features + labels) the same way it excludes
        churn_log_exclude feeds; we cannot predict churn we don't observe."""
        with self._cursor() as cur:
            cur.execute("SELECT name FROM feeds WHERE local_file = 1")
            return {r['name'] for r in cur.fetchall()}

    def add_feed(self, feed: FeedSource, added_by: str = "dashboard",
                 seed_fingerprint: Optional[str] = None) -> None:
        """Add or update a configured feed source (keyed by name).

        seed_fingerprint marks the row as an untouched default (set by
        seed/sync/restore paths); user-driven adds/edits leave it NULL, which
        excludes the row from automatic default-sync updates. Any explicit
        add also clears a deletion tombstone — the feed is wanted again.
        """
        now = _utcnow_iso()
        with self._cursor() as cur:
            cur.execute("SELECT url FROM feeds WHERE name = ?", (feed.name,))
            row = cur.fetchone()
            url_changed = row is not None and row['url'] != feed.url
            cur.execute(
                "INSERT INTO feeds "
                "(name, url, feed_type, weight, update_interval, requires_auth, "
                "auth_env, auth_header, local_file, scraper, enabled, added_by, "
                "added_at, seed_fingerprint, indicator_kind, include_ipv6) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(name) DO UPDATE SET "
                "url = excluded.url, feed_type = excluded.feed_type, weight = excluded.weight, "
                "update_interval = excluded.update_interval, "
                "requires_auth = excluded.requires_auth, auth_env = excluded.auth_env, "
                "auth_header = excluded.auth_header, local_file = excluded.local_file, "
                "scraper = excluded.scraper, enabled = excluded.enabled, "
                # Whoever wrote the row last owns it: an override must not
                # keep 'seed' and be taken for an old untouched default.
                "added_by = excluded.added_by, "
                "seed_fingerprint = excluded.seed_fingerprint, "
                "indicator_kind = excluded.indicator_kind, "
                "include_ipv6 = excluded.include_ipv6",
                (feed.name, feed.url, feed.feed_type.value, feed.weight,
                 feed.update_interval, int(feed.requires_auth), feed.auth_env,
                 feed.auth_header, int(feed.local_file), feed.scraper,
                 int(feed.enabled), added_by, now, seed_fingerprint,
                 feed.indicator_kind or 'ip', int(feed.include_ipv6)),
            )
            cur.execute("DELETE FROM deleted_feeds WHERE name = ?", (feed.name,))
            if url_changed:
                self._reset_feed_url_state(cur, feed.name)

    def remove_feed(self, name: str) -> bool:
        """Remove a configured feed and purge the data it contributed.

        Leaves a tombstone so sync_default_feeds never resurrects a default
        the operator deliberately deleted (the dashboard's restore-defaults
        button, or manually re-adding the feed, clears it)."""
        with self._cursor() as cur:
            cur.execute("DELETE FROM feeds WHERE name = ?", (name,))
            affected = cur.rowcount
            if affected:
                cur.execute(
                    "INSERT OR REPLACE INTO deleted_feeds (name, deleted_at) VALUES (?, ?)",
                    (name, _utcnow_iso()),
                )
            cur.execute("DELETE FROM indicator_sources WHERE source_name = ?", (name,))
            # Its membership baseline goes too: a feed re-added under the same
            # name must start fresh, not diff against the deleted one's list.
            cur.execute("DELETE FROM source_state WHERE source_name = ?", (name,))
            cur.execute("DELETE FROM source_seeded WHERE source_name = ?", (name,))
            cur.execute("DELETE FROM source_left WHERE source_name = ?", (name,))
            cur.execute("DELETE FROM source_cidrs WHERE source_name = ?", (name,))
            # The shrink guard's streak and accepted-collapse flag too: a feed
            # re-added under the same name must not inherit them.
            cur.execute("DELETE FROM settings WHERE key IN (?, ?)",
                        (SHRINK_STREAK_KEY.format(name), SHRINK_ACCEPTED_KEY.format(name)))
            cur.execute("DELETE FROM feed_feedback WHERE feed_name = ?", (name,))
            cur.execute(
                "UPDATE feed_stats SET etag = NULL, last_modified = NULL, "
                "content_hash = NULL, last_content_change_at = NULL WHERE feed_name = ?",
                (name,),
            )
            cur.execute(
                "DELETE FROM indicators WHERE NOT EXISTS (SELECT 1 FROM indicator_sources WHERE indicator_id = indicators.id)"
            )
            return affected > 0

    def set_feed_enabled(self, name: str, enabled: bool) -> bool:
        with self._cursor() as cur:
            cur.execute("UPDATE feeds SET enabled = ? WHERE name = ?", (int(enabled), name))
            return cur.rowcount > 0

    # ==================== SETTINGS ====================

    def ping(self) -> None:
        """Liveness check: open the DB and run a read query WITHOUT commit.

        Unlike _cursor()-based reads, this never issues a commit — in WAL
        mode a commit after a read transaction still touches the single-writer
        lock. The container healthcheck fires this every 30s; it must prove
        the DB file opens and the schema exists without contending for the
        writer lock at all."""
        conn = self._get_connection()
        try:
            conn.execute("SELECT 1 FROM settings LIMIT 1")
        finally:
            conn.close()

    def get_setting(self, key: str, default: str = None) -> Optional[str]:
        with self._cursor() as cur:
            cur.execute("SELECT value FROM settings WHERE key = ?", (key,))
            row = cur.fetchone()
            return row['value'] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._cursor() as cur:
            cur.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )

    # ==================== BACKUP ====================

    def backup_database(self, dest_dir: str, keep: int = 7) -> str:
        """Write consistent, WAL-safe snapshots of the DB and its churn log to
        dest_dir (threat_feeds-<ts>.db and threat_feeds-<ts>.churn.db). Written
        to .tmp files first and renamed atomically so a failed backup never
        leaves a truncated file that rotates out a good one."""
        os.makedirs(dest_dir, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        dest = os.path.join(dest_dir, f'threat_feeds-{ts}.db')
        pairs = ((self.db_path, dest),
                 (self.churn_path, os.path.join(dest_dir, f'threat_feeds-{ts}.churn.db')))
        tmps = []
        try:
            for path, out in pairs:
                tmp = out + ".tmp"
                tmps.append((tmp, out))
                src = sqlite3.connect(path)
                try:
                    dst = sqlite3.connect(tmp)
                    try:
                        src.backup(dst)
                    finally:
                        dst.close()
                finally:
                    src.close()
            for tmp, out in tmps:
                os.replace(tmp, out)
        except BaseException:
            for tmp, _out in tmps:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            raise

        self._prune_backups(dest_dir, keep)
        return dest

    @staticmethod
    def _prune_backups(dest_dir: str, keep: int) -> None:
        """Keep only the newest `keep` backup files (by timestamped name)."""
        if keep is None or keep <= 0:
            return
        try:
            # Sort by the timestamped NAME, not mtime: the names are
            # zero-padded UTC (threat_feeds-YYYYMMDDTHHMMSSZ.db), so lexical
            # order is chronological, and it stays correct even when several
            # backups share an mtime (fast successive writes) or a file's
            # mtime is bumped by a copy/restore — either of which made the
            # mtime sort keep the wrong files.
            names = [f for f in os.listdir(dest_dir) if f.startswith('threat_feeds-')]
        except OSError:
            return
        # Main snapshots and churn-log snapshots are pruned as separate sets,
        # so `keep` means that many backups of each, not of both combined.
        churn = sorted(f for f in names if f.endswith('.churn.db'))
        main = sorted(f for f in names if f.endswith('.db') and f not in churn)
        for stale in churn[:-keep] + main[:-keep]:
            try:
                os.remove(os.path.join(dest_dir, stale))
            except OSError:
                pass

    # ==================== UTILITY ====================

    def get_stats_summary(self) -> Dict[str, int]:
        """Get a summary of all indicators by tier"""
        with self._cursor() as cur:
            stats = {}
            for tier in ConfidenceTier:
                cur.execute("SELECT COUNT(*) FROM indicators WHERE tier = ?", (tier.value,))
                stats[f"{tier.value}_count"] = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM indicators")
            stats["total"] = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM whitelist")
            stats["whitelisted"] = cur.fetchone()[0]
            return stats

    # ==================== REMOTE FEED CATALOG (issue #9) ====================
    # The catalog rows are the same ship-shaped data as the baked defaults,
    # so they keep the SAME provenance machinery: added_by provenance +
    # seed_fingerprint gate plumbing-follows-the-ship (url/scraper/auth/type
    # are bug-fixable mechanics on sync-provenance rows), enabled/weight are
    # operator preferences and are NEVER touched here, and deleted_feeds
    # tombstones make an operator delete (or a review-queue Dismiss)
    # permanent across catalog bumps. sync_default_feeds above stays the
    # single owner of the baked-config pass; this is the remote-file pass.
    # (Deliberately a sibling function, not a refactor of the one above: the
    # two sources differ only in where the list comes from and in the
    # pending queue, and a release window has concurrent edits nearby.)

    CATALOG_ADDED_BY = "sync-catalog"
    CATALOG_PENDING_PREFIX = "catalog_pending:"

    def sync_catalog_feeds(self, feed_cfgs: List[Dict],
                           auto_add: bool = True) -> Dict[str, List[str]]:
        """Merge the remote catalog's feed list into the feeds table.

        Same semantics as sync_default_feeds (see its docstring for the
        full rules), with two catalog-specific additions:
          * new rows are provenanced ``added_by='sync-catalog'`` so the
            dashboard can badge them and an operator can tell a remote
            roster entry from a dashboard add;
          * with ``auto_add`` OFF a NEW entry lands *pending*: stored
            disabled (never fetched, never scored — the pipeline fetches
            and the scorer counts only enabled feeds) and marked with a
            ``catalog_pending:<name>`` settings key, which is what the
            dashboard's Add/Dismiss affordances act on. Dismiss = a feed
            remove, i.e. a tombstone, so it stays gone through future
            bumps. Existing rows are never flipped between pending and
            live by a sync — Add/Dismiss are operator actions only.
        An entry that needs a key (``requires_auth``) is stored disabled
        regardless of the toggle: auto-add never enables a feed that
        cannot work without a key (the OTX ships-disabled pattern).
        """
        actions = {"added": [], "pending": [], "updated": [], "skipped_deleted": []}
        existing = {f.name: f for f in self.get_feed_sources()}
        with self._cursor() as cur:
            cur.execute("SELECT name FROM deleted_feeds")
            tombstoned = {r['name'] for r in cur.fetchall()}
            fingerprints = {
                r['name']: r['seed_fingerprint']
                for r in cur.execute("SELECT name, seed_fingerprint FROM feeds").fetchall()
            }
        for feed_cfg in feed_cfgs:
            if not isinstance(feed_cfg, dict):
                continue
            try:
                feed = FeedSource(**feed_cfg)
            except Exception:
                continue
            # Defense-in-depth: a remote catalog may never register or mutate
            # a local-file feed or a non-http(s) URL.
            if feed.local_file or not (feed.url or "").lower().startswith(("http://", "https://")):
                continue
            if feed.name in tombstoned:
                actions["skipped_deleted"].append(feed.name)
                continue
            new_fp = _feed_fingerprint(feed)
            if feed.name not in existing:
                needs_key = bool(feed.requires_auth or feed.auth_env or "{auth_key}" in (feed.url or ""))
                enabled = feed.enabled
                if not auto_add:
                    enabled = False     # pending: invisible to fetch/score
                elif needs_key:
                    enabled = False     # keyless-impossible never auto-live
                self.add_feed(feed.model_copy(update={"enabled": enabled}),
                              added_by=self.CATALOG_ADDED_BY, seed_fingerprint=new_fp)
                if not auto_add:
                    self.set_setting(self.CATALOG_PENDING_PREFIX + feed.name, "1")
                    actions["pending"].append(feed.name)
                else:
                    actions["added"].append(feed.name)
                continue
            # Present already: plumbing follows the ship on sync-provenance
            # rows, preferences never move. The interval test is identical to
            # sync_default_feeds, restated so this function is self-contained.
            # enabled is deliberately NOT synced here: a shipped deprecation
            # is a reviewed release change, while a catalog file is a push to
            # a public repo, and nothing pushed should be able to flip a switch
            # that decides what the firewall blocks. A dashboard-edited row has
            # a NULL fingerprint and stays frozen, protecting URL overrides
            # through catalog plumbing updates (acceptance criterion 3).
            row = existing[feed.name]
            if row.local_file:
                continue
            seeded = _fingerprint_value(fingerprints.get(feed.name),
                                        'update_interval')
            interval = (feed.update_interval
                        if seeded is not None and row.update_interval == seeded
                        else row.update_interval)
            if fingerprints.get(feed.name) and _plumbing_differs(row, feed):
                with self._cursor() as cur:
                    cur.execute(
                        "UPDATE feeds SET url = ?, feed_type = ?, requires_auth = ?, "
                        "auth_env = ?, auth_header = ?, local_file = ?, scraper = ?, "
                        "indicator_kind = ?, include_ipv6 = ?, update_interval = ?, seed_fingerprint = ? "
                        "WHERE name = ?",
                        (feed.url, feed.feed_type.value, int(feed.requires_auth),
                         feed.auth_env, feed.auth_header, int(feed.local_file),
                         feed.scraper, feed.indicator_kind or 'ip', int(feed.include_ipv6),
                         interval, new_fp,
                         feed.name),
                    )
                    if row.url != feed.url or row.include_ipv6 != feed.include_ipv6:
                        # The same list reads differently with IPv6 on, and a
                        # saved ETag would answer 304 and hide it.
                        self._reset_feed_url_state(cur, feed.name)
                actions["updated"].append(feed.name)
            elif interval != row.update_interval:
                with self._cursor() as cur:
                    cur.execute("UPDATE feeds SET update_interval = ?, seed_fingerprint = ? "
                                "WHERE name = ?", (interval, new_fp, feed.name))
                actions["updated"].append(feed.name)
        return actions

    def catalog_pending_names(self) -> set:
        """Names sitting in the catalog review queue (auto_add OFF)."""
        with self._cursor() as cur:
            cur.execute("SELECT key FROM settings WHERE key LIKE ?",
                        (self.CATALOG_PENDING_PREFIX + "%",))
            return {r['key'][len(self.CATALOG_PENDING_PREFIX):] for r in cur.fetchall()}

    def catalog_add_pending(self, name: str) -> bool:
        """Operator clicked Add: the pending row goes live and leaves the
        queue. A keyed feed stays disabled until its key is set — Add
        accepts the entry, it does not conjure a credential."""
        feed = self.get_feed_source(name)
        if feed is None:
            return False
        self.delete_setting(self.CATALOG_PENDING_PREFIX + name)
        needs_key = bool(feed.requires_auth or feed.auth_env or "{auth_key}" in (feed.url or ""))
        if not needs_key:
            self.set_feed_enabled(name, True)
        return True

    def catalog_dismiss_pending(self, name: str) -> bool:
        """Operator clicked Dismiss: remove_feed stores the deleted_feeds
        tombstone, so the same entry cannot reappear on a future catalog
        bump — dismissed-by-review survives version changes."""
        if not self.get_feed_source(name):
            return False
        self.delete_setting(self.CATALOG_PENDING_PREFIX + name)
        return self.remove_feed(name)

    def get_feed_provenance(self) -> Dict[str, str]:
        """{feed_name: added_by} — how each row arrived ('seed',
        'sync-defaults', 'sync-catalog', 'dashboard', ...). The feed table
        badges catalog rows from this; FeedSource deliberately carries no
        provenance, so it lives here next to the column."""
        with self._cursor() as cur:
            cur.execute("SELECT name, added_by FROM feeds")
            return {r['name']: (r['added_by'] or 'unknown') for r in cur.fetchall()}

    def recently_shipped_feeds(self, days: int = 30) -> set:
        """Feeds an update or the catalog brought within ``days``. An upgrade
        adds them switched off and says nothing, so the page marks them New.
        A fresh install's own roster (all added at once) doesn't count."""
        with self._cursor() as cur:
            cur.execute("SELECT name, added_by, julianday(added_at) AS d, "
                        "julianday('now') AS now, "
                        "(SELECT MIN(julianday(added_at)) FROM feeds) AS first FROM feeds")
            return {r['name'] for r in cur.fetchall()
                    if r['added_by'] in ('sync-defaults', self.CATALOG_ADDED_BY)
                    and r['d'] is not None and r['d'] > r['first'] + 1
                    and r['now'] - r['d'] <= days}

    def delete_setting(self, key: str) -> None:
        """Remove a settings row (no-op when absent). Settings are written
        with set_setting; until now nothing needed to un-write one — the
        catalog stamps (last error) do."""
        with self._cursor() as cur:
            cur.execute("DELETE FROM settings WHERE key = ?", (key,))
