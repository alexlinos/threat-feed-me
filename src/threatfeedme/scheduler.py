"""
Background refresh scheduling and automatic database backups.

A single lock ensures only one refresh (manual or scheduled) runs at a time;
`_refresh_state` is the shared status dict the API routes report and the
scheduler updates.

All singletons are accessed lazily on first call rather than at import time,
so tests that need a different config/database can reset core and re-init
without needing subprocess isolation.
"""
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Optional, List

from threatfeedme import pipeline
from threatfeedme import core

logger = logging.getLogger(__name__)

# Default auto-refresh cadence (minutes) if none has been set.
DEFAULT_REFRESH_MINUTES = 60
REFRESH_INTERVAL_KEY = "refresh_interval_minutes"

LAST_BACKUP_KEY = "last_backup_at"


def _refresh_interval_minutes() -> int:
    try:
        return max(1, int(core.db.get_setting(REFRESH_INTERVAL_KEY, DEFAULT_REFRESH_MINUTES)))
    except (ValueError, TypeError):
        return DEFAULT_REFRESH_MINUTES


_warned_config: set = set()


def _config_mapping(section: str, value) -> dict:
    """A config mapping, or {} for an absent or null one. Any other shape
    (`backup: true`, a bare string) is a malformed config: warn once per
    section and use defaults. Raising here killed the scheduler thread
    silently, so a bad backup block stopped every scheduled refresh too."""
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    if section not in _warned_config:
        _warned_config.add(section)
        logger.warning(f"[config] '{section}' is not a mapping ({type(value).__name__}); "
                       "using defaults")
    return {}


def _backup_cfg() -> dict:
    """Backup settings with sane defaults; dir defaults next to the database."""
    database = _config_mapping('database', core.config.get('database'))
    cfg = dict(_config_mapping('database.backup', database.get('backup')))
    cfg.setdefault('dir', os.path.join(os.path.dirname(core.db_path) or '.', 'backups'))
    cfg.setdefault('keep', 7)
    cfg.setdefault('interval_hours', 24)
    cfg.setdefault('enabled', True)
    return cfg


def _run_backup() -> str:
    """Take a backup now and record the timestamp. Returns the backup path."""
    cfg = _backup_cfg()
    path = core.db.backup_database(cfg['dir'], keep=int(cfg['keep']))
    core.db.set_setting(LAST_BACKUP_KEY, datetime.now(timezone.utc).isoformat())
    return path


def _maybe_backup() -> None:
    """Run an automatic backup if enabled and the interval has elapsed."""
    cfg = _backup_cfg()
    if not cfg.get('enabled'):
        return
    last = core.db.get_setting(LAST_BACKUP_KEY)
    if last:
        try:
            elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds()
            if elapsed < float(cfg['interval_hours']) * 3600:
                return
        except (ValueError, TypeError):
            pass  # unparseable -> back up now
    try:
        path = _run_backup()
        logger.info(f"[backup] wrote {path}")
    except Exception as e:
        logger.error(f"[backup] failed: {e}")


# The remote feed catalog (issue #9) polls daily, not hourly: roster changes
# are human-ritualized (a commit to feed_catalog.yaml), and a tighter clock
# buys nothing while spending goodwill with GitHub's per-IP rate limit. The
# first scheduler tick (~60 s after start) acts as the at-startup poll; the
# stamp makes the loop wait 24 h from there. db/config are injectable so
# tests drive this without touching the core singletons.
CATALOG_LAST_POLL_KEY = "catalog_last_poll_at"
CATALOG_POLL_INTERVAL_HOURS_DEFAULT = 24


def _maybe_catalog_poll(db=None, config=None) -> None:
    from threatfeedme import catalog_sync
    db = core.db if db is None else db
    config = core.config if config is None else config
    cfg = catalog_sync.catalog_config(config)
    if not cfg.get('enabled', True):
        return
    try:
        interval_h = float(cfg.get('interval_hours', CATALOG_POLL_INTERVAL_HOURS_DEFAULT))
    except (ValueError, TypeError):
        interval_h = float(CATALOG_POLL_INTERVAL_HOURS_DEFAULT)
    last = db.get_setting(CATALOG_LAST_POLL_KEY)
    if last:
        try:
            elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds()
            if elapsed < interval_h * 3600:
                return
        except (ValueError, TypeError):
            pass  # unparseable -> poll now
    # Stamp BEFORE the fetch: a GitHub-down start must not retry every 60 s
    # tick for a day (sync_catalog already logs the one warning line and
    # keeps the last state; a genuine next-day poll follows the stamp).
    db.set_setting(CATALOG_LAST_POLL_KEY, datetime.now(timezone.utc).isoformat())
    try:
        result = catalog_sync.sync_catalog(db, config)
        if result.get("status") == "synced":
            logger.info(f"[catalog] poll applied version {result.get('catalog_version')}")
    except Exception as e:  # sync_catalog shouldn't raise; the thread must live
        logger.error(f"[catalog] poll failed: {e}")

OWNERSHIP_GUARD_LAST_POLL_KEY = "ownership_guard_last_poll_at"


def _maybe_ownership_guard_poll(db=None, config=None) -> None:
    """Daily refresh of the must-not-block IP ownership bundle (issue #18)."""
    from threatfeedme import ownership_guard
    db = core.db if db is None else db
    config = core.config if config is None else config
    cfg = ownership_guard.guard_config(config)
    if not cfg.get("enabled", True) or not cfg.get("remote_enabled", True):
        return
    try:
        interval_h = float(cfg.get("interval_hours", 24))
    except (ValueError, TypeError):
        interval_h = 24.0
    last = db.get_setting(OWNERSHIP_GUARD_LAST_POLL_KEY)
    if last:
        try:
            elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds()
            if elapsed < interval_h * 3600:
                return
        except (ValueError, TypeError):
            pass
    db.set_setting(OWNERSHIP_GUARD_LAST_POLL_KEY, datetime.now(timezone.utc).isoformat())
    try:
        ownership_guard.refresh_ownership_guard(db, config)
    except Exception as e:
        logger.warning(f"[ownership_guard] poll failed: {e}")


def _maybe_check_updates() -> None:
    """Daily release check (issue #10). Same shape as _maybe_backup: the
    persisted update_last_check stamp paces it, so the first loop tick
    (~60 s after start, on this thread) doubles as the delayed startup
    check and dashboard readiness is never on its path. Silence is the
    contract: update_checker swallows every failure itself, and the loop's
    guard logs at DEBUG — a blocked network must not even make noise."""
    from threatfeedme import update_checker
    update_checker.run_due_check(core.db, core.config)


# ==================== REFRESH STATE & SCHEDULER ====================
# A single lock ensures only one refresh (manual or scheduled) runs at a time.
_refresh_lock = threading.Lock()
_refresh_state = {"running": False, "last_finished": None, "last_result": None, "last_error": None}
_scheduler_stop = threading.Event()
# Application lists run on their own thread: the pass flag is independent of
# the feed refresh lock, so list vendors cannot hold threat-feed due checks.
_apps_pass_lock = threading.Lock()
_apps_pass_running = False


def _run_refresh_holding_lock(only: Optional[List[str]] = None) -> None:
    """Body of one refresh. The caller must already hold _refresh_lock and
    have set running=True; both are released/cleared here."""
    try:
        try:
            result = pipeline.run_refresh(core.db, core.config, only=only)
            _refresh_state["last_result"] = result
            _refresh_state["last_error"] = None
        except Exception as e:  # keep the scheduler/endpoint alive on failure
            _refresh_state["last_error"] = str(e)
            logger.error(f"Refresh failed: {e}")
        try:
            warm_dashboard_caches()     # still "running": the UI keeps its last numbers
        except Exception as e:   # a cold cache just means the next click pays for it
            logger.warning(f"Dashboard cache warm-up failed: {e}")
    finally:
        _refresh_state["last_finished"] = datetime.now(timezone.utc).isoformat()
        _refresh_state["running"] = False
        _refresh_lock.release()


def warm_dashboard_caches() -> None:
    """Rebuild the dashboard's telemetry and list counts right after a
    refresh, in this thread, so the operator's next click finds them ready
    instead of paying the rebuild (~4 s at 900k indicators on prod)."""
    from threatfeedme import telemetry
    from threatfeedme.routers.system import _served_counts_cached
    telemetry.warming.on = True        # this thread rebuilds; requests keep the old copy
    try:
        telemetry.feed_telemetry(core.db)
        _served_counts_cached(core.db, core.db.get_whitelist_map())
    finally:
        telemetry.warming.on = False


def _do_refresh(only: Optional[List[str]] = None) -> bool:
    """Run one refresh if none is in progress. Returns False if already busy."""
    if not _refresh_lock.acquire(blocking=False):
        return False
    _refresh_state["running"] = True
    _run_refresh_holding_lock(only)
    return True


def start_refresh_async(only: Optional[List[str]] = None) -> bool:
    """Start a refresh in a background thread; False if one is already running.

    The lock is acquired and running=True is set synchronously, BEFORE the
    thread spawns: the dashboard polls /api/refresh/status immediately after
    triggering, and if the flag were set inside the thread the first poll
    could see running=False and declare the refresh complete while it was
    still starting."""
    if not _refresh_lock.acquire(blocking=False):
        return False
    _refresh_state["running"] = True
    try:
        threading.Thread(target=_run_refresh_holding_lock, args=(only,), daemon=True).start()
    except BaseException:
        _refresh_state["running"] = False
        _refresh_lock.release()
        raise
    return True


def _refresh_application_lists() -> None:
    """The application-list pass, under the same SSRF policy as feeds
    (safety.allow_private_feed_urls). Its own function so a test can check
    the policy reaches refresh_due without running the loop."""
    from threatfeedme import applications as _apps
    safety_cfg = core.config.get('safety', {}) or {}
    _apps.refresh_due(core.db, allow_private=bool(
        safety_cfg.get('allow_private_feed_urls', False)))


def start_application_lists_pass() -> bool:
    """Start one application-list pass on its own thread.

    A slow vendor that dribbles bytes just under the read timeout could once
    stall every threat-feed refresh by running inline on the scheduler tick.
    Single-pass and off-thread, it can only delay other application lists.
    """
    global _apps_pass_running
    with _apps_pass_lock:
        if _apps_pass_running:
            logger.debug("Application-list pass still running; skipping this tick")
            return False
        _apps_pass_running = True

    def _pass_thread_body() -> None:
        global _apps_pass_running
        try:
            _refresh_application_lists()
        except Exception as e:
            logger.error(f"Application-list pass failed: {e}")
        finally:
            with _apps_pass_lock:
                _apps_pass_running = False

    try:
        threading.Thread(target=_pass_thread_body, daemon=True, name="app-lists").start()
    except BaseException:
        with _apps_pass_lock:
            _apps_pass_running = False
        raise
    return True


def _scheduler_loop():
    """Background loop: on each short tick, refresh only the feeds that are due
    per their individual update_interval (Emerging Threats every 12h, hourly
    feeds every hour, etc.) instead of polling everything on one global clock.

    The dashboard's global auto-refresh setting (REFRESH_INTERVAL_KEY) acts as
    the DEFAULT interval for feeds whose update_interval is 0/unset. The initial
    tick doubles as the startup delay so a fetch never blocks startup, and the
    short tick keeps shutdown prompt. The refresh lock still serializes against
    manual refreshes."""
    while not _scheduler_stop.wait(60):
        # Time-based DB backup (independent of feed cadence). Guarded like the
        # due-check below: an exception here ends this thread for good.
        try:
            _maybe_backup()
        except Exception as e:
            logger.error(f"Scheduler backup check failed: {e}")
        # Quick Block: expired entries, and pushes that failed.
        try:
            from threatfeedme import quick_block
            quick_block.tick(core.db, core.config)
        except Exception as e:
            logger.error(f"Scheduler Quick Block check failed: {e}")
        # Remote feed catalog (issue #9): config-gated, daily, and off the
        # refresh critical path — it only merges feed rows, holds no locks.
        try:
            _maybe_catalog_poll()
        except Exception as e:
            logger.error(f"Scheduler catalog check failed: {e}")
        # Must-not-block IP ownership bundle (issue #18): daily cached prefix
        # map of vendor-operated shared frontends (zero live lookups at push).
        try:
            _maybe_ownership_guard_poll()
        except Exception as e:
            logger.warning(f"Scheduler ownership guard check failed: {e}")

        # Daily release check (issue #10). The first tick doubles as the
        # delayed startup check; nothing here is on the request path, so
        # dashboard readiness never waits on it. DEBUG, not ERROR: the
        # checker already swallows every failure itself, and a blocked
        # network must produce zero noise (issue #10 acceptance).
        try:
            _maybe_check_updates()
        except Exception as e:
            logger.debug(f"[updates] check skipped: {e}")
        # Application lists (issue #26): their own cadence per list, their
        # own tables; deliberately outside the feed refresh lock because
        # they cannot touch the corpus, the votes or the served threat
        # lists. A vendor error is per-list status, never a dead tick.
        # They run on their own thread so a slow vendor can only delay
        # other application lists, never the threat feeds; a tick that finds
        # the previous pass still running skips it instead of stacking threads.
        try:
            start_application_lists_pass()
        except Exception as e:
            logger.error(f"Scheduler application-list pass failed: {e}")

        try:
            due = pipeline.due_feeds(core.db, _refresh_interval_minutes() * 60)
        except Exception as e:  # never let a bad tick kill the scheduler thread
            logger.error(f"Scheduler due-check failed: {e}")
            continue
        if not due:
            continue
        if _do_refresh(only=due):
            logger.info(f"Scheduled refresh ran for due feeds: {', '.join(due)}")
        else:
            # A manual refresh is holding the lock; log it and retry on the
            # next tick rather than skipping silently.
            logger.warning("Scheduled refresh skipped: another refresh is in progress")
