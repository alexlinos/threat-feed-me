"""Offline tests for the 4 live-observed feed-enable & stale-tab UI fixes."""

from __future__ import annotations

from pathlib import Path
import pytest

from threatfeedme.database import Database
from threatfeedme.models import FeedSource, FeedType
from threatfeedme import telemetry

_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(str(tmp_path / "live-health-test.db"))


def test_never_run_feed_is_pending_not_problem_in_header_pulse(db: Database, monkeypatch):
    from fastapi.templating import Jinja2Templates
    from starlette.requests import Request
    from threatfeedme import core, scheduler
    from threatfeedme.routers import system as sysmod

    db.add_feed(FeedSource(name="feed_ok", url="https://example.org/ok.txt", feed_type=FeedType.THREAT_INTEL, enabled=True))
    db.update_feed_stats("feed_ok", 50, "success")
    db.add_feed(FeedSource(name="tweetfeed_ips", url="https://api.tweetfeed.live/v1/blocklist/ips.txt", feed_type=FeedType.MALWARE, enabled=True))

    monkeypatch.setitem(core.__dict__, "db", db)
    monkeypatch.setitem(core.__dict__, "config", {})
    monkeypatch.setitem(scheduler._refresh_state, "running", True)
    monkeypatch.setitem(
        core.__dict__,
        "templates",
        Jinja2Templates(directory=str(_ROOT / "src" / "threatfeedme" / "templates")),
    )
    telemetry.invalidate_cache()

    req = Request({"type": "http", "method": "GET", "path": "/", "headers": []})
    resp = sysmod.dashboard(req, _=True)
    body = resp.body.decode("utf-8")
    assert "1 of 2 enabled feeds healthy" in body
    assert 'title="1 awaiting first fetch"' in body
    assert "problem: tweetfeed_ips" not in body


def test_add_and_enable_never_run_feed_kicks_off_refresh(db: Database, monkeypatch):
    from threatfeedme import core, scheduler
    from threatfeedme.routers import feeds as feeds_mod
    from threatfeedme.routers import system as sysmod

    started = []
    monkeypatch.setattr(scheduler, "start_refresh_async", lambda only=None: (started.append(only), True)[1])
    monkeypatch.setattr(feeds_mod, "start_refresh_async", lambda only=None: (started.append(only), True)[1])

    db.add_feed(FeedSource(name="pending_feed", url="https://example.org/p.txt", feed_type=FeedType.THREAT_INTEL, enabled=False))
    db.set_setting(db.CATALOG_PENDING_PREFIX + "pending_feed", "1")
    db.add_feed(FeedSource(name="optin_feed", url="https://example.org/o.txt", feed_type=FeedType.THREAT_INTEL, enabled=False))
    db.add_feed(FeedSource(name="already_fetched", url="https://example.org/a.txt", feed_type=FeedType.THREAT_INTEL, enabled=False))
    db.update_feed_stats("already_fetched", 10, "success")

    monkeypatch.setitem(core.__dict__, "db", db)
    monkeypatch.setitem(core.__dict__, "config", {})

    r1 = sysmod.catalog_pending_add("pending_feed", _=True, _csrf=True)
    assert r1 == {"success": True, "name": "pending_feed"}
    assert started == [["pending_feed"]]

    r2 = feeds_mod.toggle_feed("optin_feed", enabled=True, _=True, _csrf=True)
    assert r2 == {"success": True, "name": "optin_feed", "enabled": True}
    assert started == [["pending_feed"], ["optin_feed"]]

    # Toggling an already-fetched feed or disabling does not kick off a fetch
    r3 = feeds_mod.toggle_feed("already_fetched", enabled=True, _=True, _csrf=True)
    assert r3 == {"success": True, "name": "already_fetched", "enabled": True}
    r4 = feeds_mod.toggle_feed("optin_feed", enabled=False, _=True, _csrf=True)
    assert r4 == {"success": True, "name": "optin_feed", "enabled": False}
    assert started == [["pending_feed"], ["optin_feed"]]


def test_mid_refresh_telemetry_avoids_zero_and_no_new_contradiction(db: Database, monkeypatch):
    db.add_feed(FeedSource(name="tweetfeed_ips", url="https://api.tweetfeed.live/v1/blocklist/ips.txt", feed_type=FeedType.MALWARE, enabled=True))
    telemetry.invalidate_cache()

    # Populate stale cache with pre-fetch empty state
    monkeypatch.setattr(telemetry, "refresh_running", lambda: False)
    before = telemetry.feed_telemetry(db)
    assert before["rows"][0]["indicators"] == 0

    # Feed finishes ingesting while rescore/refresh is still running
    db.update_feed_stats("tweetfeed_ips", 1120, "success")
    monkeypatch.setattr(telemetry, "refresh_running", lambda: True)
    during = telemetry.feed_telemetry(db)
    row = during["rows"][0]
    assert row["indicators"] == 1120
    assert row["health"]["state"] == "ok"
    assert row["health"]["level"] == "good"


def test_refresh_status_returns_lightweight_health_and_ui_sync(db: Database, monkeypatch):
    from threatfeedme import core
    from threatfeedme.routers import feeds as feeds_mod

    db.add_feed(FeedSource(name="ok_feed", url="https://example.org/ok.txt", feed_type=FeedType.THREAT_INTEL, enabled=True))
    db.update_feed_stats("ok_feed", 20, "success")
    db.add_feed(FeedSource(name="bad_feed", url="https://example.org/bad.txt", feed_type=FeedType.THREAT_INTEL, enabled=True))
    db.update_feed_stats("bad_feed", 0, "error", "timeout")
    db.add_feed(FeedSource(name="new_feed", url="https://example.org/new.txt", feed_type=FeedType.THREAT_INTEL, enabled=True))

    monkeypatch.setitem(core.__dict__, "db", db)
    monkeypatch.setitem(core.__dict__, "config", {})
    monkeypatch.setitem(feeds_mod._refresh_state, "running", True)

    res = feeds_mod.refresh_status(_=True)
    assert res["health"] == {
        "total": 3,
        "healthy": 1,
        "failing": ["bad_feed"],
        "pending": ["new_feed"],
    }

    html = (_ROOT / "src" / "threatfeedme" / "templates" / "dashboard.html").read_text(encoding="utf-8")
    js = (_ROOT / "src" / "threatfeedme" / "static" / "app.js").read_text(encoding="utf-8")
    assert 'id="header-health-pill"' in html
    assert "updateHeaderHealthPill" in js
    assert "initialLastFinished" in js


def test_scorer_differs_skips_sub_0_005_recency_drift_but_writes_votes_and_tiers():
    from threatfeedme.scorer import _differs

    # 15-min recency drift (~0.0005) does not trigger a DB rewrite
    assert _differs((0.7500, "medium", 1.5, "1.2.3.4"), (0.7505, "medium", 1.5)) is False
    # Larger score move (> 0.005) triggers write
    assert _differs((0.7440, "medium", 1.5, "1.2.3.4"), (0.7505, "medium", 1.5)) is True
    # Tiny effective_votes change still writes immediately (votes_eps=1e-6)
    assert _differs((0.7500, "medium", 1.501, "1.2.3.4"), (0.7500, "medium", 1.5)) is True
    # Any tier change always writes
    assert _differs((0.7500, "high", 1.5, "1.2.3.4"), (0.7500, "medium", 1.5)) is True
