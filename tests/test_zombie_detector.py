"""Offline tests for Silent-Zombie content-hash freshness and queued refresh UI."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock
import pytest

from threatfeedme.database import Database
from threatfeedme.feed_ingestor import FeedIngestor, NOT_MODIFIED
from threatfeedme.models import FeedSource, FeedStats, FeedType
from threatfeedme import telemetry

_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(str(tmp_path / "zombie-test.db"))


def test_record_feed_content_hash_and_url_reset(db: Database):
    feed = FeedSource(name="sample_feed", url="https://example.org/a.txt", feed_type=FeedType.THREAT_INTEL)
    db.add_feed(feed)
    db.update_feed_stats("sample_feed", 10, "success")

    assert db.record_feed_content_hash("sample_feed", "hash_v1") is True
    stats = {s.feed_name: s for s in db.get_feed_stats()}["sample_feed"]
    assert stats.content_hash == "hash_v1"
    first_ts = stats.last_content_change_at
    assert first_ts is not None

    # Unchanged hash keeps the original timestamp
    old_ts = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
    with db._cursor() as cur:
        cur.execute(
            "UPDATE feed_stats SET last_content_change_at = ? WHERE feed_name = ?",
            (old_ts, "sample_feed"),
        )
    assert db.record_feed_content_hash("sample_feed", "hash_v1") is False
    stats2 = {s.feed_name: s for s in db.get_feed_stats()}["sample_feed"]
    assert stats2.last_content_change_at == old_ts

    # Changed hash advances last_content_change_at
    assert db.record_feed_content_hash("sample_feed", "hash_v2") is True
    stats3 = {s.feed_name: s for s in db.get_feed_stats()}["sample_feed"]
    assert stats3.content_hash == "hash_v2"
    assert stats3.last_content_change_at != old_ts

    # URL reset clears content_hash and last_content_change_at
    with db._cursor() as cur:
        db._reset_feed_url_state(cur, "sample_feed")
    stats4 = {s.feed_name: s for s in db.get_feed_stats()}["sample_feed"]
    assert stats4.content_hash is None
    assert stats4.last_content_change_at is None


def test_ingestor_ignores_comment_only_changes_and_preserves_on_304(db: Database):
    feed = FeedSource(name="zombie_feed", url="https://example.org/z.txt", feed_type=FeedType.THREAT_INTEL)
    db.add_feed(feed)
    ing = FeedIngestor(db, {})

    ing.fetch_feed = MagicMock(return_value=[{"ip": "203.0.113.10"}, {"ip": "203.0.113.11"}])
    ing.ingest_feed(feed)
    ts1 = {s.feed_name: s for s in db.get_feed_stats()}["zombie_feed"].last_content_change_at
    assert ts1 is not None

    # Backdate content change timestamp to 16 days ago
    old_ts = (datetime.now(timezone.utc) - timedelta(days=16)).isoformat()
    with db._cursor() as cur:
        cur.execute(
            "UPDATE feed_stats SET last_content_change_at = ? WHERE feed_name = ?",
            (old_ts, "zombie_feed"),
        )

    # Same parsed membership (e.g., only a comment header timestamp changed) -> preserves old_ts
    ing.fetch_feed = MagicMock(return_value=[{"ip": "203.0.113.11"}, {"ip": "203.0.113.10"}])
    ing.ingest_feed(feed)
    ts2 = {s.feed_name: s for s in db.get_feed_stats()}["zombie_feed"].last_content_change_at
    assert ts2 == old_ts

    # HTTP 304 Not Modified -> preserves old_ts
    ing.fetch_feed = MagicMock(return_value=NOT_MODIFIED)
    ing.ingest_feed(feed)
    ts3 = {s.feed_name: s for s in db.get_feed_stats()}["zombie_feed"].last_content_change_at
    assert ts3 == old_ts


def test_telemetry_health_flags_silent_zombie():
    now = datetime.now(timezone.utc)
    feed = FeedSource(name="bbcan_like", url="https://example.org/b.txt", update_interval=3600)

    # Fresh poll (5 min ago), but content unchanged for 15 days -> stale
    stat_zombie = FeedStats(
        feed_name="bbcan_like",
        total_indicators=100,
        last_update=now - timedelta(minutes=5),
        status="success",
        content_hash="abc",
        last_content_change_at=(now - timedelta(days=15)).isoformat(),
    )
    res_zombie = telemetry._health(feed, stat_zombie, new_count=0)
    assert res_zombie["state"] == "stale"
    assert res_zombie["level"] == "warn"
    assert "content unchanged" in res_zombie["detail"]

    # Content changed 2 days ago and new > 0 -> ok
    stat_ok = FeedStats(
        feed_name="bbcan_like",
        total_indicators=100,
        last_update=now - timedelta(minutes=5),
        status="success",
        content_hash="def",
        last_content_change_at=(now - timedelta(days=2)).isoformat(),
    )
    res_ok = telemetry._health(feed, stat_ok, new_count=3)
    assert res_ok["state"] == "ok"
    assert res_ok["level"] == "good"


def test_queued_refresh_ui_assets_present():
    css = (_ROOT / "src" / "threatfeedme" / "static" / "app.css").read_text(encoding="utf-8")
    js = (_ROOT / "src" / "threatfeedme" / "static" / "app.js").read_text(encoding="utf-8")
    assert ".mini-btn:disabled:not(.refreshing)" in css
    assert ".mini-btn.queued" in css
    assert "refreshQueue" in js
    assert "Queued" in js


def _changed_at(db, name="zombie_feed"):
    return {s.feed_name: s for s in db.get_feed_stats()}[name].last_content_change_at


@pytest.mark.parametrize("answer", ["304", "same list"])
def test_a_list_with_no_recorded_change_is_dated_from_its_newest_entry(db, answer):
    """bbcan177: unchanged since 2021, but it only ever answered 304 after the
    column was added, so it had no date and could never be flagged."""
    feed = FeedSource(name="zombie_feed", url="https://example.org/z.txt", feed_type=FeedType.THREAT_INTEL)
    db.add_feed(feed)
    ing = FeedIngestor(db, {})
    entries = [{"ip": "8.8.4.10"}, {"ip": "8.8.4.11"}]
    ing.fetch_feed = MagicMock(return_value=entries)
    ing.ingest_feed(feed)
    newest = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    with db._cursor() as cur:
        cur.execute("UPDATE indicator_sources SET reported_at = ?", (newest,))
        cur.execute("UPDATE feed_stats SET content_hash = NULL, last_content_change_at = NULL")
    ing.fetch_feed = MagicMock(return_value=NOT_MODIFIED if answer == "304" else entries)
    ing.ingest_feed(feed)
    assert _changed_at(db) == newest
    ing.fetch_feed = MagicMock(return_value=NOT_MODIFIED)
    ing.ingest_feed(feed)
    assert _changed_at(db) == newest, "later 304s leave the date alone"
