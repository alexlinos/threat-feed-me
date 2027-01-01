"""A refresh downloads feeds side by side and stores them one at a time."""
from __future__ import annotations

import threading
import time

import pytest

from threatfeedme import pipeline
from threatfeedme.database import Database
from threatfeedme.models import FeedSource, FeedType

WAIT = 10       # only ever reached by a failing test


@pytest.fixture
def db(tmp_path):
    return Database(str(tmp_path / "t.db"))


def _feeds(db, hosts):
    for i, host in enumerate(hosts):
        db.add_feed(FeedSource(name=f"f{i}", url=f"https://{host}/l.txt",
                               feed_type=FeedType.THREAT_INTEL))


def _patch(monkeypatch, download):
    # The live class: suites that re-import the package leave older copies.
    monkeypatch.setattr(pipeline.FeedIngestor, "download_feed", download)


def _run(db, **kwargs):
    limit = kwargs.pop("limit", 4)
    return pipeline.fetch_feeds(db, {"feeds_settings": {"parallel_downloads": limit}}, **kwargs)


def _text(feed):
    return f"45.13.7.{int(feed.name[1:]) + 1}\n"


def test_downloads_overlap(db, monkeypatch):
    _feeds(db, ["a.example.org", "b.example.net", "c.example.com"])
    together = threading.Barrier(3, timeout=WAIT)

    def download(self, feed):
        together.wait()         # breaks unless all three are in flight
        return _text(feed)

    _patch(monkeypatch, download)
    assert {r["status"] for r in _run(db).values()} == {"success"}


@pytest.mark.parametrize("limit", [1, 2, 3])
def test_limits_hold_overall_and_per_site(db, monkeypatch, limit):
    hosts = ["raw.githubusercontent.com", "gist.githubusercontent.com", "a.example.org",
             "b.example.net", "RAW.githubusercontent.com", "c.example.com"]
    _feeds(db, hosts)
    lock, running, peak, clashes = threading.Lock(), [], [], []

    def download(self, feed):
        site = pipeline._site(feed)
        with lock:
            if site in running:
                clashes.append(feed.name)
            running.append(site)
            peak.append(len(running))
        time.sleep(0.03)
        with lock:
            running.remove(site)
        return _text(feed)

    _patch(monkeypatch, download)
    result = _run(db, limit=limit)
    assert len(result) == len(hosts) and max(peak) == limit and not clashes


def test_a_slow_feed_does_not_hold_up_the_others(db, monkeypatch):
    _feeds(db, ["slow.example.org", "b.example.net", "c.example.com", "d.example.edu"])
    others_stored = threading.Event()
    stored = []
    real = db.update_feed_stats

    def note(feed_name, **kwargs):
        stored.append(feed_name)
        if len(stored) == 3:
            others_stored.set()
        return real(feed_name=feed_name, **kwargs)

    monkeypatch.setattr(db, "update_feed_stats", note)

    def download(self, feed):
        if feed.name == "f0":
            assert others_stored.wait(WAIT), "the rest waited for the slow feed"
        return _text(feed)

    _patch(monkeypatch, download)
    result = _run(db, limit=2)
    assert result["f0"]["status"] == "success" and stored[-1] == "f0"


def test_storing_stays_on_the_calling_thread(db, monkeypatch):
    _feeds(db, ["a.example.org", "b.example.net", "c.example.com"])
    threads = {"download": set(), "store": set()}
    real = db.add_indicators_bulk

    def store(*args, **kwargs):
        threads["store"].add(threading.current_thread())
        return real(*args, **kwargs)

    def download(self, feed):
        threads["download"].add(threading.current_thread())
        return _text(feed)

    monkeypatch.setattr(db, "add_indicators_bulk", store)
    _patch(monkeypatch, download)
    _run(db)
    here = threading.current_thread()
    assert threads["store"] == {here} and here not in threads["download"]
    # A stop must not wait for a slow feed.
    assert all(t.daemon for t in threads["download"])


def test_one_failure_stays_with_its_feed(db, monkeypatch):
    _feeds(db, ["a.example.org", "b.example.net", "c.example.com"])

    def download(self, feed):
        if feed.name == "f1":
            raise RuntimeError("503 from upstream")
        return _text(feed)

    _patch(monkeypatch, download)
    values = {}
    result = _run(db, collect_values=values)
    assert list(result) == ["f0", "f1", "f2"]       # feed order, not finish order
    assert result["f1"] == {"status": "error", "error": "503 from upstream"}
    assert result["f0"]["status"] == result["f2"]["status"] == "success"
    assert values == {"f0": {"45.13.7.1"}, "f2": {"45.13.7.3"}}
    with db._cursor() as cur:
        cur.execute("SELECT status, error_message FROM feed_stats WHERE feed_name = 'f1'")
        assert tuple(cur.fetchone()) == ("error", "503 from upstream")


def test_each_feed_keeps_its_own_validators(db, monkeypatch):
    """They sit on the ingestor between download and store, so a shared one
    would save feed A's ETag for feed B, and B would then 304 for good."""
    _feeds(db, ["a.example.org", "b.example.net", "c.example.com"])
    together = threading.Barrier(3, timeout=WAIT)

    def download(self, feed):
        self._pending_validators = (f"etag-{feed.name}", None)
        together.wait()
        return _text(feed)

    _patch(monkeypatch, download)
    _run(db)
    for name in ("f0", "f1", "f2"):
        assert db.get_feed_http_cache(name)[0] == f"etag-{name}"


def test_the_ssrf_guard_is_armed_on_download_threads(db, monkeypatch):
    # The guard this class really uses; importing it by name can return a
    # re-imported copy.
    guard = pipeline.FeedIngestor.download_feed.__globals__["_ssrf_guard"]
    _feeds(db, ["a.example.org", "b.example.net"])
    armed = []

    def fetch(self, feed, **kwargs):
        armed.append((threading.current_thread() is not here, guard.active))
        return _text(feed)

    here = threading.current_thread()
    monkeypatch.setattr(pipeline.FeedIngestor, "_fetch_url", fetch)
    _run(db)
    assert armed == [(True, True)] * 2
    assert not getattr(guard, "active", False)


@pytest.mark.parametrize("raw,limit", [
    (1, 1), (4, 4), (0, 1), (-3, 1), (99, 8), ("6", 4), (True, 4), (None, 4), (2.5, 4)])
def test_the_limit_is_bounded(raw, limit):
    assert pipeline.parallel_downloads({"feeds_settings": {"parallel_downloads": raw}}) == limit


def test_the_limit_survives_odd_configs():
    for config in (None, {}, {"feeds_settings": None}, {"feeds_settings": []}):
        assert pipeline.parallel_downloads(config) == 4


def test_uploads_and_broken_urls_have_no_site():
    class Row:
        local_file = False
        url = "https://[broken/l.txt"
    assert pipeline._site(Row()) is None
    Row.local_file, Row.url = True, "list.txt"
    assert pipeline._site(Row()) is None
