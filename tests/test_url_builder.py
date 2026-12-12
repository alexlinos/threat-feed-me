"""Server side of the dashboard's URL builder (2.7): its count probe must not
be recorded as a poll. The "last polled by" line under each list URL is the
only proof a firewall really pulls it, so a probe from the operator's own
browser showing up there would defeat it.

Offline per repo rule; routers are called directly (repo pattern). Every
module is taken at test time, never at import: other suites purge and
re-import threatfeedme, and a module object held from import time would be
a stale copy the routers no longer use (CLAUDE.md test-isolation traps)."""
import importlib
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))


class FakeRequest:
    def __init__(self, headers=None):
        self.headers = headers or {}
        self.query_params = {}


@pytest.fixture
def live(tmp_path, monkeypatch):
    """The live routers, a fresh DB behind them, and polls.record captured."""
    apps_r = importlib.import_module("threatfeedme.routers.applications")
    feeds_r = importlib.import_module("threatfeedme.routers.indicators")
    polls = importlib.import_module("threatfeedme.polls")
    Database = importlib.import_module("threatfeedme.database").Database
    d = Database(str(tmp_path / "t.db"))
    d.add_application_list("acme", "https://vendor.example/acme.txt",
                           "list", "", 3600, 8, 20, 50.0)
    d.replace_entries("acme", ["198.51.100.1"], 1, 0, [], [])
    # setitem on __dict__, never setattr: core.__getattr__ lazy-inits on a probe.
    for r in (apps_r, feeds_r):
        monkeypatch.setitem(r.core.__dict__, "db", d)
    feeds_r.feed_cache.invalidate()
    calls = []
    monkeypatch.setattr(polls, "record", lambda db, key, ua: calls.append(key))
    yield apps_r, feeds_r, calls
    feeds_r.feed_cache.invalidate()


PROBE = {"x-tfm-probe": "1"}     # Starlette headers are case-insensitive; the fake is not


def test_list_probe_is_not_a_poll(live):
    apps_r, _feeds_r, recorded = live
    apps_r.list_txt("acme", FakeRequest(PROBE), limit=1)
    assert recorded == []
    apps_r.list_txt("acme", FakeRequest(), limit=None)
    assert recorded == ["lists/acme.txt"]


def test_feed_probe_is_not_a_poll(live):
    _apps_r, feeds_r, recorded = live
    resp = feeds_r.feed_txt("high", FakeRequest(PROBE), limit=1, hosts=None, family=None)
    assert recorded == [] and resp.headers["X-Entry-Count"] == "0"
    feeds_r.feed_txt("high", FakeRequest(), limit=None, hosts=None, family=None)
    assert recorded == ["high.txt"]


def test_list_probe_returns_shape_header_only_for_probes(live):
    apps_r, _feeds_r, _recorded = live
    db = apps_r.core.db

    # CIDR-only list (like Zoom) reports hosts=0, cidrs=2, ipv4=1, ipv6=1
    db.add_application_list("cidrs", "https://vendor.example/cidrs.txt",
                            "list", "", 3600, 8, 20, 50.0)
    db.replace_entries("cidrs", ["198.51.100.0/24", "2001:db8::/48"], 1, 0, [], [])

    normal = apps_r.list_txt("cidrs", FakeRequest(), limit=None)
    assert "X-List-Shape" not in normal.headers

    probe = apps_r.list_txt("cidrs", FakeRequest(PROBE), limit=1, kind="ip", hosts=1)
    assert probe.headers["X-Entry-Count"] == "0"
    assert json.loads(probe.headers["X-List-Shape"]) == {
        "ipv4": 1, "ipv6": 1, "domains": 0, "urls": 0,
        "hosts": 0, "cidrs": 2, "wildcards": 0,
    }

    # Mixed list reports all sub-kinds across raw entries even when filtered
    db.add_application_list("mixed", "https://vendor.example/mixed.txt",
                            "list", "", 3600, 8, 20, 50.0)
    db.replace_entries("mixed", [
        "198.51.100.5",
        "203.0.113.0/24",
        "api.vendor.example",
        "*.cdn.vendor.example",
        "https://login.vendor.example/auth",
    ], 1, 0, [], [])
    for fn in (apps_r.list_txt, apps_r.list_csv, apps_r.list_json):
        r = fn("mixed", FakeRequest(PROBE), limit=1, kind="domain")
        assert json.loads(r.headers["X-List-Shape"]) == {
            "ipv4": 2, "ipv6": 0, "domains": 2, "urls": 1,
            "hosts": 1, "cidrs": 1, "wildcards": 1,
        }
