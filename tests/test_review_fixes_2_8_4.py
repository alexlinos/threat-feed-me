"""Regression tests for the 2.8.4 fixes (review of 2.7.8 to 2.8.3)."""
import json
import logging
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from threatfeedme import core, feed_cache, telemetry
from threatfeedme.database import Database
from threatfeedme.models import FeedSource, FeedType
from threatfeedme.ownership_guard import GUARD_DOC_KEY, OwnershipGuard

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "scripts"))


@pytest.fixture
def db(tmp_path):
    return Database(str(tmp_path / "t.db"))


def _feed(name, **kw):
    kw.setdefault("url", f"https://example.org/{name}.txt")
    return FeedSource(name=name, feed_type=FeedType.THREAT_INTEL, **kw)


def _value(db, ip):
    return db.query_indicators(q=ip)["rows"][0]["value"]


# ---- Microsoft 365 service area rename --------------------------------------

def test_m365_teams_rename_keeps_the_published_list_names():
    import build_catalog as bc
    import infra_watch as iw

    def data(area):
        return [{"serviceArea": area, "category": "Optimize",
                 "ips": ["198.51.100.0/24"], "urls": ["teams.example.net"]}]

    old, new = iw.normalize_m365(data("Skype")), iw.normalize_m365(data("MicrosoftTeams"))
    assert new == old
    assert "m365-skype-ips" in bc.slice_m365("m365_endpoints", sorted(new))


# ---- database path ----------------------------------------------------------

def _cli(monkeypatch, tmp_path, *argv, path="./state/mine.db"):
    from threatfeedme import main
    (tmp_path / "state").mkdir(exist_ok=True)
    (tmp_path / "data").mkdir(exist_ok=True)
    (tmp_path / "config.yaml").write_text(
        yaml.safe_dump({"database": {"path": path}, "feeds": []}), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["tfm", *argv, "--config", "config.yaml"])
    main.main()


def test_cli_and_dashboard_use_the_same_database(monkeypatch, tmp_path):
    from threatfeedme import auth
    monkeypatch.setenv("TFM_DATA_DIR", str(tmp_path / "data"))      # what the image bakes
    monkeypatch.delenv("TFM_DB_PATH", raising=False)
    (tmp_path / "state").mkdir()
    dash = Database(core.resolve_db_path({"database": {"path": str(tmp_path / "state/mine.db")}}))
    dash.set_setting(auth.AUTH_SETTING, "x")
    _cli(monkeypatch, tmp_path, "--reset-dashboard-auth")
    assert not dash.get_setting(auth.AUTH_SETTING)
    assert not (tmp_path / "data" / "threatfeedme.db").exists()


def test_cli_follows_tfm_db_path(monkeypatch, tmp_path):
    monkeypatch.setenv("TFM_DB_PATH", str(tmp_path / "elsewhere.db"))
    _cli(monkeypatch, tmp_path, "--stats")
    assert (tmp_path / "elsewhere.db").exists()
    assert not (tmp_path / "state" / "mine.db").exists()


def test_the_database_used_by_mistake_is_named_in_the_log(monkeypatch, tmp_path, caplog):
    monkeypatch.setenv("TFM_DATA_DIR", str(tmp_path))
    (tmp_path / "threatfeedme.db").write_bytes(b"x")
    with caplog.at_level(logging.WARNING):
        core._warn_shadow_db(str(tmp_path / "threatfeedme.db"))
        assert not caplog.records
        core._warn_shadow_db(str(tmp_path / "mine.db"))
    assert "TFM_DB_PATH=" in caplog.text


# ---- counts match what the URLs serve ---------------------------------------

def test_counts_leave_out_guarded_addresses(db):
    from threatfeedme.routers import system
    for ip, meta in (("45.10.0.1", {}), ("45.10.0.2", {}), ("45.100.0.2", {}),
                     ("45.20.0.0", {"cidr": "45.20.0.0/14"}),       # covers a guarded /24
                     ("45.30.7.9", {}), ("2a00:1450::5", {}), ("2a01::1", {})):
        db.add_indicator(ip, "f", meta)
        db.set_indicator_score(ip, 0.5, "high", 2.5)
    db.add_to_whitelist("45.10.0.2", "both whitelisted and guarded", "t")
    db.set_setting(GUARD_DOC_KEY, json.dumps({"schema_version": 1, "vendors": {
        "a": ["45.10.0.2/32", "45.22.1.0/24"], "b": ["45.30.0.0/16"], "c": ["2a00:1450::/32"]}}))
    wl = db.get_whitelist_map()
    fast = system._served_counts(db, wl)
    assert fast == system._served_counts_walk(db, wl)
    assert fast[0]["ip"]["high"] == feed_cache.txt_with_count(db, "high", "ip")[2] == 3


@pytest.mark.parametrize("cidr,inside,outside", [
    ("45.0.0.0/8", "45.200.1.1", "46.0.0.1"),
    ("45.32.0.0/11", "45.63.255.1", "45.64.0.1"),
    ("45.10.255.0/23", "45.10.254.9", "45.11.0.1"),
])
def test_guard_prefixes_cover_the_range(cidr, inside, outside):
    prefixes = tuple(OwnershipGuard({"v": [cidr]}).v4_text_prefixes())
    assert inside.startswith(prefixes) and not outside.startswith(prefixes)
    assert len(prefixes) <= 256


# ---- feed health -------------------------------------------------------------

def test_unchanged_upload_is_not_stale_and_the_poll_agrees_with_the_page(db, monkeypatch):
    from threatfeedme import core, telemetry      # the live modules: other suites re-import them
    from threatfeedme.routers import feeds as feeds_mod
    db.add_feed(_feed("upload", url="/x/u.txt", local_file=True))
    db.add_feed(_feed("frozen"))
    for name in ("upload", "frozen"):
        db.update_feed_stats(name, 5, "success")
    old = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
    with db._cursor() as cur:
        cur.execute("UPDATE feed_stats SET last_content_change_at = ?", (old,))
    assert dict(telemetry.feed_states(db)) == {"upload": "ok", "frozen": "stale"}

    monkeypatch.setitem(core.__dict__, "db", db)
    monkeypatch.setitem(core.__dict__, "config", {})
    monkeypatch.setitem(feeds_mod._refresh_state, "running", False)
    res = feeds_mod.refresh_status(_=True)
    assert res["health"] == {"total": 2, "healthy": 1, "failing": ["frozen"], "pending": []}
    assert res["failing"] == []         # the logo still means "a fetch failed"


def test_split_feed_health():
    states = [("a", "ok"), ("b", "stale"), ("c", "never run"), ("d", "error")]
    assert telemetry.split_feed_health(states, settled=True) == (["b", "d", "c"], [])
    assert telemetry.split_feed_health(states, settled=False) == (["b", "d"], ["c"])


# ---- one address, listed at different network sizes ----------------------------

NET = "45.90.0.0"


def _list(db, source, cidr, bulk=True):
    meta = {"cidr": cidr} if cidr else {}
    if bulk:
        db.add_indicators_bulk([(NET, meta)], source=source)
    else:
        db.add_indicator(NET, source, meta)


@pytest.mark.parametrize("bulk", [True, False])
def test_served_network_does_not_depend_on_fetch_order(db, bulk):
    _list(db, "a", f"{NET}/16", bulk)
    _list(db, "b", f"{NET}/24", bulk)
    _list(db, "c", None, bulk)
    assert _value(db, NET) == f"{NET}/16"
    before = db.serve_fingerprint()
    for source, cidr in (("b", f"{NET}/24"), ("a", f"{NET}/16"), ("c", None)):
        _list(db, source, cidr, bulk)
    assert db.serve_fingerprint() == before
    _list(db, "a", None, bulk)                       # a now lists the bare address
    assert _value(db, NET) == f"{NET}/24"
    _list(db, "b", None, bulk)
    assert _value(db, NET) == NET
    assert db.serve_fingerprint() != before


def test_network_goes_when_the_feed_listing_it_drops_it(db):
    _list(db, "a", f"{NET}/16")
    _list(db, "c", None)
    for source in ("a", "c"):
        db.update_source_sightings(source, {NET}, "2026-12-20T00:00:00+00:00")
    db.settle_cidrs()
    assert _value(db, NET) == f"{NET}/16"
    db.update_source_sightings("a", set(), datetime.now(timezone.utc).isoformat())
    db.settle_cidrs()
    assert _value(db, NET) == f"{NET}/16"            # still inside a's vote grace
    db.prune_left_memberships(0)
    assert db.settle_cidrs() == 1
    assert _value(db, NET) == NET
    assert db.settle_cidrs() == 0


def test_disabled_and_removed_feeds_have_no_say(db):
    db.add_feed(_feed("a"))
    _list(db, "a", f"{NET}/16")
    _list(db, "c", f"{NET}/24")
    db.set_feed_enabled("a", False)
    db.settle_cidrs()
    assert _value(db, NET) == f"{NET}/24"
    db.set_feed_enabled("a", True)
    db.settle_cidrs()
    assert _value(db, NET) == f"{NET}/16"
    db.remove_feed("a")
    db.settle_cidrs()
    assert _value(db, NET) == f"{NET}/24"


def test_upgrade_keeps_the_networks_already_stored(tmp_path):
    path = str(tmp_path / "t.db")
    db = Database(path)
    _list(db, "a", f"{NET}/16")
    db.update_source_sightings("a", {NET}, "2026-12-20T00:00:00+00:00")
    conn = sqlite3.connect(path)
    conn.execute("DROP TABLE source_cidrs")
    conn.commit()
    conn.close()
    db = Database(path)                              # a feed that then only answers 304
    assert db.settle_cidrs() == 0
    assert _value(db, NET) == f"{NET}/16"


def test_other_metadata_survives_a_network_change(db):
    db.add_indicator(NET, "a", {"cidr": f"{NET}/16", "country": "ZZ"})
    _list(db, "a", None)
    assert db.get_indicator(NET).metadata == {"country": "ZZ"}
