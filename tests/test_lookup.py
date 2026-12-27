"""GET /api/lookup/{value}: the answer has to agree with the served lists, and
an unlisted value must carry no field an alert rule could match on."""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from threatfeedme import feed_cache, lookup
from threatfeedme.database import Database
from threatfeedme.models import ALL_FEEDS


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "t.db"))

    def add(value, tier, score, sources=("feed_a",), cidr=None, kind="ip"):
        for s in sources:
            d.add_indicator(value, s, {"cidr": cidr} if cidr else {}, kind=kind)
        d.set_indicator_score(value, score, tier, votes=float(len(sources)))
    d.put = add
    return d


def test_exact_address(db):
    db.put("45.77.88.99", "high", 0.91, ("feed_b", "feed_a"))
    r = lookup.lookup(db, " 45.77.88.99 ")
    assert r["listed"] is True and r["tier"] == "high" and r["score"] == 0.91
    assert r["feeds"] == "feed_a,feed_b" and r["feed_count"] == 2 and r["votes"] == 2.0
    assert r["match"] == "45.77.88.99"


def test_unlisted_returns_only_two_fields(db):
    assert lookup.lookup(db, "45.77.88.98") == {"query": "45.77.88.98", "listed": False}


def test_every_value_is_a_scalar(db):
    db.put("45.77.88.99", "high", 0.9)
    assert all(isinstance(v, (str, int, float, bool))
               for v in lookup.lookup(db, "45.77.88.99").values())


@pytest.mark.parametrize("net,anchor,inside,outside", [
    ("45.77.88.0/24", "45.77.88.0", "45.77.88.200", "45.77.89.1"),
    ("45.76.0.0/14", "45.76.0.0", "45.79.255.255", "45.80.0.0"),
    ("2a0e:b107::/32", "2a0e:b107::", "2a0e:b107:1::5", "2a0e:b108::1"),
])
def test_address_inside_a_listed_range(db, net, anchor, inside, outside):
    db.put(anchor, "medium", 0.5, cidr=net)
    r = lookup.lookup(db, inside)
    assert r["listed"] and r["match"] == net and r["query"] == inside
    assert lookup.lookup(db, outside)["listed"] is False


def test_a_bare_network_address_is_not_a_range(db):
    db.put("45.77.88.0", "high", 0.9)
    assert lookup.lookup(db, "45.77.88.1")["listed"] is False


def test_strongest_of_several_matches(db):
    db.put("45.77.88.99", "low", 0.2)
    db.put("45.77.88.0", "high", 0.9, cidr="45.77.88.0/24")
    assert lookup.lookup(db, "45.77.88.99")["match"] == "45.77.88.0/24"


def test_mapped_ipv4_and_domain_forms(db):
    db.put("45.77.88.99", "high", 0.9)
    db.put("bad.example.org", "high", 0.9, kind="domain")
    assert lookup.lookup(db, "::ffff:45.77.88.99")["listed"]
    assert lookup.lookup(db, "BAD.example.org.")["listed"]
    # Exact names only, like the domain lists.
    assert lookup.lookup(db, "x.bad.example.org")["listed"] is False


def test_exclusions_apply(db):
    db.put("45.77.88.0", "high", 0.9, cidr="45.77.88.0/24")
    assert lookup.lookup(db, "45.77.88.7")["listed"]
    db.add_never_block("45.77.88.50", "ip")
    assert lookup.lookup(db, "45.77.88.7")["listed"] is False
    db.put("45.90.1.1", "high", 0.9)
    db.add_to_whitelist("45.90.1.1", "ok", "t", feed_name=ALL_FEEDS)
    assert lookup.lookup(db, "45.90.1.1") == {"query": "45.90.1.1", "listed": False}


def test_tier_scoped_whitelist_reports_the_tier_that_serves_it(db):
    db.put("45.90.1.1", "high", 0.9)
    db.add_to_whitelist("45.90.1.1", "ok", "t", feed_name="tier:high")
    assert lookup.lookup(db, "45.90.1.1")["tier"] == "medium"


def test_agrees_with_the_served_lists(db):
    for i, tier in enumerate(["high", "medium", "low"] * 5):
        db.put(f"45.90.1.{i}", tier, 0.5)
    db.add_to_whitelist("45.90.1.0/30", "ok", "t", feed_name=ALL_FEEDS)
    db.add_to_whitelist("45.90.1.6", "ok", "t", feed_name="tier:high")
    served = {t: {r[0] for r in feed_cache.iter_rows(db, t, "ip")}
              for t in ("high", "medium", "low")}
    for i in range(15):
        ip = f"45.90.1.{i}"
        want = next((t for t in ("high", "medium", "low") if ip in served[t]), None)
        assert lookup.lookup(db, ip).get("tier") == want, ip


@pytest.mark.parametrize("bad", ["", "  ", "not an ip", "45.77.88.0/24", "*.example.org",
                                 "fe80::1%eth0", "a" * 300, "' OR 1=1 --", "1.2.3"])
def test_rejects_what_is_not_one_value(bad):
    with pytest.raises(ValueError):
        lookup.normalize(bad)


@pytest.fixture
def client(db, monkeypatch):
    # The live module: other suites purge and re-import the package.
    from threatfeedme.routers import indicators as r
    monkeypatch.setitem(r.core.__dict__, "db", db)
    app = FastAPI()
    app.include_router(r.router)
    app.dependency_overrides[r.require_auth] = lambda: None
    return TestClient(app), app, r


def test_route(client, db):
    c, _, _ = client
    db.put("45.77.88.99", "high", 0.9)
    assert c.get("/api/lookup/45.77.88.99").json()["tier"] == "high"
    miss = c.get("/api/lookup/2a0e:b107::1")
    assert miss.status_code == 200 and miss.json()["listed"] is False
    bad = c.get("/api/lookup/nope!")
    assert bad.status_code == 400 and "nope" not in bad.text


def test_route_needs_the_sign_in(client):
    c, app, r = client

    def deny():
        raise HTTPException(status_code=401)
    app.dependency_overrides[r.require_auth] = deny
    assert c.get("/api/lookup/45.77.88.99").status_code == 401


def test_lookups_stay_out_of_the_access_log():
    import logging
    from threatfeedme.middleware import loggable_access

    def rec(path):
        return logging.LogRecord("uvicorn.access", 20, "", 0, "%s %s %s %s %s",
                                 ("192.0.2.1:5", "GET", path, "1.1", 200), None)
    assert not loggable_access(rec("/api/lookup/45.77.88.99"))
    assert loggable_access(rec("/feeds/high.txt"))
    assert loggable_access(logging.LogRecord("x", 20, "", 0, "plain", None, None))
