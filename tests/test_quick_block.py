"""Quick Block: addresses an operator forces onto every IP list.

The addresses are synthetic public ones: the safety filter refuses the
documentation ranges, which is one of the things tested here."""
import json
import time
from datetime import datetime, timedelta, timezone

import pytest

A, B, C = "45.45.45.7", "45.45.45.44", "46.46.0.0/20"
V6 = "2a0a:4b4b::1"


@pytest.fixture
def env(tmp_path, monkeypatch):
    """The app on its own database, sign-in off, pushes not started."""
    from threatfeedme import auth, core, feed_cache, polls, quick_block
    # These tests fetch every list; the "last polled" record is per process.
    monkeypatch.setitem(polls.__dict__, "_polls", {})
    cfg = tmp_path / "config.yaml"
    cfg.write_text(f"database:\n  path: {(tmp_path / 't.db').as_posix()}\nfeeds: []\n"
                   f"output: {{base_dir: {(tmp_path / 'out').as_posix()}}}\n"
                   "dashboard: {auth_required: false}\n")
    for var in ("DASHBOARD_USER", "DASHBOARD_PASSWORD", "UNIFI_USER", "UNIFI_PASSWORD",
                "CROWDSEC_MACHINE_ID", "CROWDSEC_MACHINE_PASSWORD"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("CONFIG_PATH", str(cfg))
    core.reset()
    core.init(str(cfg))
    auth._invalidate()
    feed_cache.invalidate()
    for name in ("_AUTH_USER", "_AUTH_PASSWORD", "_AUTH_REQUIRED"):
        if name in auth.__dict__:
            monkeypatch.setitem(auth.__dict__, name, None)
    started = []
    monkeypatch.setitem(quick_block.__dict__, "push_async",
                        lambda db, config: started.append(1) or len(started))
    from starlette.testclient import TestClient
    from threatfeedme.app import app

    class Env:
        db, config, safety = core.db, core.config, core.SAFETY
        qb = quick_block
        client = TestClient(app, headers={"X-Requested-With": "XMLHttpRequest"})
        pushes = started
    yield Env
    core.reset()
    auth._invalidate()
    feed_cache.invalidate()


def lines(env, name, query=""):
    return env.client.get(f"/feeds/{name}.txt{query}").text.split()


def block(env, text, **kw):
    return env.qb.add(env.db, env.safety, text, **kw)


def feed_row(db, value, tier="low", score=0.2, votes=1.0, cidr=None, source="f1"):
    db.add_indicator(value, source, {"cidr": cidr} if cidr else {})
    db.set_indicator_score(value, score, tier, votes)


# ---------------- reading a paste ----------------

@pytest.mark.parametrize("raw,want", [
    ("45.45.45.7", "45.45.45.7"),
    ("45.45.45[.]7", "45.45.45.7"),
    ("45(.)45(.)45(.)7", "45.45.45.7"),
    ("45.45.45.7:54321", "45.45.45.7"),
    ("45[.]45[.]45[.]7:443", "45.45.45.7"),
    ("45.45.45.9/24", "45.45.45.0/24"),
    ("45.45.45.7/32", "45.45.45.7"),
    ("2A0A:4B4B:0::1", "2a0a:4b4b::1"),
    ("[2a0a:4b4b::1]:443", "2a0a:4b4b::1"),
    ("[2a0a:4b4b::1]", "2a0a:4b4b::1"),
    ("2a0a[:]4b4b[:][:]1", "2a0a:4b4b::1"),
    ("2a0a:4b4b::/64", "2a0a:4b4b::/64"),
    ("::ffff:45.45.45.7", "45.45.45.7"),
    ('"45.45.45.7"', "45.45.45.7"),
])
def test_accepted_shapes(env, raw, want):
    r = env.qb.check(env.db, env.safety, raw)
    assert [e["value"] for e in r["ready"]] == [want] and not r["rejected"]


@pytest.mark.parametrize("raw", ["evil.example.com", "45.45.45.999", "45.45.45", "hello",
                                 "fe80::1%eth0", "45.45.45.7/99", "http://45.45.45.7/x", "[]",
                                 "1::2::3", "\u0664\u0665.1.1.1"])
def test_garbage_is_named_not_guessed_at(env, raw):
    r = env.qb.check(env.db, env.safety, raw)
    assert not r["ready"] and r["rejected"][0]["reason"] == "Not an IP address or a range"


def test_separators_duplicates_and_already_blocked(env):
    block(env, B)
    r = env.qb.check(env.db, env.safety, f"{A}, {A};45[.]45[.]45[.]7:80\n{B}\t{C}")
    assert [e["value"] for e in r["ready"]] == [A, C]
    assert r["already"] == [B] and not r["rejected"]


def test_wide_ranges(env):
    r = env.qb.check(env.db, env.safety,
                     "46.46.0.0/20 46.47.1.0/24 47.0.0.0/15 0.0.0.0/0 "
                     "2a0a:4b4b::/56 2a0a:4b4c::/47")
    assert {e["value"]: e["size"] for e in r["ready"]} == {
        "46.46.0.0/20": "4,096 IPs", "46.47.1.0/24": None,
        "2a0a:4b4b::/56": "256 IPv6 networks (/64)"}
    why = {e["value"]: e["reason"] for e in r["rejected"]}
    assert "/16 is the widest IPv4" in why["47.0.0.0/15"]
    assert "/48 is the widest IPv6" in why["2a0a:4b4c::/47"]
    assert "0.0.0.0/0" in why


# ---------------- safety ----------------

@pytest.mark.parametrize("value", [
    "10.1.2.3", "192.168.1.0/24", "127.0.0.1", "100.64.0.1", "169.254.1.1", "224.0.0.1",
    "203.0.113.7", "8.8.8.8", "8.8.8.0/24", "104.16.0.1", "fc00::1", "2001:db8::1",
    "185.199.108.153"])
def test_protected_addresses_are_refused_on_write_too(env, value):
    r = block(env, value)
    assert r["added"] == [] and r["rejected"][0]["value"] == value
    assert env.db.quick_block_entries() == []


def test_never_block_wins_in_both_directions(env):
    env.db.add_never_block("45.45.45.0/28", "ip")
    env.db.add_never_block("46.46.3.3", "ip")
    r = block(env, f"{A} {C} {B}")
    assert r["added"] == [B]
    assert {e["reason"] for e in r["rejected"]} == {"On your never-block list"}


def test_whitelist_holds_back_and_is_left_alone(env):
    env.db.add_to_whitelist("46.46.3.3", "ours", "t")
    env.db.add_to_whitelist("45.45.45.0/28", "ours", "t")
    before = [(w.ip, w.feed_name) for w in env.db.get_whitelist()]
    r = block(env, f"{A} {C} {B}")
    assert r["added"] == [B]
    assert all("whitelist" in e["reason"] for e in r["rejected"]) and len(r["rejected"]) == 2
    assert [(w.ip, w.feed_name) for w in env.db.get_whitelist()] == before


def test_a_later_whitelist_or_never_block_entry_takes_it_off(env):
    block(env, f"{A} {B}")
    env.db.add_to_whitelist(A, "ours", "t")
    env.db.add_never_block(B, "ip")
    env.db.touch_serve_stamp()
    assert lines(env, "high") == []
    j = env.qb.listing(env.db)
    assert j["total"] == 2 and j["blocked"] == 0 and all(e["held"] for e in j["entries"])


def test_output_runs_the_safety_filter_again(env):
    """A row that is already stored when the operator marks it known-good."""
    block(env, A)
    env.db.set_ownership_guard_config({"safety": {"known_good": [A]}})
    assert env.db.quick_block_rows() == []


# ---------------- the lists ----------------

def test_on_every_ip_list_and_no_domain_list(env):
    feed_row(env.db, "9.1.1.1", "high", 0.9, 5)
    block(env, f"{A} {C} {V6}")
    for name in ("high", "medium", "low", "all"):
        assert lines(env, name)[:3] == [A, C, V6]
        assert env.client.get(f"/feeds/domains/{name}.txt").text == ""
    assert lines(env, "high", "?limit=1") == [A]          # an entry cap keeps them
    assert lines(env, "high", "?family=6") == [V6]
    assert lines(env, "high", "?hosts=1") == [A, V6, "9.1.1.1"]
    rows = env.client.get("/feeds/high.json").json()["indicators"]
    assert rows[0]["value"] == A and rows[0]["sources"] == ["quick_block"]
    assert A in env.client.get("/feeds/high.csv").text


def test_scores_and_votes_do_not_move(env):
    feed_row(env.db, A, "low", 0.2, 1.0)
    feed_row(env.db, "9.1.1.1", "medium", 0.5, 1.5)
    snap = lambda: [tuple(r) for r in env.db._get_connection().execute(
        "SELECT ip, confidence_score, tier, effective_votes, last_seen FROM indicators ORDER BY ip")]
    before, key = snap(), env.db.corpus_change_key()
    block(env, f"{A} {B}")
    assert snap() == before and env.db.corpus_change_key() == key
    assert [r[0] for r in env.db.iter_scoring_rows()].count(B) == 0
    env.qb.remove(env.db)
    assert snap() == before


def test_removal_leaves_what_the_feeds_list(env):
    feed_row(env.db, A, "low")
    block(env, f"{A} {B}")
    assert lines(env, "all") == [A, B]                    # one line, not two
    assert env.qb.remove(env.db) == 2
    assert lines(env, "high") == [] and lines(env, "all") == [A]


def test_removing_one_entry_changes_the_cached_body(env):
    block(env, f"{A} {B}")
    etag = env.client.get("/feeds/high.txt").headers["etag"]
    entry = next(e for e in env.db.quick_block_entries() if e["ip"] == A)
    assert env.client.delete(f"/api/quick-block/{entry['id']}").status_code == 200
    r = env.client.get("/feeds/high.txt", headers={"If-None-Match": etag})
    assert r.status_code == 200 and r.text.split() == [B]
    assert env.client.delete(f"/api/quick-block/{entry['id']}").status_code == 404


def test_expiry_drops_out_by_the_clock_and_is_swept(env):
    block(env, A, expires="24h")
    assert lines(env, "high") == [A]
    past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    with env.db._cursor() as cur:
        cur.execute("UPDATE quick_block SET expires_at = ?", (past,))
    assert lines(env, "high") == []                       # before any sweep
    env.qb.tick(env.db, env.config)
    with env.db._cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM quick_block").fetchone()[0] == 0
    assert env.pushes == [1]                              # off the gateways too


def test_an_expired_entry_can_be_added_again(env):
    block(env, A, expires="24h")
    with env.db._cursor() as cur:
        cur.execute("UPDATE quick_block SET expires_at = '2020-01-01T00:00:00+00:00'")
    assert block(env, A)["added"] == [A]


def test_counts_match_what_the_urls_serve(env):
    from threatfeedme.routers import system
    feed_row(env.db, A, "low")
    feed_row(env.db, "46.46.0.0", "medium", cidr=C)
    feed_row(env.db, "9.1.1.1", "high")
    env.db.add_to_whitelist("9.9.1.1", "x", "t")
    for step in (lambda: None, lambda: block(env, f"{A} {B} {C}"),
                 lambda: env.db.add_never_block(B, "ip"),
                 lambda: env.db.add_to_whitelist(A, "x", "t", feed_name="tier:high")):
        step()
        env.db.touch_serve_stamp()
        served, _ = system._served_counts_cached(env.db, env.db.get_whitelist_map())
        for name in ("high", "medium", "low", "all"):
            assert served["ip"][name] == len(lines(env, name)), name


def test_a_range_and_its_first_address_are_separate_entries(env):
    block(env, "46.46.0.0/20 46.46.0.0/24 46.46.0.0")
    assert lines(env, "high") == ["46.46.0.0/20", "46.46.0.0/24", "46.46.0.0"]


def test_taxii_pages_through_all_of_them(env):
    from threatfeedme import taxii
    feed_row(env.db, "9.1.1.1", "high")
    block(env, "46.46.0.0/20 46.46.0.0/24 46.46.0.0", expires="24h")
    cid = taxii._collection_id("ip", "high")
    got, token = [], None
    while True:
        objs, _added, more, token = taxii.page(env.db, cid, next_token=token, limit=1)
        got += objs
        if not more:
            break
    assert sorted(o["name"] for o in got) == ["46.46.0.0", "46.46.0.0/20", "46.46.0.0/24", "9.1.1.1"]
    quick = next(o for o in got if o["name"] == "46.46.0.0")
    until = datetime.fromisoformat(quick["valid_until"])
    assert until - datetime.now(timezone.utc) < timedelta(hours=25)
    assert "source:quick_block" in quick["labels"]


def test_a_standing_entry_does_not_lapse_in_a_siem(env):
    from threatfeedme import taxii
    block(env, A)
    old = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    with env.db._cursor() as cur:
        cur.execute("UPDATE quick_block SET added_at = ?", (old,))
    obj = taxii.page(env.db, taxii._collection_id("ip", "high"))[0][0]
    assert datetime.fromisoformat(obj["valid_until"]) > datetime.now(timezone.utc)


def test_lookup_knows_about_it(env):
    feed_row(env.db, "46.46.0.0", "low", cidr=C)
    block(env, C)
    j = env.client.get("/api/lookup/46.46.1.9").json()
    assert j["listed"] is True and j["match"] == C and j["tier"] == "high"
    assert j["feeds"] == "f1,quick_block" and None not in j.values()


# ---------------- the API ----------------

def test_endpoints_round_trip(env):
    c = env.client
    r = c.post("/api/quick-block/check", json={"text": f"{A} 10.0.0.1"})
    assert r.json()["ready"][0]["value"] == A and env.db.quick_block_entries() == []
    r = c.post("/api/quick-block", json={"text": f"{A} 10.0.0.1", "note": "INC-1", "expires": "7d"})
    assert r.status_code == 200 and r.json()["added"] == [A] and r.json()["push"] == 1
    e = c.get("/api/quick-block").json()["entries"][0]
    assert e["note"] == "INC-1" and e["expires_at"] and not e["held"]
    assert c.post("/api/quick-block", json={"text": "10.0.0.1"}).status_code == 400
    assert c.post("/api/quick-block", json={"text": B, "expires": "1y"}).status_code == 400
    assert c.delete("/api/quick-block").json()["removed"] == 1
    assert env.pushes == [1, 1]                            # the add and the removal


def test_writes_need_the_csrf_header(env):
    from starlette.testclient import TestClient
    bare = TestClient(env.client.app)
    assert bare.post("/api/quick-block", json={"text": A}).status_code == 403
    assert bare.post("/api/quick-block/check", json={"text": A}).status_code == 403
    assert bare.delete("/api/quick-block").status_code == 403
    assert bare.delete("/api/quick-block/1").status_code == 403
    assert env.db.quick_block_entries() == []


def test_everything_needs_the_sign_in(env):
    from threatfeedme import auth
    auth.save_credentials(env.db, "op", "a-long-enough-password")
    c = env.client
    assert c.get("/api/quick-block").status_code == 401
    assert c.get("/api/quick-block/push/1").status_code == 401
    assert c.post("/api/quick-block", json={"text": A}).status_code == 401
    assert c.post("/api/quick-block/check", json={"text": A}).status_code == 401
    assert c.delete("/api/quick-block").status_code == 401
    assert c.delete("/api/quick-block/1").status_code == 401


def test_size_limits(env, monkeypatch):
    many = " ".join(f"45.46.{i // 250}.{i % 250 + 1}" for i in range(1001))
    r = env.client.post("/api/quick-block", json={"text": many})
    assert r.status_code == 400 and "1,000" in r.json()["detail"]
    assert env.client.post("/api/quick-block", json={"text": "x" * 100_001}).status_code == 422
    monkeypatch.setitem(env.qb.__dict__, "MAX_TOTAL", 1)
    r = env.client.post("/api/quick-block", json={"text": f"{A} {B}"})
    assert r.status_code == 400 and env.db.quick_block_entries() == []   # all or none


def test_notes_are_cleaned_and_logged_on_one_line(env, caplog):
    block(env, A, note="INC-9\nforged line\u202e<b>")
    note = env.db.quick_block_entries()[0]["note"]
    assert "\n" not in note and "\u202e" not in note and note.endswith("<b>")
    env.qb.remove(env.db)
    text = [r.getMessage() for r in caplog.records if "[quick-block]" in r.getMessage()]
    assert len(text) == 2 and "INC-9" in text[0] and "removed all" in text[1]


def test_no_feed_can_take_the_name(env):
    r = env.client.post("/api/feed-sources",
                        json={"name": "Quick_Block", "url": "https://example.com/x"})
    assert r.status_code == 400 and "reserved" in r.json()["detail"]


def test_pasting_again_extends_but_never_shortens(env):
    def post(text, expires):
        return env.client.post("/api/quick-block", json={"text": text, "expires": expires})

    def until(value):
        return {e["value"]: e["expires_at"] for e in env.qb.listing(env.db)["entries"]}[value]

    post(f"{A} {C}", "24h")
    first, pushes = until(A), len(env.pushes)
    r = post(A, "7d")
    assert r.status_code == 200 and r.json()["extended"] == [A] and r.json()["added"] == []
    week = until(A)
    assert week > first and until(C) == first             # only what was pasted
    assert len(env.pushes) == pushes                      # the same addresses: no push
    r = post(A, "24h")
    assert r.status_code == 400 and "at least that long" in r.json()["detail"]
    assert until(A) == week
    r = post(f"{A} {B} {C}", "never")                     # new and old together
    assert r.json()["added"] == [B] and sorted(r.json()["extended"]) == sorted([A, C])
    assert until(A) is until(C) is None
    r = post(f"{A} {C}", "7d")
    assert r.status_code == 400 and until(A) is None


def test_an_absurd_entry_number_is_refused(env):
    assert env.client.delete(f"/api/quick-block/{10 ** 20}").status_code == 422
    assert env.client.delete("/api/quick-block/12345").status_code == 404


def test_the_indicator_search_mentions_it(env):
    block(env, f"{A} {C}")

    def found(q):
        return env.client.get("/api/indicators", params={"q": q}).json()["quick_block"]
    assert found(A) == [{"value": A, "held": False}]
    assert found("45.45") == [{"value": A, "held": False}]
    assert found("46.46.9.9") == [{"value": C, "held": False}]      # inside the range
    for q in ("46.47.0.1", "example.com", "", " ", "%", "zz/zz"):
        assert found(q) == [], q
    env.db.add_never_block(A, "ip")
    assert found(A) == [{"value": A, "held": True}]


def test_the_pages_carry_the_button(env):
    for page in ("/", "/indicators"):
        html = env.client.get(page).text
        assert 'id="qb-btn"' in html and 'id="qb-modal"' in html


# ---------------- UniFi and CrowdSec ----------------

class Resp:
    is_redirect, status_code = False, 200

    def __init__(self, data):
        self._data, self.headers = data, {"x-csrf-token": "t"}

    def raise_for_status(self):
        pass

    def json(self):
        return self._data


class Gateway:
    """UniFi login and firewall groups, CrowdSec login, alerts and deletes."""
    verify = True

    def __init__(self):
        self.groups, self.bans = {}, {}

    def post(self, url, json=None, **kw):
        if url.endswith("/v1/alerts"):
            for alert in json:
                self.bans.setdefault(alert["scenario"], []).extend(
                    d["value"] for d in alert["decisions"])
        return Resp({"token": "jwt"})

    def delete(self, url, params=None, **kw):
        self.bans.pop(params["scenario"], None)
        return Resp({"nbDeleted": "1"})

    def request(self, method, url, json=None, **kw):
        if method == "GET":
            return Resp({"data": list(self.groups.values())})
        gid = json.get("_id") or f"g{len(self.groups)}"
        self.groups[gid] = dict(json, _id=gid)
        return Resp({"data": [self.groups[gid]]})

    def unifi(self):
        return sorted(v for g in self.groups.values() for v in g["group_members"])

    def crowdsec(self):
        return sorted(v for vs in self.bans.values() for v in vs)


@pytest.fixture
def gateway(env, monkeypatch):
    from threatfeedme import crowdsec, pusher_unifi
    gw = Gateway()
    env.db.set_setting(pusher_unifi.SETTINGS_KEY, json.dumps(
        {"enabled": True, "host": "10.0.0.1", "tier": "high"}))
    env.db.set_setting(crowdsec.SETTINGS_KEY, json.dumps(
        {"enabled": True, "lapi_url": "http://10.0.0.2:8080", "tier": "high"}))
    for var in ("UNIFI_USER", "UNIFI_PASSWORD", "CROWDSEC_MACHINE_ID", "CROWDSEC_MACHINE_PASSWORD"):
        monkeypatch.setenv(var, "x")
    monkeypatch.setitem(crowdsec.__dict__, "_session", lambda verify=True: gw)
    real = pusher_unifi.UniFiPusher.from_config.__func__

    def from_config(cls, config, db=None, **kw):
        p = real(cls, config, db=db, **kw)
        p.session = gw
        return p
    monkeypatch.setattr(pusher_unifi.UniFiPusher, "from_config", classmethod(from_config))
    return gw


def test_add_and_remove_both_reach_the_integrations(env, gateway):
    feed_row(env.db, "9.1.1.1", "high")
    block(env, f"{A} {B}")
    r = env.qb.push_now(env.db, env.config)
    assert r["unifi"]["state"] == r["crowdsec"]["state"] == "ok"
    assert gateway.unifi() == gateway.crowdsec() == sorted([A, B, "9.1.1.1"])
    env.qb.remove(env.db)
    env.qb.push_now(env.db, env.config)
    assert gateway.unifi() == gateway.crowdsec() == ["9.1.1.1"]


def test_what_did_not_fit_is_reported(env, gateway):
    from threatfeedme import crowdsec
    for i in range(3):
        feed_row(env.db, f"9.1.1.{i + 1}", "high")
    cs = {"enabled": True, "lapi_url": "http://10.0.0.2:8080", "tier": "high", "max_entries": 1}
    env.db.set_setting(crowdsec.SETTINGS_KEY, json.dumps(cs))
    block(env, f"{A} {B} {V6}")
    r = env.qb.push_now(env.db, env.config)
    assert r["crowdsec"]["state"] == "partial" and "did not fit" in r["crowdsec"]["detail"]
    assert gateway.crowdsec() == [A]                      # ahead of every feed entry
    assert r["unifi"]["state"] == "partial" and "1 IPv6 entry is" in r["unifi"]["detail"]


def test_failures_are_told_without_the_address(env, gateway, monkeypatch):
    import requests

    def down(*a, **kw):
        raise requests.exceptions.ConnectionError("10.0.0.1:443 refused")
    monkeypatch.setattr(gateway, "post", down)
    monkeypatch.delenv("CROWDSEC_MACHINE_ID")
    block(env, A)
    r = env.qb.push_now(env.db, env.config)
    assert r["unifi"] == {"state": "failed", "detail": "could not reach the gateway", "entries": 0}
    assert "missing" in r["crowdsec"]["detail"]
    assert lines(env, "high") == [A]                      # the lists are not affected


def test_worker_reports_by_ticket_and_keeps_failures_pending(env, monkeypatch):
    """The real push_async, over a push that fails once."""
    from threatfeedme import pipeline
    import importlib.util
    spec = importlib.util.spec_from_file_location("qb_fresh", env.qb.__file__)
    qb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(qb)
    monkeypatch.setitem(pipeline.__dict__, "export_tiers", lambda db, config: {})
    answers = [{"unifi": {"state": "failed", "detail": "x", "entries": 0}},
               {"unifi": {"state": "ok", "detail": "", "entries": 1}}]
    qb.push_now = lambda db, config: answers.pop(0)

    def wait(ticket):
        for _ in range(200):
            if qb.push_status(ticket)["done"]:
                return qb.push_status(ticket)["results"]
            time.sleep(0.02)
        raise AssertionError("push never finished")

    qb.add(env.db, env.safety, A)
    assert env.db.get_setting(qb.PENDING_KEY) == "1"
    # A number from before a restart: the dialog stops waiting for it.
    assert qb.push_status(1) == {"done": True, "results": {}}
    assert wait(qb.push_async(env.db, env.config))["unifi"]["state"] == "failed"
    assert env.db.get_setting(qb.PENDING_KEY) == "1"
    qb.tick(env.db, env.config)                           # too soon to try again
    assert len(answers) == 1
    qb._last_try -= qb.RETRY_SECONDS
    qb.tick(env.db, env.config)
    assert wait(2)["unifi"]["state"] == "ok"
    assert not env.db.get_setting(qb.PENDING_KEY)


def test_nothing_connected_means_no_results(env):
    block(env, A)
    assert env.qb.push_now(env.db, env.config) == {}
    assert env.qb.connected(env.db, env.config) == []


def test_files_on_disk_carry_them(env, tmp_path):
    from threatfeedme import pipeline
    block(env, f"{A} {C}")
    out = pipeline._export_tier(env.db, pipeline.ConfidenceTier.HIGH, str(tmp_path / "o"))
    assert open(out).read().split() == [A, C]


def test_default_expiry_is_24h_and_never_clears_it(env):
    from datetime import datetime, timezone
    r = env.client.post("/api/quick-block", json={"text": A})
    assert r.status_code == 200
    entries = {e["value"]: e for e in env.qb.listing(env.db)["entries"]}
    assert entries[A]["expires_at"] is not None
    dt = datetime.fromisoformat(entries[A]["expires_at"]) - datetime.now(timezone.utc)
    assert 23 * 3600 < dt.total_seconds() < 25 * 3600

    r2 = env.client.post("/api/quick-block", json={"text": B, "expires": "never"})
    assert r2.status_code == 200
    entries = {e["value"]: e for e in env.qb.listing(env.db)["entries"]}
    assert entries[B]["expires_at"] is None
