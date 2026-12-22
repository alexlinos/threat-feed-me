"""The number of UniFi lists per tier is the operator's setting."""
import json

import pytest

from tests.test_unifi import FakeSession, api_client  # noqa: F401 (fixture)


def _db(tmp_path, n):
    from threatfeedme.database import Database
    db = Database(str(tmp_path / "t.db"))
    for i in range(n):
        ip = f"45.10.0.{i + 1}"
        db.add_indicator(ip, "f")
        db.set_indicator_score(ip, 0.9 - i / 100, "high", 3.0)
    return db


def _push(monkeypatch, db, session, **block):
    from threatfeedme import pusher_unifi as pu
    monkeypatch.setenv(pu.ENV_USER, "svc")
    monkeypatch.setenv(pu.ENV_PASSWORD, "pw")
    cfg = {"enabled": True, "host": "192.0.2.1", "max_per_group": 2, "group_prefix": "tfm", **block}
    real = pu.UniFiPusher.from_block.__func__

    def build(cls, c):
        p = real(cls, c)
        p.session = session
        return p
    monkeypatch.setattr(pu.UniFiPusher, "from_block", classmethod(build))
    return pu.push_to_unifi(db, {"integrations": {"unifi": cfg}})


def test_three_lists_cover_what_one_withheld_and_going_back_empties_them(tmp_path, monkeypatch):
    db, s = _db(tmp_path, 5), FakeSession()
    one = _push(monkeypatch, db, s)
    assert (one["entries"], one["groups"], one["withheld"]) == (2, 1, 3)
    first = next(iter(s.groups))

    three = _push(monkeypatch, db, s, list_counts={"high": 3})
    assert (three["entries"], three["groups"], three["created"], three["withheld"]) == (5, 3, 2, 0)
    names = {g["name"]: g["group_members"] for g in s.groups.values()}
    assert [len(names[f"tfm-high-{i}"]) for i in (1, 2, 3)] == [2, 2, 1]
    # the list the operator's policy already references is the same object
    assert s.groups[first]["name"] == "tfm-high-1"

    back = _push(monkeypatch, db, s)
    assert (back["entries"], back["emptied"]) == (2, 2)
    names = {g["name"]: g["group_members"] for g in s.groups.values()}
    assert names["tfm-high-2"] == names["tfm-high-3"] == []


@pytest.mark.parametrize("bad", [0, 11, -1, "3", 2.0, True, None])
def test_an_unusable_count_keeps_the_shipped_one(bad):
    from threatfeedme.pusher_unifi import TIER_LIST_COUNTS, list_counts
    assert list_counts({"list_counts": {"high": bad, "nope": 2}}) == TIER_LIST_COUNTS
    assert list_counts({"list_counts": [3]}) == list_counts(None) == TIER_LIST_COUNTS


def test_api_saves_the_count_for_the_tier_being_saved(api_client):  # noqa: F811
    url = "/api/integrations/unifi"
    assert api_client.get(url).json()["list_counts"] == {"high": 1, "medium": 4, "low": 10}
    j = api_client.post(url, json={"tier": "high", "list_count": 3}).json()
    assert j["list_counts"] == {"high": 3, "medium": 4, "low": 10}
    # a tab open since before the upgrade doesn't send the field: nothing changes
    assert api_client.post(url, json={"tier": "medium"}).json()["list_counts"]["high"] == 3
    assert api_client.post(url, json={"list_count": 5}).json()["list_counts"] == {
        "high": 3, "medium": 5, "low": 10}
    for bad in (0, 11, "x", 1.5):
        assert api_client.post(url, json={"list_count": bad}).status_code == 422
    # the coverage preview uses the same cap as the push
    assert api_client.get(url + "/withheld?tier=high").json()["cap"] == 15000
    from threatfeedme import core
    from threatfeedme.pusher_unifi import SETTINGS_KEY
    api_client.post(url, json={"tier": "medium", "list_count": 4})
    assert json.loads(core.db.get_setting(SETTINGS_KEY))["list_counts"]["high"] == 3
    j = api_client.post(url, json={"tier": "high", "list_count": 1}).json()
    assert j["list_counts"] == {"high": 1, "medium": 4, "low": 10}
