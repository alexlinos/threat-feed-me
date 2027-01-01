"""Offline tests for scripts/build_radar.py and docs/radar.html."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "scripts"))

import build_radar  # noqa: E402
import infra_watch  # noqa: E402


def test_source_to_vendor_covers_all_infra_watch_sources():
    missing = {s.name for s in infra_watch.SOURCES} - set(build_radar.SOURCE_TO_VENDOR)
    assert not missing, f"Missing vendor mappings in build_radar: {missing}"


def test_build_cloud_section_with_git_history(tmp_path: Path):
    repo = tmp_path / "snaps_repo"
    snaps = repo / "snapshots"
    cat = repo / "catalog"
    snaps.mkdir(parents=True)
    cat.mkdir(parents=True)

    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)

    day1_report = {
        "fetched_at": "2026-11-27 06:17 UTC",
        "sources": {
            "cloudflare_ips": {
                "status": "ok", "count": 2, "added": 1, "removed": 0,
                "pct_change": 50.0, "alert": False, "alert_reasons": [],
                "min_v4_prefix": 24, "min_v6_prefix": 32,
                "added_sample": ["cf|v4|198.51.100.0/24"], "removed_sample": [],
            }
        },
    }
    (snaps / "report.json").write_text(json.dumps(day1_report), encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "snapshots/report.json"], check=True)
    env_d1 = {**os.environ, "GIT_AUTHOR_DATE": "2026-11-27T06:17:00Z", "GIT_COMMITTER_DATE": "2026-11-27T06:17:00Z"}
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "day1"], check=True, env=env_d1)

    day2_report = {
        "fetched_at": "2026-11-28 06:17 UTC",
        "sources": {
            "cloudflare_ips": {
                "status": "ok", "count": 3, "added": 2, "removed": 1,
                "pct_change": 15.0, "alert": True,
                "alert_reasons": ["changed 15.0% of entries"],
                "min_v4_prefix": 24, "min_v6_prefix": 32,
                "added_sample": ["cf|v4|203.0.113.0/24"],
                "removed_sample": ["cf|v4|192.0.2.0/24"],
            }
        },
    }
    (snaps / "report.json").write_text(json.dumps(day2_report), encoding="utf-8")
    (snaps / "cloudflare_ips.json").write_text(json.dumps({
        "source": "cloudflare_ips",
        "fetched_at": "2026-11-28T06:17:00Z",
        "entries": [
            "cf|v4|198.51.100.0/24",
            "cf|v4|203.0.113.0/24",
            "cf|v6|2001:db8::/32",
        ],
    }), encoding="utf-8")
    (cat / "catalog.json").write_text(json.dumps({
        "vendors": {"Cloudflare": {"description": "CF", "docs": "https://example.com/cf"}},
        "lists": [{"slug": "cloudflare", "vendor": "Cloudflare"}],
    }), encoding="utf-8")
    (cat / "ownership_guard.json").write_text(json.dumps({
        "schema_version": 1,
        "generated_at": "2026-11-28T06:17:00Z",
        "vendors": {"Cloudflare": ["198.51.100.0/24"]},
    }), encoding="utf-8")

    cloud = build_radar.build_cloud_section(snaps, cat, repo_dir=repo, history_days=30)
    assert cloud["summary"]["vendors_count"] == 1
    assert cloud["summary"]["lists_count"] == 1
    assert cloud["summary"]["total_v4"] == 2
    assert cloud["summary"]["total_v6"] == 1
    assert cloud["summary"]["alerts_today"] == 1
    assert cloud["summary"]["ownership_guard_prefixes"] == 1

    cf = cloud["vendors"][0]
    assert cf["vendor"] == "Cloudflare"
    assert cf["status"] == "alert"
    assert cf["docs"] == "https://example.com/cf"
    assert cf["last_change_date"] is not None
    assert cf["last_change_added"] == 2
    assert cf["last_change_removed"] == 1
    assert cf["last_change_added_sample"] == ["cf|v4|203.0.113.0/24"]
    assert cf["last_change_removed_sample"] == ["cf|v4|192.0.2.0/24"]
    assert len(cloud["recent_events"]) >= 1
    assert cloud["recent_events"][0]["added_sample"] == ["cf|v4|203.0.113.0/24"]
    assert len(cloud["history"]["dates"]) >= 1


def test_build_cloud_section_filters_baselines_and_keeps_prior_change(tmp_path: Path):
    repo = tmp_path / "snaps_repo"
    snaps = repo / "snapshots"
    cat = repo / "catalog"
    snaps.mkdir(parents=True)
    cat.mkdir(parents=True)

    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)

    def commit_report(day_str: str, sources: dict):
        (snaps / "report.json").write_text(
            json.dumps({"fetched_at": f"{day_str} 06:17 UTC", "sources": sources}),
            encoding="utf-8",
        )
        subprocess.run(["git", "-C", str(repo), "add", "snapshots/report.json"], check=True)
        env = {**os.environ, "GIT_AUTHOR_DATE": f"{day_str}T06:17:00Z", "GIT_COMMITTER_DATE": f"{day_str}T06:17:00Z"}
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", day_str], check=True, env=env)

    # Day 1: baseline seed + >=100% migration alert should be excluded from churn
    commit_report("2026-11-20", {
        "zoom_ips": {"status": "ok", "count": 100, "baseline": True, "added": 100, "removed": 0, "pct_change": 100.0, "alert": False},
        "aws_ip_ranges": {"status": "ok", "count": 200, "baseline": False, "added": 200, "removed": 0, "pct_change": 150.0, "alert": True},
    })
    # Day 2: real change on aws_ip_ranges, then Day 3 (today) has 0/0
    commit_report("2026-11-21", {
        "zoom_ips": {"status": "ok", "count": 100, "baseline": False, "added": 0, "removed": 0, "pct_change": 0.0, "alert": False},
        "aws_ip_ranges": {
            "status": "ok", "count": 203, "baseline": False, "added": 4, "removed": 1,
            "pct_change": 2.5, "alert": False,
            "added_sample": ["v4|GLOBAL|AMAZON|198.51.100.0/24"],
            "removed_sample": ["v4|GLOBAL|AMAZON|203.0.113.0/24"],
        },
    })
    (snaps / "report.json").write_text(json.dumps({
        "fetched_at": "2026-11-22 06:17 UTC",
        "sources": {
            "zoom_ips": {"status": "ok", "count": 100, "baseline": False, "added": 0, "removed": 0, "pct_change": 0.0, "alert": False},
            "aws_ip_ranges": {"status": "ok", "count": 203, "baseline": False, "added": 0, "removed": 0, "pct_change": 0.0, "alert": False},
        },
    }), encoding="utf-8")
    (cat / "catalog.json").write_text('{"vendors":{},"lists":[]}', encoding="utf-8")
    (cat / "ownership_guard.json").write_text('{"vendors":{}}', encoding="utf-8")

    cloud = build_radar.build_cloud_section(snaps, cat, repo_dir=repo, history_days=30)
    # Only the 2026-11-21 real change should appear in recent_events
    assert len(cloud["recent_events"]) == 1
    assert cloud["recent_events"][0]["vendor"] == "AWS"
    assert cloud["recent_events"][0]["added"] == 4

    by_src = {v["source"]: v for v in cloud["vendors"]}
    assert by_src["zoom_ips"]["last_change_date"] is None
    assert by_src["aws_ip_ranges"]["added"] == 0
    assert by_src["aws_ip_ranges"]["last_change_date"] == "2026-11-21"
    assert by_src["aws_ip_ranges"]["last_change_added"] == 4
    assert by_src["aws_ip_ranges"]["last_change_removed"] == 1
    assert by_src["aws_ip_ranges"]["last_change_added_sample"] == ["v4|GLOBAL|AMAZON|198.51.100.0/24"]
    assert by_src["aws_ip_ranges"]["last_change_removed_sample"] == ["v4|GLOBAL|AMAZON|203.0.113.0/24"]


def test_compute_feed_overlap_asymmetric_and_matrix():
    sets = {
        "feed_a": {"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"},
        "feed_b": {"192.0.2.1", "192.0.2.2"},
        "feed_c": {"198.51.100.1"},
        "empty": set(),
    }
    meta = {
        "feed_a": {"default_enabled": True},
        "feed_b": {"default_enabled": True},
        "feed_c": {"default_enabled": False},
        "empty": {"default_enabled": True},
    }
    per_feed, matrix = build_radar.compute_feed_overlap(sets, meta)

    assert per_feed["feed_a"]["unique_count"] == 2
    assert per_feed["feed_a"]["unique_pct"] == 50.0
    assert per_feed["feed_b"]["unique_count"] == 0
    assert per_feed["feed_b"]["unique_pct"] == 0.0
    assert per_feed["feed_b"]["top_overlaps"][0]["feed"] == "feed_a"
    assert per_feed["feed_b"]["top_overlaps"][0]["pct_of_self"] == 100.0
    assert per_feed["feed_c"]["unique_pct"] == 100.0
    assert per_feed["empty"]["unique_count"] == 0

    assert "empty" not in matrix["feeds"]
    idx_a = matrix["feeds"].index("feed_a")
    idx_b = matrix["feeds"].index("feed_b")
    assert matrix["rows"][idx_b][idx_a] == 100.0
    assert matrix["rows"][idx_a][idx_b] == 50.0


def test_no_raw_indicators_leaked_into_radar_json(tmp_path: Path, monkeypatch):
    snaps = tmp_path / "snaps"
    cat = tmp_path / "cat"
    snaps.mkdir()
    cat.mkdir()
    (snaps / "report.json").write_text('{"fetched_at":"2026-11-29 06:00 UTC","sources":{}}', encoding="utf-8")
    (cat / "catalog.json").write_text('{"vendors":{},"lists":[]}', encoding="utf-8")
    (cat / "ownership_guard.json").write_text('{"vendors":{}}', encoding="utf-8")

    fc = tmp_path / "feed_catalog.yaml"
    fc.write_text(
        "catalog_version: 4\nfeeds:\n"
        "- name: test_ip\n  url: https://example.com/ips.txt\n  feed_type: threat_intel\n"
        "- name: test_dom\n  url: https://example.com/doms.txt\n  feed_type: phishing\n  indicator_kind: domain\n",
        encoding="utf-8",
    )

    def fake_probe(entry, timeout):
        if entry["name"] == "test_ip":
            return ({
                "name": "test_ip", "kind": "ip", "feed_type": "threat_intel",
                "default_enabled": True, "include_ipv6": False, "status": "ok",
                "error": None, "count": 2, "fetch_ms": 12,
                "last_modified": None, "freshness_hours": 1.0,
            }, {"198.51.100.42", "203.0.113.9"})
        return ({
            "name": "test_dom", "kind": "domain", "feed_type": "phishing",
            "default_enabled": True, "include_ipv6": False, "status": "ok",
            "error": None, "count": 1, "fetch_ms": 15,
            "last_modified": None, "freshness_hours": 2.0,
        }, {"evil-fixture.example"})

    monkeypatch.setattr(build_radar, "_probe_one_feed", fake_probe)
    out = tmp_path / "radar.json"
    payload = build_radar.build_radar(snaps, cat, out, fc, repo_dir=None, skip_feeds=False)

    serialized = out.read_text(encoding="utf-8")
    assert "198.51.100.42" not in serialized
    assert "203.0.113.9" not in serialized
    assert "evil-fixture.example" not in serialized
    assert payload["feeds"]["summary"]["ok_count"] == 2
    assert payload["feeds"]["summary"]["unique_ip_entries"] == 2
    assert payload["feeds"]["summary"]["unique_domain_entries"] == 1


def test_merge_feed_history_upsert_and_cap():
    prev = [
        {"date": f"2026-10-{d:02d}", "ok_count": 1, "error_count": 0,
         "total_ip_entries": 10, "total_domain_entries": 5, "per_feed_ok": {"a": True}}
        for d in range(1, 31)
    ]
    rows = [{"name": "a", "kind": "ip", "status": "ok", "count": 42}]
    merged = build_radar.merge_feed_history(prev, "2026-10-30", rows, max_days=30)
    assert len(merged) == 30
    assert merged[-1]["date"] == "2026-10-30"
    assert merged[-1]["total_ip_entries"] == 42

    merged2 = build_radar.merge_feed_history(merged, "2026-10-31", rows, max_days=30)
    assert len(merged2) == 30
    assert merged2[0]["date"] == "2026-10-02"
    assert merged2[-1]["date"] == "2026-10-31"


def test_radar_html_privacy_and_self_contained():
    html = (_ROOT / "docs" / "radar.html").read_text(encoding="utf-8")
    assert "radar.json" in html
    assert not re.search(r"<script[^>]+src=", html, re.IGNORECASE)
    assert "fonts.googleapis.com" not in html
    assert "googletagmanager" not in html
    assert "cdn.jsdelivr" not in html
    assert "unpkg.com" not in html
    for hook in ("ff-trend-chart", "feed-landscape", "pulse-grid", "matrix-highlights"):
        assert hook in html, f"Missing visualization hook: {hook}"


def test_no_em_dashes_in_radar_and_landing_pages():
    for rel in ("docs/radar.html", "docs/index.html", "scripts/build_radar.py"):
        text = (_ROOT / rel).read_text(encoding="utf-8")
        assert "\u2014" not in text, f"Found em dash in {rel}"


def test_compute_friendly_fire_counts_single_and_multi_feed_collisions():
    ip_sets = {
        "feed_a": {"185.199.108.153", "198.51.100.12", "203.0.113.50"},
        "feed_b": {"185.199.108.153", "192.0.2.10"},
    }
    service_cidrs = {
        "github": ["185.199.108.0/22"],
        "aws_cloudfront": ["198.51.100.0/26"],
        "okta": ["192.0.2.0/26"],
    }
    meta = {
        "feed_a": {"default_enabled": True},
        "feed_b": {"default_enabled": False},
    }
    ff = build_radar.compute_friendly_fire(
        ip_sets=ip_sets,
        service_cidrs=service_cidrs,
        feed_meta=meta,
        previous_history=[{"date": "2026-11-30", "total_unique_ips": 1, "multi_feed_ips": 0, "by_vendor": {"github": 1}}],
        today_date="2026-12-01",
    )
    assert ff["summary"]["total_unique_ips"] == 3
    assert ff["summary"]["multi_feed_ips"] == 1
    assert ff["summary"]["guard_protected_ips"] == 2
    assert ff["summary"]["saas_ips"] == 1
    assert ff["summary"]["feeds_with_collisions"] == 2

    by_svc = {s["key"]: s for s in ff["services"]}
    assert by_svc["github"]["unique_ips_listed"] == 1
    assert by_svc["github"]["multi_feed_ips"] == 1
    assert by_svc["aws_cloudfront"]["unique_ips_listed"] == 1
    assert by_svc["okta"]["unique_ips_listed"] == 1

    by_feed = {r["feed"]: r for r in ff["by_feed"]}
    assert by_feed["feed_a"]["friendly_fire_count"] == 2
    assert by_feed["feed_b"]["friendly_fire_count"] == 2
    assert len(ff["history"]) == 2
    assert ff["history"][-1]["date"] == "2026-12-01"


def test_friendly_fire_leaks_no_raw_ips(tmp_path: Path, monkeypatch):
    snaps = tmp_path / "snaps"
    cat = tmp_path / "cat"
    snaps.mkdir()
    cat.mkdir()
    (snaps / "report.json").write_text('{"fetched_at":"2026-12-01 06:00 UTC","sources":{}}', encoding="utf-8")
    (cat / "catalog.json").write_text('{"vendors":{},"lists":[]}', encoding="utf-8")
    (cat / "ownership_guard.json").write_text(
        '{"schema_version":1,"vendors":{"aws_cloudfront":["198.51.100.0/26"]}}',
        encoding="utf-8",
    )
    fc = tmp_path / "feed_catalog.yaml"
    fc.write_text(
        "catalog_version: 4\nfeeds:\n"
        "- name: test_ff\n  url: https://example.com/ips.txt\n  feed_type: threat_intel\n",
        encoding="utf-8",
    )

    def fake_probe(entry, timeout):
        return ({
            "name": "test_ff", "kind": "ip", "feed_type": "threat_intel",
            "default_enabled": True, "include_ipv6": False, "status": "ok",
            "error": None, "count": 2, "fetch_ms": 10,
            "last_modified": None, "freshness_hours": 1.0,
        }, {"185.199.108.153", "198.51.100.12"})

    monkeypatch.setattr(build_radar, "_probe_one_feed", fake_probe)
    out = tmp_path / "radar.json"
    payload = build_radar.build_radar(snaps, cat, out, fc, repo_dir=None, skip_feeds=False)

    serialized = out.read_text(encoding="utf-8")
    assert "185.199.108.153" not in serialized
    assert "198.51.100.12" not in serialized
    assert payload["friendly_fire"]["summary"]["total_unique_ips"] == 2
    assert payload["feeds"]["items"][0]["friendly_fire_count"] == 2
    assert payload["feeds"]["items"][0]["friendly_fire_pct"] == 100.0
    assert payload["feeds"]["items"][0]["friendly_fire_vendor_counts"] == {"aws_cloudfront": 1, "github": 1}


def test_select_public_feeds_excludes_retired_tombstones_and_includes_trapline():
    selected = build_radar._select_public_feeds(_ROOT / "feed_catalog.yaml")
    names = {f["name"] for f in selected}
    assert "urlhaus_hostfile" not in names
    assert "abuse_ch_threatfox" not in names
    assert "bbcan177" not in names
    assert "talos_snort" not in names
    assert "trapline_ioc" in names
    assert "tweetfeed_ips" in names
    assert "netapi_nightwatch" in names
    grave_names = {g["name"] for g in build_radar.GRAVEYARD}
    assert "BBcan177 Malicious Threats (MS-1)" in grave_names
    assert "Cisco Talos / Snort IP Block List" in grave_names


def test_radar_tracks_content_hash_and_unchanged_days(tmp_path: Path, monkeypatch):
    fc = tmp_path / "feed_catalog.yaml"
    fc.write_text(
        "catalog_version: 7\nfeeds:\n"
        "- name: tweetfeed_ips\n  url: https://api.tweetfeed.live/v1/blocklist/ips.txt\n  feed_type: malware\n",
        encoding="utf-8",
    )

    def fake_probe(entry, timeout):
        return ({
            "name": "tweetfeed_ips", "kind": "ip", "feed_type": "malware",
            "default_enabled": True, "include_ipv6": False, "status": "ok",
            "error": None, "count": 2, "fetch_ms": 12,
            "last_modified": None, "freshness_hours": None,
        }, {"45.86.202.10", "45.86.202.11"})

    monkeypatch.setattr(build_radar, "_probe_one_feed", fake_probe)
    day1 = build_radar.build_feeds_section(fc, skip_feeds=False)
    item1 = day1["items"][0]
    assert item1["license"] == "CC0 1.0"
    assert item1["publisher"] == "TweetFeed"
    assert item1["summary"]
    assert item1["homepage"].startswith("https://")
    assert item1["unchanged_days"] == 0
    assert item1["content_hash"]
    assert "45.86.202.10" not in json.dumps(day1)

    # Simulate same content hash from 15 days ago -> unchanged_days >= 15
    prev_items = [{
        "name": "tweetfeed_ips",
        "content_hash": item1["content_hash"],
        "last_content_change_date": "2020-01-01",
    }]
    day2 = build_radar.build_feeds_section(fc, skip_feeds=False, previous_items=prev_items)
    assert day2["items"][0]["unchanged_days"] >= 15
    assert day2["items"][0]["last_content_change_date"] == "2020-01-01"


def test_parse_spamhaus_metadata_hours():
    sample = (
        '{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}\n'
        '{"type":"metadata","timestamp":1798833404,"size":5738,"records":91}\n'
    )
    assert build_radar._parse_spamhaus_metadata_hours(sample, now_ts=1798833404 + 5400) == 1.5
    assert build_radar._parse_spamhaus_metadata_hours("not-json\n{}", now_ts=1798833404) is None
    assert build_radar._parse_spamhaus_metadata_hours("", now_ts=1798833404) is None


def test_build_cloud_section_propagates_netblock_metrics(tmp_path: Path):
    snaps = tmp_path / "snapshots"
    cat = tmp_path / "catalog"
    snaps.mkdir()
    cat.mkdir()
    widened_sample = [{
        "cidr": "198.18.0.0/20",
        "family": "v4",
        "replaced": 16,
        "net_new_ips": 0,
    }]
    report = {
        "fetched_at": "2026-12-01 06:00 UTC",
        "sources": {
            "cloudflare_ips": {
                "status": "ok",
                "count": 2,
                "added": 1,
                "removed": 16,
                "pct_change": 8.5,
                "alert": False,
                "alert_reasons": [],
                "v4_ips_added": 0,
                "v4_ips_removed": 0,
                "v4_ip_pct_change": 0.0,
                "v6_space_pct_change": 0.0,
                "reaggregation_only": True,
                "widened_count": 1,
                "widened_sample": widened_sample,
            }
        },
    }
    (snaps / "report.json").write_text(json.dumps(report), encoding="utf-8")
    (snaps / "cloudflare_ips.json").write_text(json.dumps({
        "source": "cloudflare_ips",
        "fetched_at": "2026-12-01T06:00:00Z",
        "entries": ["cf|v4|198.18.0.0/24", "cf|v4|198.18.0.0/23"],
    }), encoding="utf-8")
    (cat / "catalog.json").write_text(json.dumps({
        "vendors": {"Cloudflare": {"docs": "https://example.com/cf"}},
        "lists": [{"vendor": "Cloudflare"}],
    }), encoding="utf-8")
    (cat / "ownership_guard.json").write_text('{"vendors":{}}', encoding="utf-8")

    cloud = build_radar.build_cloud_section(
        snaps, cat, repo_dir=None, history_days=30,
    )

    assert cloud["summary"]["total_v4_ips"] == 512
    vendor = cloud["vendors"][0]
    assert vendor["v4_ips_total"] == 512
    assert cloud["history"]["total_v4_ips_added"] == [0]
    assert cloud["history"]["total_v4_ips_removed"] == [0]
    event = cloud["recent_events"][0]
    assert event["reaggregation_only"] is True
    assert event["widened_count"] == 1
    assert event["widened_sample"] == widened_sample
    assert event["v4_ips_added"] == 0
    assert event["v4_ips_removed"] == 0
    assert vendor["last_change_reaggregation_only"] is True
    assert vendor["last_change_widened_count"] == 1
    assert vendor["last_change_widened_sample"] == widened_sample
    assert vendor["last_change_v4_ips_added"] == 0
    assert vendor["last_change_v4_ips_removed"] == 0
