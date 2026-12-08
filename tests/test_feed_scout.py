"""Offline tests for scripts/feed_scout.py, rejected_feeds.yaml, and workflows."""

from __future__ import annotations

from pathlib import Path
import sys
import yaml

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "scripts"))

import feed_scout  # noqa: E402


def test_extract_candidate_urls_direct_and_github_repos():
    text = (
        "Check out this new EDL: https://raw.githubusercontent.com/example/ioc/main/ips.txt "
        "and repo https://github.com/sec-org/threat-lists.git! "
        "Ignore https://github.com/alexlinos/threat-feed-me and https://example.com/blog/post"
    )
    direct, repos = feed_scout.extract_candidate_urls(text)
    assert direct == ["https://raw.githubusercontent.com/example/ioc/main/ips.txt"]
    assert repos == ["https://github.com/sec-org/threat-lists"]


def test_parse_reddit_rss_vendor_subreddit_fixture():
    xml_text = """<?xml version="1.0" encoding="UTF-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <entry>
        <title>Great free FortiGate EDL list for scanners</title>
        <link href="https://www.reddit.com/r/fortinet/comments/abc123/great_edl/" />
        <content type="html">We pull https://raw.githubusercontent.com/vendor-test/edl/main/bad.txt daily.</content>
      </entry>
      <entry>
        <title>Unrelated firmware question</title>
        <link href="https://www.reddit.com/r/fortinet/comments/def456/fw/" />
        <content type="html">Anyone tried 7.4.5 yet?</content>
      </entry>
    </feed>"""
    posts = feed_scout.parse_reddit_rss(xml_text, "fortinet")
    assert len(posts) == 1
    assert posts[0]["source"] == "r/fortinet"
    assert posts[0]["direct_urls"] == ["https://raw.githubusercontent.com/vendor-test/edl/main/bad.txt"]


def test_is_known_or_rejected():
    known, rejected = feed_scout.load_known_and_rejected(
        _ROOT / "feed_catalog.yaml",
        _ROOT / "rejected_feeds.yaml",
    )
    assert feed_scout.is_known_or_rejected(
        "https://lists.blocklist.de/lists/all.txt", known, rejected
    )
    assert feed_scout.is_known_or_rejected(
        "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", known, rejected
    )
    assert feed_scout.is_known_or_rejected(
        "https://www.joewein.net/dl/bl/dom-bl.txt", known, rejected
    )
    assert feed_scout.is_known_or_rejected(
        "https://raw.githubusercontent.com/Zikmadol/trapline-ioc/main/active.txt", known, rejected
    )
    assert feed_scout.is_known_or_rejected(
        "https://api.tweetfeed.live/v1/blocklist/ips.txt", known, rejected
    )
    assert feed_scout.is_known_or_rejected(
        "https://netapi.com/api2/netapi-compromised-ips.txt", known, rejected
    )
    assert feed_scout.is_known_or_rejected(
        "https://gist.githubusercontent.com/BBcan177/bf29d47ea04391cb3eb0/raw/", known, rejected
    )
    assert not feed_scout.is_known_or_rejected(
        "https://example.org/brand-new-feed.txt", known, rejected
    )


def test_benchmark_candidate_pass_redundant_and_no_raw_leak():
    baseline_ips = {
        "existing_feed": {f"192.0.2.{i}" for i in range(1, 61)},
    }
    guard_cidrs = ["198.51.100.0/24"]

    # 60 unique IPs -> PASS
    good_ips = {f"203.0.113.{i}" for i in range(1, 61)}
    res_pass = feed_scout.benchmark_candidate(
        url="https://example.org/good.txt",
        kind="ip",
        baseline_ips=baseline_ips,
        baseline_domains={},
        guard_cidrs=guard_cidrs,
        fetch_fn=lambda u, k: (good_ips, 3.0, "ip"),
    )
    assert res_pass["verdict"] == "PASS"
    assert res_pass["unique_pct"] == 100.0

    # Mostly overlapping -> FILTERED (redundant)
    dup_ips = {f"192.0.2.{i}" for i in range(1, 59)} | {"203.0.113.1", "203.0.113.2"}
    res_dup = feed_scout.benchmark_candidate(
        url="https://example.org/dup.txt",
        kind="ip",
        baseline_ips=baseline_ips,
        baseline_domains={},
        guard_cidrs=guard_cidrs,
        fetch_fn=lambda u, k: (dup_ips, 3.0, "ip"),
    )
    assert res_dup["verdict"] == "FILTERED"
    assert "redundant" in res_dup["reason"]

    # High friendly-fire -> FILTERED
    ff_ips = {f"198.51.100.{i}" for i in range(1, 61)}
    res_ff = feed_scout.benchmark_candidate(
        url="https://example.org/ff.txt",
        kind="ip",
        baseline_ips=baseline_ips,
        baseline_domains={},
        guard_cidrs=guard_cidrs,
        fetch_fn=lambda u, k: (ff_ips, 3.0, "ip"),
    )
    assert res_ff["verdict"] == "FILTERED"
    assert "friendly-fire" in res_ff["reason"]

    md = feed_scout.render_digest_markdown([res_pass], [res_dup], [], scanned_posts=10)
    assert "203.0.113.1" not in md
    assert "192.0.2.1" not in md


def test_find_stale_catalog_feeds():
    radar = {
        "feeds": {
            "items": [
                {"name": "dead_feed", "default_enabled": True, "status": "error", "freshness_hours": 10},
                {"name": "zombie_feed", "default_enabled": True, "status": "ok", "freshness_hours": 960},
                {"name": "hash_zombie", "default_enabled": True, "status": "ok", "freshness_hours": None, "unchanged_days": 15},
                {"name": "healthy_feed", "default_enabled": True, "status": "ok", "freshness_hours": 4},
                {"name": "disabled_dead", "default_enabled": False, "status": "error", "freshness_hours": 10},
                {"name": "disabled_stale", "default_enabled": False, "status": "ok", "freshness_hours": 2000},
            ],
            "history": [
                {
                    "date": f"2026-12-0{i}",
                    "per_feed_ok": {
                        "dead_feed": False,
                        "zombie_feed": True,
                        "hash_zombie": True,
                        "healthy_feed": True,
                        "disabled_dead": False,
                        "disabled_stale": True,
                    },
                }
                for i in range(1, 7)
            ],
        }
    }
    stale = feed_scout.find_stale_catalog_feeds(radar)
    names = {s["name"] for s in stale}
    assert names == {"dead_feed", "zombie_feed", "hash_zombie"}


def test_yaml_files_valid():
    for rel in (
        "rejected_feeds.yaml",
        ".github/workflows/feed-scout.yml",
        ".github/workflows/feed-submission-bench.yml",
        ".github/ISSUE_TEMPLATE/submit-feed.yml",
    ):
        data = yaml.safe_load((_ROOT / rel).read_text(encoding="utf-8"))
        assert isinstance(data, dict) and data, f"Invalid YAML in {rel}"


def test_parse_rss_feed_mastodon_and_bluesky_item_format():
    xml_text = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0">
      <channel>
        <title>Mastodon #threatintel</title>
        <item>
          <title>New IOC list</title>
          <link>https://mastodon.social/@sec/12345</link>
          <description>&lt;p&gt;Fresh feed: https://raw.githubusercontent.com/sec/feed/main/ips.txt&lt;/p&gt;</description>
        </item>
      </channel>
    </rss>"""
    posts = feed_scout.parse_rss_feed(xml_text, "Mastodon (#threatintel)")
    assert len(posts) == 1
    assert posts[0]["source"] == "Mastodon (#threatintel)"
    assert posts[0]["direct_urls"] == ["https://raw.githubusercontent.com/sec/feed/main/ips.txt"]


def test_parse_pullpush_submissions_vendor_subreddits():
    data = {
        "data": [
            {
                "title": "Community FortiGate EDL blocklist",
                "selftext": "We use https://raw.githubusercontent.com/netsec-test/edl/main/scanners.txt",
                "url": "https://www.reddit.com/r/fortinet/comments/xyz/edl/",
                "permalink": "/r/fortinet/comments/xyz/edl/",
            },
            {
                "title": "Question about pfBlockerNG",
                "selftext": "No links here",
                "url": "https://www.reddit.com/r/pfsense/comments/111/q/",
                "permalink": "/r/pfsense/comments/111/q/",
            },
        ]
    }
    posts = feed_scout.parse_pullpush_submissions(data, "fortinet")
    assert len(posts) == 1
    assert posts[0]["source"] == "r/fortinet"
    assert posts[0]["post_url"] == "https://www.reddit.com/r/fortinet/comments/xyz/edl/"
    assert posts[0]["direct_urls"] == ["https://raw.githubusercontent.com/netsec-test/edl/main/scanners.txt"]


def test_extract_candidate_urls_ignores_tags_and_blog_articles():
    text = (
        "https://mastodon.social/tags/threatintel "
        "https://infosec.exchange/tags/ThreatIntel "
        "https://intel.threadlinqs.com/threat/TL-2026-7565?utm_source=mastodon "
        "https://raw.githubusercontent.com/example/ioc/main/tags/list.txt "
        "https://example.org/lists/c2.csv"
    )
    direct, repos = feed_scout.extract_candidate_urls(text)
    assert direct == [
        "https://example.org/lists/c2.csv",
    ]
    assert repos == []
