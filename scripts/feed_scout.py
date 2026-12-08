#!/usr/bin/env python3
"""Community Feed Scout & Submission Benchmarker.

Discovers candidate free, keyless threat feeds from public social/community
sources (Bluesky, infosec.exchange Mastodon, vendor & security subreddits via
RSS, Hacker News Algolia, and GitHub Search), benchmarks them against the
live feed_catalog.yaml corpus and Ownership Guard, and detects stale or failing
catalog feeds from radar.json.

Also supports single-URL benchmarking (--benchmark-url) for community issue
submissions. Emits aggregate metrics only, never raw indicators.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import html
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any
from urllib.parse import quote_plus, urlparse
import xml.etree.ElementTree as ET

import requests
import yaml

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
_SCRIPTS_DIR = Path(__file__).resolve().parent
for _p in (str(_SRC_DIR), str(_SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


USER_AGENT = "threat-feed-me-feed-scout/1.0 (+https://github.com/alexlinos/threat-feed-me)"
SOCIAL_TIMEOUT = 15

VENDOR_SUBREDDITS = (
    "fortinet",
    "paloaltonetworks",
    "pfsense",
    "OPNsenseFirewall",
    "Ubiquiti",
    "sophos",
    "pihole",
)
SECURITY_SUBREDDITS = (
    "blueteamsec",
    "netsec",
    "cybersecurity",
)

MIN_COUNT = 50
MIN_UNIQUE_PCT = 15.0
MAX_FRIENDLY_FIRE_PCT = 5.0

_URL_RE = re.compile(r"https://[^\s<>'\"\)\]]+", re.IGNORECASE)
_FEED_EXTS = (".txt", ".csv", ".ipv4", ".ipv6", ".list", ".domains", ".ioc")
_RAW_HOSTS = ("raw.githubusercontent.com", "gist.githubusercontent.com")
_GH_REPO_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
_EXCLUDED_GITHUB_OWNERS = {"alexlinos"}


def _clean_url(url: str) -> str:
    return url.rstrip(".,;:!?)\"'")


def extract_candidate_urls(text: str) -> tuple[list[str], list[str]]:
    """Extract (direct_feed_urls, github_repo_urls) from arbitrary post text."""
    direct: list[str] = []
    repos: list[str] = []
    seen_d: set[str] = set()
    seen_r: set[str] = set()
    unescaped = html.unescape(text or "")

    for raw in _URL_RE.findall(unescaped):
        url = _clean_url(raw)
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        path_lower = path.lower()

        m_repo = _GH_REPO_RE.match(f"https://{host}{path}")
        if m_repo and host == "github.com":
            owner, repo = m_repo.group(1), m_repo.group(2)
            if owner.lower() not in _EXCLUDED_GITHUB_OWNERS and repo.lower() not in ("issues", "pull", "topics"):
                canonical = f"https://github.com/{owner}/{repo}"
                if canonical not in seen_r:
                    seen_r.add(canonical)
                    repos.append(canonical)
            continue

        is_raw = host in _RAW_HOSTS
        has_ext = any(path_lower.endswith(ext) for ext in _FEED_EXTS)
        if "/tags/" not in path_lower and (is_raw or has_ext):
            if url not in seen_d:
                seen_d.add(url)
                direct.append(url)

    return direct, repos


def parse_rss_feed(xml_text: str, source_name: str) -> list[dict[str, Any]]:
    """Parse Atom or RSS 2.0 XML into candidate post records."""
    posts: list[dict[str, Any]] = []
    try:
        root = ET.fromstring((xml_text or "").strip())
    except ET.ParseError:
        return posts

    ns = {"atom": "http://www.w3.org/2005/Atom"}
    entries = root.findall("atom:entry", ns)
    if not entries:
        entries = root.findall("entry")
    if entries:
        for entry in entries:
            title_el = entry.find("atom:title", ns)
            if title_el is None:
                title_el = entry.find("title")
            link_el = entry.find("atom:link", ns)
            if link_el is None:
                link_el = entry.find("link")
            content_el = entry.find("atom:content", ns)
            if content_el is None:
                content_el = entry.find("content")
            title = (title_el.text or "").strip() if title_el is not None else ""
            post_url = link_el.attrib.get("href", "") if link_el is not None else ""
            body = (content_el.text or "") if content_el is not None else ""
            direct, repos = extract_candidate_urls(f"{title}\n{body}")
            if direct or repos:
                posts.append({
                    "source": source_name,
                    "title": title[:120],
                    "post_url": post_url,
                    "direct_urls": direct,
                    "repo_urls": repos,
                })
        return posts

    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        post_url = (item.findtext("link") or "").strip()
        body = item.findtext("description") or ""
        direct, repos = extract_candidate_urls(f"{title}\n{body}")
        if direct or repos:
            posts.append({
                "source": source_name,
                "title": title[:120],
                "post_url": post_url,
                "direct_urls": direct,
                "repo_urls": repos,
            })
    return posts


def parse_reddit_rss(xml_text: str, subreddit: str) -> list[dict[str, Any]]:
    """Backwards-compatible wrapper around parse_rss_feed for subreddit RSS."""
    return parse_rss_feed(xml_text, f"r/{subreddit}")


def parse_pullpush_submissions(data: Any, subreddit: str) -> list[dict[str, Any]]:
    """Parse PullPush Reddit submission search JSON into candidate post records."""
    posts: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return posts
    for item in data.get("data") or []:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()
        selftext = str(item.get("selftext") or "")
        ext_url = str(item.get("url") or "")
        permalink = str(item.get("permalink") or "")
        post_url = f"https://www.reddit.com{permalink}" if permalink.startswith("/") else ext_url
        direct, repos = extract_candidate_urls(f"{title}\n{ext_url}\n{selftext}")
        if direct or repos:
            posts.append({
                "source": f"r/{subreddit}",
                "title": title[:120],
                "post_url": post_url,
                "direct_urls": direct,
                "repo_urls": repos,
            })
    return posts


def load_known_and_rejected(
    feed_catalog_path: Path,
    rejected_path: Path | None,
) -> tuple[set[str], list[str]]:
    known: set[str] = set()
    if feed_catalog_path.exists():
        data = yaml.safe_load(feed_catalog_path.read_text(encoding="utf-8")) or {}
        for f in data.get("feeds") or []:
            if isinstance(f, dict) and f.get("url"):
                known.add(str(f["url"]).strip().lower())

    rejected: list[str] = []
    if rejected_path and rejected_path.exists():
        rdata = yaml.safe_load(rejected_path.read_text(encoding="utf-8")) or {}
        for item in rdata.get("rejected") or []:
            if isinstance(item, dict) and item.get("substring"):
                rejected.append(str(item["substring"]).strip().lower())
    return known, rejected


def is_known_or_rejected(
    url: str,
    known_urls: set[str],
    rejected_substrings: list[str],
) -> bool:
    low = url.strip().lower()
    if low in known_urls:
        return True
    return any(sub in low for sub in rejected_substrings)


def _http_get_json(url: str, headers: dict[str, str] | None = None, timeout: int = SOCIAL_TIMEOUT) -> Any:
    hdrs = {"User-Agent": USER_AGENT, **(headers or {})}
    resp = requests.get(url, headers=hdrs, timeout=timeout)
    resp.raise_for_status()
    return resp.json()


def _http_get_text(url: str, headers: dict[str, str] | None = None, timeout: int = SOCIAL_TIMEOUT) -> str:
    hdrs = {"User-Agent": USER_AGENT, **(headers or {})}
    resp = requests.get(url, headers=hdrs, timeout=timeout)
    resp.raise_for_status()
    return resp.text


BLUESKY_HANDLES = (
    "sansisc.bsky.social",
    "threatintel.bsky.social",
    "vxunderground.bsky.social",
)


def scout_bluesky() -> list[dict[str, Any]]:
    posts: list[dict[str, Any]] = []
    for handle in BLUESKY_HANDLES:
        try:
            xml_text = _http_get_text(f"https://bsky.app/profile/{handle}/rss")
            posts.extend(parse_rss_feed(xml_text, f"Bluesky (@{handle})"))
        except Exception as exc:
            print(f"WARN bluesky ({handle}): {exc}", file=sys.stderr)
    return posts


def scout_mastodon() -> list[dict[str, Any]]:
    posts: list[dict[str, Any]] = []
    for tag in ("threatintel", "ioc", "blocklist"):
        try:
            xml_text = _http_get_text(f"https://mastodon.social/tags/{tag}.rss")
            posts.extend(parse_rss_feed(xml_text, f"Mastodon (#{tag})"))
        except Exception as exc:
            print(f"WARN mastodon ({tag}): {exc}", file=sys.stderr)
    return posts


def scout_reddit() -> list[dict[str, Any]]:
    posts: list[dict[str, Any]] = []
    since_epoch = int((datetime.now(timezone.utc) - timedelta(days=30)).timestamp())
    for sub in (*VENDOR_SUBREDDITS, *SECURITY_SUBREDDITS):
        queries = ("blocklist", "EDL") if sub in ("fortinet", "paloaltonetworks") else ("blocklist",)
        for q in queries:
            try:
                url = (
                    f"https://api.pullpush.io/reddit/search/submission/"
                    f"?subreddit={sub}&q={quote_plus(q)}&after={since_epoch}&size=10"
                )
                data = _http_get_json(url, timeout=25)
                posts.extend(parse_pullpush_submissions(data, sub))
                time.sleep(0.5)
            except Exception as exc:
                print(f"WARN reddit (r/{sub}, {q}): {exc}", file=sys.stderr)
    return posts


def scout_security_rss() -> list[dict[str, Any]]:
    posts: list[dict[str, Any]] = []
    sources = (
        ("Lobste.rs", "https://lobste.rs/t/security.rss"),
        ("SANS ISC", "https://isc.sans.edu/rssfeed.xml"),
    )
    for label, url in sources:
        try:
            xml_text = _http_get_text(url)
            posts.extend(parse_rss_feed(xml_text, label))
        except Exception as exc:
            print(f"WARN {label}: {exc}", file=sys.stderr)
    return posts


def scout_hackernews() -> list[dict[str, Any]]:
    posts: list[dict[str, Any]] = []
    try:
        q = quote_plus("blocklist threat feed ioc")
        url = f"https://hn.algolia.com/api/v1/search_by_date?query={q}&tags=story&hitsPerPage=20"
        data = _http_get_json(url)
        for hit in data.get("hits") or []:
            story_url = str(hit.get("url") or "")
            title = str(hit.get("title") or "")
            oid = str(hit.get("objectID") or "")
            direct, repos = extract_candidate_urls(f"{title}\n{story_url}")
            if direct or repos:
                posts.append({
                    "source": "Hacker News",
                    "title": title[:120],
                    "post_url": f"https://news.ycombinator.com/item?id={oid}" if oid else story_url,
                    "direct_urls": direct,
                    "repo_urls": repos,
                })
    except Exception as exc:
        print(f"WARN hackernews: {exc}", file=sys.stderr)
    return posts


def _github_headers(token: str | None) -> dict[str, str]:
    hdrs = {"Accept": "application/vnd.github+json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    return hdrs


def scout_github_repos(token: str | None = None) -> list[dict[str, Any]]:
    posts: list[dict[str, Any]] = []
    since = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")
    hdrs = _github_headers(token)
    for topic in ("blocklist", "threat-intelligence", "ioc"):
        try:
            url = (
                "https://api.github.com/search/repositories"
                f"?q=topic:{topic}+pushed:>={since}&sort=updated&order=desc&per_page=8"
            )
            data = _http_get_json(url, headers=hdrs)
            for repo in data.get("items") or []:
                full_name = str(repo.get("full_name") or "")
                html_url = str(repo.get("html_url") or "")
                if not full_name or full_name.lower().startswith("alexlinos/"):
                    continue
                posts.append({
                    "source": "GitHub Search",
                    "title": f"{full_name}: {str(repo.get('description') or '')[:80]}",
                    "post_url": html_url,
                    "direct_urls": [],
                    "repo_urls": [html_url],
                    "license": ((repo.get("license") or {}).get("spdx_id") or "unknown"),
                })
        except Exception as exc:
            print(f"WARN github ({topic}): {exc}", file=sys.stderr)
    return posts


def expand_github_repo(repo_url: str, token: str | None = None) -> tuple[list[str], dict[str, str]]:
    """Inspect a GitHub repo for raw feed files and metadata (license, pushed_at)."""
    m = _GH_REPO_RE.match(repo_url.strip())
    if not m:
        return [], {}
    owner, repo = m.group(1), m.group(2)
    hdrs = _github_headers(token)
    try:
        meta = _http_get_json(f"https://api.github.com/repos/{owner}/{repo}", headers=hdrs)
        branch = str(meta.get("default_branch") or "main")
        lic = ((meta.get("license") or {}).get("spdx_id") or "unknown")
        pushed = str(meta.get("pushed_at") or "")[:10]
        tree = _http_get_json(
            f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1",
            headers=hdrs,
        )
        raw_urls: list[str] = []
        for node in tree.get("tree") or []:
            if node.get("type") != "blob":
                continue
            path = str(node.get("path") or "")
            low = path.lower()
            if any(low.endswith(ext) for ext in _FEED_EXTS) and "readme" not in low and "license" not in low:
                raw_urls.append(f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}")
            if len(raw_urls) >= 5:
                break
        return raw_urls, {"license": lic, "pushed_at": pushed}
    except Exception:
        return [], {}


def _probe_baseline_feeds(feed_catalog_path: Path, timeout: int = 20) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    import build_radar

    catalog_feeds = build_radar._select_public_feeds(feed_catalog_path)
    ip_sets: dict[str, set[str]] = {}
    domain_sets: dict[str, set[str]] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(build_radar._probe_one_feed, f, timeout): f for f in catalog_feeds}
        for fut in as_completed(futures):
            row, values = fut.result()
            if row["status"] != "ok" or not values:
                continue
            if row["kind"] == "domain":
                domain_sets[row["name"]] = values
            else:
                ip_sets[row["name"]] = values
    return ip_sets, domain_sets


def _load_guard_cidrs(guard_json_path: Path | None) -> list[str]:
    from threatfeedme.ownership_guard import BAKED_VENDORS

    seen: set[str] = set()
    out: list[str] = []
    for vals in BAKED_VENDORS.values():
        for v in vals:
            if v not in seen:
                seen.add(v)
                out.append(v)
    if guard_json_path and guard_json_path.exists():
        try:
            doc = json.loads(guard_json_path.read_text(encoding="utf-8"))
            for vals in (doc.get("vendors") or {}).values():
                for v in vals or ():
                    s = str(v).strip()
                    if s and s not in seen:
                        seen.add(s)
                        out.append(s)
        except (OSError, ValueError):
            pass
    return out


def benchmark_candidate(
    url: str,
    kind: str,
    baseline_ips: dict[str, set[str]],
    baseline_domains: dict[str, set[str]],
    guard_cidrs: list[str],
    fetch_fn: Any = None,
) -> dict[str, Any]:
    """Benchmark a candidate URL against baseline feeds and Ownership Guard."""
    import build_radar
    from threatfeedme.feed_ingestor import FeedIngestor
    from threatfeedme.models import FeedSource
    from threatfeedme.ownership_guard import _IntervalIndex, _parse_range_bounds

    result: dict[str, Any] = {
        "url": url,
        "kind": kind,
        "status": "error",
        "verdict": "FILTERED",
        "reason": "",
        "count": 0,
        "unique_count": 0,
        "unique_pct": 0.0,
        "top_overlap": None,
        "friendly_fire_count": 0,
        "friendly_fire_pct": 0.0,
        "freshness_hours": None,
    }

    def _run_fetch(target_kind: str) -> tuple[set[str], float | None]:
        feed = FeedSource(
            name="scout_candidate",
            url=url,
            feed_type="threat_intel",
            indicator_kind=target_kind,
            enabled=True,
        )
        ingestor = FeedIngestor(build_radar._NoCacheDB(), allow_private_urls=False)
        orig = ingestor._fetch_url
        ingestor._fetch_url = lambda f, _t=20: orig(f, timeout=_t)
        items = ingestor.fetch_feed(feed)
        vals = {
            (i.get("cidr") or i.get("ip") or "").strip()
            for i in (items or [])
            if isinstance(i, dict) and (i.get("cidr") or i.get("ip"))
        }
        validators = getattr(ingestor, "_pending_validators", None)
        last_mod = validators[1] if isinstance(validators, tuple) and len(validators) >= 2 else None
        fresh = build_radar._parse_freshness_hours(last_mod, time.time())
        return vals, fresh

    try:
        if fetch_fn is not None:
            values, fresh_hours, detected_kind = fetch_fn(url, kind)
        else:
            if kind == "auto":
                values, fresh_hours = _run_fetch("ip")
                detected_kind = "ip"
                if len(values) < 10:
                    dom_vals, dom_fresh = _run_fetch("domain")
                    if len(dom_vals) > len(values):
                        values, fresh_hours, detected_kind = dom_vals, dom_fresh, "domain"
            else:
                values, fresh_hours = _run_fetch(kind)
                detected_kind = kind
    except Exception as exc:
        result["reason"] = f"fetch failed: {str(exc).splitlines()[0][:100]}"
        return result

    result["kind"] = detected_kind
    result["status"] = "ok"
    result["count"] = len(values)
    result["freshness_hours"] = fresh_hours

    if len(values) < MIN_COUNT:
        result["reason"] = f"too small ({len(values)} entries, min {MIN_COUNT})"
        return result

    baseline = baseline_domains if detected_kind == "domain" else baseline_ips
    others_union: set[str] = set()
    best_feed: str | None = None
    best_pct = 0.0
    for b_name, b_set in baseline.items():
        shared = len(values & b_set)
        if shared > 0:
            others_union |= (values & b_set)
            pct = round(100.0 * shared / len(values), 1)
            if pct > best_pct:
                best_pct = pct
                best_feed = b_name

    unique_count = len(values - others_union)
    unique_pct = round(100.0 * unique_count / len(values), 1)
    result["unique_count"] = unique_count
    result["unique_pct"] = unique_pct
    if best_feed is not None:
        result["top_overlap"] = {"feed": best_feed, "pct": best_pct}

    ff_count = 0
    if detected_kind == "ip" and guard_cidrs:
        by_ver: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
        for c in guard_cidrs:
            p = _parse_range_bounds(c)
            if p:
                by_ver[p[0]].append((p[1], p[2], "guard"))
        idx_map = {4: _IntervalIndex(by_ver[4]), 6: _IntervalIndex(by_ver[6])}
        for val in values:
            p = _parse_range_bounds(val)
            if p and idx_map[p[0]].find_overlap(p[1], p[2]) is not None:
                ff_count += 1
    ff_pct = round(100.0 * ff_count / len(values), 2)
    result["friendly_fire_count"] = ff_count
    result["friendly_fire_pct"] = ff_pct

    if unique_pct < MIN_UNIQUE_PCT:
        result["reason"] = f"redundant ({unique_pct}% unique, min {MIN_UNIQUE_PCT}%)"
        return result
    if ff_pct >= MAX_FRIENDLY_FIRE_PCT:
        result["reason"] = f"high friendly-fire ({ff_pct}%, max {MAX_FRIENDLY_FIRE_PCT}%)"
        return result

    result["verdict"] = "PASS"
    result["reason"] = "meets size, uniqueness, and friendly-fire thresholds"
    return result


def find_stale_catalog_feeds(radar_doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Flag enabled catalog feeds that are persistently failing or stale."""
    feeds = radar_doc.get("feeds") or {}
    items = feeds.get("items") or []
    history = (feeds.get("history") or [])[-7:]
    stale: list[dict[str, Any]] = []

    for item in items:
        name = str(item.get("name") or "")
        if not item.get("default_enabled"):
            continue
        err_days = sum(
            1 for h in history
            if (h.get("per_feed_ok") or {}).get(name) is False
        )
        fresh_h = item.get("freshness_hours")
        if err_days >= 5:
            stale.append({"name": name, "reason": f"failed {err_days}/{len(history)} recent daily checks"})
        elif fresh_h is not None and float(fresh_h) > 720.0:
            days = round(float(fresh_h) / 24.0)
            stale.append({"name": name, "reason": f"Last-Modified is {days} days old"})
        elif (item.get("unchanged_days") or 0) >= 14:
            stale.append({"name": name, "reason": f"content unchanged for {int(item['unchanged_days'])} days"})
    return stale


def render_digest_markdown(
    passed: list[dict[str, Any]],
    filtered: list[dict[str, Any]],
    stale: list[dict[str, Any]],
    scanned_posts: int,
) -> str:
    lines = ["# Weekly Community Feed Scout Digest", ""]
    lines.append(f"Scanned **{scanned_posts}** social/community posts across Bluesky, Mastodon, Reddit (vendor & security subreddits), Hacker News, and GitHub.")
    lines.append("")
    lines.append("## Passing Candidates")
    if not passed:
        lines.append("No new candidates passed all thresholds this week.")
    else:
        lines.append("| Feed URL | Kind | Entries | Unique % | Top Overlap | Friendly-Fire | Source | License |")
        lines.append("|---|---|---:|---:|---|---:|---|---|")
        for r in passed:
            ov = f"{r['top_overlap']['pct']}% in `{r['top_overlap']['feed']}`" if r.get("top_overlap") else "none"
            src = f"[{r.get('source', 'link')}]({r['post_url']})" if r.get("post_url") else r.get("source", "-")
            lines.append(
                f"| `{r['url']}` | {r['kind']} | {r['count']:,} | {r['unique_pct']}% | {ov} | "
                f"{r['friendly_fire_count']} ({r['friendly_fire_pct']}%) | {src} | {r.get('license', 'unknown')} |"
            )
    lines.append("")
    if filtered:
        lines.append(f"## Filtered Candidates ({len(filtered)})")
        for r in filtered[:15]:
            lines.append(f"- `{r['url']}`: {r['reason']}")
        lines.append("")
    lines.append("## Stale / Failing Catalog Feeds")
    if not stale:
        lines.append("All active catalog feeds are healthy and fresh.")
    else:
        for s in stale:
            lines.append(f"- `{s['name']}`: {s['reason']}")
    lines.append("")
    return "\n".join(lines)


def render_submission_markdown(res: dict[str, Any]) -> str:
    ov = f"{res['top_overlap']['pct']}% in `{res['top_overlap']['feed']}`" if res.get("top_overlap") else "none"
    fresh = f"{round(res['freshness_hours'], 1)}h ago" if res.get("freshness_hours") is not None else "unknown"
    lines = [
        f"### Feed Submission Benchmark: **{res['verdict']}**",
        "",
        f"- **URL:** `{res['url']}`",
        f"- **Kind:** `{res['kind']}`",
        f"- **Status:** `{res['status']}` ({res['reason']})",
        f"- **Parsed entries:** {res['count']:,}",
        f"- **Unique signal vs. active catalog:** {res['unique_count']:,} ({res['unique_pct']}%)",
        f"- **Top overlap:** {ov}",
        f"- **Ownership Guard Friendly-Fire:** {res['friendly_fire_count']} ({res['friendly_fire_pct']}%)",
        f"- **Freshness (`Last-Modified`):** {fresh}",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--feed-catalog", default=str(_REPO_ROOT / "feed_catalog.yaml"))
    ap.add_argument("--rejected", default=str(_REPO_ROOT / "rejected_feeds.yaml"))
    ap.add_argument("--radar-json", default=None)
    ap.add_argument("--guard-json", default=None)
    ap.add_argument("--max-candidates", type=int, default=25)
    ap.add_argument("--benchmark-url", default=None)
    ap.add_argument("--kind", default="auto", choices=("auto", "ip", "domain"))
    ap.add_argument("--out-md", default="scout-report.md")
    args = ap.parse_args(argv)

    feed_catalog_path = Path(args.feed_catalog)
    rejected_path = Path(args.rejected) if args.rejected else None
    guard_path = Path(args.guard_json) if args.guard_json else None
    guard_cidrs = _load_guard_cidrs(guard_path)
    baseline_ips, baseline_domains = _probe_baseline_feeds(feed_catalog_path)

    if args.benchmark_url:
        res = benchmark_candidate(
            url=args.benchmark_url.strip(),
            kind=args.kind,
            baseline_ips=baseline_ips,
            baseline_domains=baseline_domains,
            guard_cidrs=guard_cidrs,
        )
        md = render_submission_markdown(res)
        Path(args.out_md).write_text(md, encoding="utf-8")
        print(md)
        return 0

    known_urls, rejected_subs = load_known_and_rejected(feed_catalog_path, rejected_path)
    gh_token = os.environ.get("GITHUB_TOKEN")

    posts = (
        scout_bluesky()
        + scout_mastodon()
        + scout_reddit()
        + scout_security_rss()
        + scout_hackernews()
        + scout_github_repos(token=gh_token)
    )

    candidates: dict[str, dict[str, Any]] = {}
    for p in posts:
        for u in p.get("direct_urls") or ():
            if not is_known_or_rejected(u, known_urls, rejected_subs) and u not in candidates:
                candidates[u] = {
                    "url": u,
                    "source": p.get("source", ""),
                    "post_url": p.get("post_url", ""),
                    "license": p.get("license", "unknown"),
                }
        for repo_url in p.get("repo_urls") or ():
            raw_urls, meta = expand_github_repo(repo_url, token=gh_token)
            for u in raw_urls:
                if not is_known_or_rejected(u, known_urls, rejected_subs) and u not in candidates:
                    candidates[u] = {
                        "url": u,
                        "source": p.get("source", ""),
                        "post_url": p.get("post_url", ""),
                        "license": meta.get("license", p.get("license", "unknown")),
                    }

    to_bench = list(candidates.values())[:args.max_candidates]
    passed: list[dict[str, Any]] = []
    filtered: list[dict[str, Any]] = []
    for c in to_bench:
        res = benchmark_candidate(
            url=c["url"],
            kind="auto",
            baseline_ips=baseline_ips,
            baseline_domains=baseline_domains,
            guard_cidrs=guard_cidrs,
        )
        res.update(source=c["source"], post_url=c["post_url"], license=c["license"])
        if res["verdict"] == "PASS":
            passed.append(res)
        else:
            filtered.append(res)

    passed.sort(key=lambda r: (-r["unique_pct"], -r["count"]))
    stale: list[dict[str, Any]] = []
    if args.radar_json and Path(args.radar_json).exists():
        try:
            radar_doc = json.loads(Path(args.radar_json).read_text(encoding="utf-8"))
            stale = find_stale_catalog_feeds(radar_doc)
        except (OSError, ValueError):
            pass

    md = render_digest_markdown(passed[:5], filtered, stale, len(posts))
    Path(args.out_md).write_text(md, encoding="utf-8")
    print(f"feed-scout: {len(posts)} posts, {len(to_bench)} benchmarked, {len(passed)} passed, {len(stale)} stale")
    return 0


if __name__ == "__main__":
    sys.exit(main())
