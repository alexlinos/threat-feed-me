#!/usr/bin/env python3
"""Build the Threat Feed Me Radar observatory data (catalog/radar.json).

Generates aggregate public telemetry for docs/radar.html:
  1. Cloud & SaaS IP Observatory: current vendor counts, IPv4/IPv6 splits,
     30-day churn history from the infra-snapshots git log, and Ownership Guard
     protected-frontend coverage.
  2. Public Threat Feed Truth Index: live daily probe of the shipped keyless
     public threat feeds (HTTP health, entry counts, freshness, latency,
     pairwise overlap, and uniqueness %), plus a curated graveyard of retired
     feeds.

Privacy & redistribution contract:
  * Only aggregate counts, percentages, and sample vendor allow-list diffs
    (already public in snapshots/report.json) are emitted.
  * Raw threat indicators (IPs, CIDRs, domains) from threat feeds are held
    strictly in memory to compute overlap and are NEVER written to radar.json.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

import yaml

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from threatfeedme.feed_metadata import OUTDATED_FEEDS  # noqa: E402


SOURCE_TO_VENDOR: dict[str, str] = {
    "aws_ip_ranges": "AWS",
    "azure_service_tags": "Microsoft Azure",
    "m365_endpoints": "Microsoft 365 Worldwide",
    "m365_gcc_high": "Microsoft 365 US Gov GCC High",
    "m365_dod": "Microsoft 365 US Gov DoD",
    "m365_china": "Microsoft 365 China (21Vianet)",
    "gcp_cloud": "Google Cloud",
    "gcp_goog": "Google",
    "cloudflare_ips": "Cloudflare",
    "fastly_ips": "Fastly",
    "github_meta": "GitHub",
    "zoom_ips": "Zoom",
    "atlassian_ips": "Atlassian",
    "okta_ips": "Okta",
    "oci_ips": "Oracle Cloud",
    "digitalocean_ips": "DigitalOcean",
    "stripe_ips": "Stripe",
}

RETIRED_TOMBSTONE_FEEDS: frozenset[str] = OUTDATED_FEEDS

GRAVEYARD: list[dict[str, str]] = [
    {
        "name": "abuse.ch Feodo Tracker",
        "kind": "ip",
        "status": "retired",
        "note": "Botnet C2 IP blocklist discontinued upstream; replaced in catalog by ThreatFox & DShield.",
    },
    {
        "name": "abuse.ch SSLBL",
        "kind": "ip",
        "status": "retired",
        "note": "SSL Blacklist IP feed deprecated upstream.",
    },
    {
        "name": "Montysecurity C2-Tracker",
        "kind": "ip",
        "status": "stale",
        "note": "Repository archived / unmaintained; no longer updated upstream.",
    },
    {
        "name": "Botvrij.eu",
        "kind": "domain",
        "status": "stale",
        "note": "Public IOC lists stopped updating; removed from active recommendations.",
    },
    {
        "name": "Darklist.de",
        "kind": "ip",
        "status": "dead",
        "note": "Upstream host unreachable / discontinued.",
    },
    {
        "name": "joewein.net Domain Blacklist",
        "kind": "domain",
        "status": "stale",
        "note": "Domain blacklist frozen upstream since March 2024.",
    },
    {
        "name": "abuse.ch URLhaus (keyless hostfile)",
        "kind": "domain",
        "status": "retired",
        "note": "Legacy keyless export retired upstream (410 Gone); replaced by urlhaus_keyed.",
    },
    {
        "name": "abuse.ch ThreatFox (keyless CSV)",
        "kind": "ip",
        "status": "retired",
        "note": "Legacy keyless export retired upstream (410 Gone); replaced by threatfox_mirror.",
    },
    {
        "name": "BBcan177 Malicious Threats (MS-1)",
        "kind": "ip",
        "status": "stale",
        "note": "GitHub gist frozen upstream since December 2021; retired from default roster.",
    },
    {
        "name": "Cisco Talos / Snort IP Block List",
        "kind": "ip",
        "status": "stale",
        "note": "Sample Snort.org IP block list frozen upstream since May 2026; retired from active roster.",
    },
]


class _NoCacheDB:
    """Stateless stub satisfying FeedIngestor._fetch_url's cache lookup."""

    def get_feed_http_cache(self, _feed_name: str) -> tuple[None, None]:
        return None, None


def _read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def count_snapshot_entries(entries: list[str]) -> dict[str, int]:
    """Count IPv4 prefixes, IPv6 prefixes, and non-IP (URL/domain) entries."""
    v4 = 0
    v6 = 0
    urls = 0
    for raw in entries:
        val = raw.split("|")[-1].strip()
        if not val:
            continue
        try:
            net = ipaddress.ip_network(val, strict=False)
            if net.version == 4:
                v4 += 1
            else:
                v6 += 1
        except ValueError:
            urls += 1
    return {"v4": v4, "v6": v6, "urls": urls}


def count_unique_v4_ips(entries: list[str]) -> int:
    """Count unique IPv4 addresses covered by snapshot entries after interval merge."""
    intervals: list[tuple[int, int]] = []
    for raw in entries:
        val = str(raw).split("|")[-1].strip()
        if not val:
            continue
        try:
            net = ipaddress.ip_network(val, strict=False)
        except ValueError:
            continue
        if net.version == 4:
            intervals.append((int(net.network_address), int(net.broadcast_address)))
    if not intervals:
        return 0
    intervals.sort()
    cur_lo, cur_hi = intervals[0]
    total = 0
    for lo, hi in intervals[1:]:
        if lo <= cur_hi + 1:
            if hi > cur_hi:
                cur_hi = hi
        else:
            total += cur_hi - cur_lo + 1
            cur_lo, cur_hi = lo, hi
    total += cur_hi - cur_lo + 1
    return total


def _extract_date_str(fetched_at: str) -> str:
    """Extract YYYY-MM-DD from report.json's fetched_at or ISO timestamp."""
    if not fetched_at:
        return time.strftime("%Y-%m-%d", time.gmtime())
    return fetched_at.strip()[:10]


def load_git_report_history(
    repo_dir: Path | None,
    current_report: dict[str, Any],
    max_days: int = 30,
) -> list[tuple[str, dict[str, Any]]]:
    """Read daily snapshots/report.json commits from git history (oldest first).

    Deduplicates to the latest commit per UTC date and falls back to
    `current_report` when `repo_dir` is absent or has no git history.
    """
    by_date: dict[str, dict[str, Any]] = {}
    if repo_dir is not None and (repo_dir / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_dir), "log", "-n", str(max_days * 3),
                 "--format=%H %aI", "--", "snapshots/report.json"],
                capture_output=True, text=True, timeout=15, check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    parts = line.strip().split(None, 1)
                    if len(parts) != 2:
                        continue
                    commit_hash, iso_dt = parts
                    date_key = iso_dt[:10]
                    if date_key in by_date:
                        continue  # git log is newest-first; keep latest per date
                    show = subprocess.run(
                        ["git", "-C", str(repo_dir), "show",
                         f"{commit_hash}:snapshots/report.json"],
                        capture_output=True, text=True, timeout=15, check=False,
                    )
                    if show.returncode == 0:
                        try:
                            parsed = json.loads(show.stdout)
                            if isinstance(parsed, dict) and "sources" in parsed:
                                by_date[date_key] = parsed
                        except ValueError:
                            continue
        except (OSError, subprocess.SubprocessError):
            pass

    if current_report and isinstance(current_report.get("sources"), dict):
        cur_date = _extract_date_str(str(current_report.get("fetched_at", "")))
        by_date[cur_date] = current_report

    ordered_dates = sorted(by_date.keys())[-max_days:]
    return [(d, by_date[d]) for d in ordered_dates]


def _is_real_churn(row: dict[str, Any]) -> bool:
    """Return False for initial baseline seeds and >=100% format-migration alerts."""
    if row.get("baseline"):
        return False
    if row.get("alert") and float(row.get("pct_change") or 0.0) >= 100.0:
        return False
    return True


def build_cloud_section(
    snapshots_dir: Path,
    catalog_dir: Path,
    repo_dir: Path | None = None,
    history_days: int = 30,
) -> dict[str, Any]:
    """Build Panel 1 (Cloud & SaaS IP Observatory) from snapshots + catalog."""
    report = _read_json(snapshots_dir / "report.json")
    sources_report: dict[str, dict[str, Any]] = report.get("sources") or {}
    catalog = _read_json(catalog_dir / "catalog.json")
    guard = _read_json(catalog_dir / "ownership_guard.json")

    vendor_docs: dict[str, str] = {}
    for v_name, v_meta in (catalog.get("vendors") or {}).items():
        if isinstance(v_meta, dict) and v_meta.get("docs"):
            vendor_docs[v_name] = str(v_meta["docs"])

    lists_per_vendor: dict[str, int] = {}
    for item in catalog.get("lists") or []:
        if isinstance(item, dict) and item.get("vendor"):
            v_name = str(item["vendor"])
            lists_per_vendor[v_name] = lists_per_vendor.get(v_name, 0) + 1

    history_rows = load_git_report_history(repo_dir, report, max_days=history_days)
    dates = [d for d, _ in history_rows]
    total_added: list[int] = []
    total_removed: list[int] = []
    total_v4_ips_added: list[int | None] = []
    total_v4_ips_removed: list[int | None] = []
    top_movers: list[list[dict[str, Any]]] = []
    per_source_deltas: dict[str, list[int]] = {}
    per_source_changes: dict[str, list[dict[str, Any]]] = {}
    recent_events: list[dict[str, Any]] = []

    for date_str, rep in history_rows:
        srcs = rep.get("sources") or {}
        day_add = 0
        day_rem = 0
        day_v4_add = 0
        day_v4_rem = 0
        has_v4_day = False
        movers: list[dict[str, Any]] = []
        for src_name, row in srcs.items():
            if not isinstance(row, dict):
                continue
            if not _is_real_churn(row):
                per_source_deltas.setdefault(src_name, []).append(0)
                continue
            added = int(row.get("added") or 0)
            removed = int(row.get("removed") or 0)
            day_add += added
            day_rem += removed
            if row.get("v4_ips_added") is not None:
                has_v4_day = True
                day_v4_add += int(row.get("v4_ips_added") or 0)
                day_v4_rem += int(row.get("v4_ips_removed") or 0)
            churn = added + removed
            per_source_deltas.setdefault(src_name, []).append(churn)
            if churn > 0:
                vendor_name = SOURCE_TO_VENDOR.get(src_name, src_name)
                add_s = list(row.get("added_sample") or [])[:5]
                rem_s = list(row.get("removed_sample") or [])[:5]
                pct_val = float(row.get("pct_change") or 0.0)
                v4_add = int(row["v4_ips_added"]) if row.get("v4_ips_added") is not None else None
                v4_rem = int(row["v4_ips_removed"]) if row.get("v4_ips_removed") is not None else None
                v4_pct = float(row["v4_ip_pct_change"]) if row.get("v4_ip_pct_change") is not None else None
                v6_pct = float(row["v6_space_pct_change"]) if row.get("v6_space_pct_change") is not None else None
                reagg = bool(row.get("reaggregation_only", False))
                w_cnt = int(row.get("widened_count") or 0)
                w_sample = list(row.get("widened_sample") or [])[:5]
                movers.append({
                    "vendor": vendor_name,
                    "source": src_name,
                    "added": added,
                    "removed": removed,
                    "churn": churn,
                })
                per_source_changes.setdefault(src_name, []).append({
                    "date": date_str,
                    "added": added,
                    "removed": removed,
                    "pct_change": pct_val,
                    "added_sample": add_s,
                    "removed_sample": rem_s,
                    "v4_ips_added": v4_add,
                    "v4_ips_removed": v4_rem,
                    "v4_ip_pct_change": v4_pct,
                    "v6_space_pct_change": v6_pct,
                    "reaggregation_only": reagg,
                    "widened_count": w_cnt,
                    "widened_sample": w_sample,
                })
                recent_events.append({
                    "date": date_str,
                    "vendor": vendor_name,
                    "source": src_name,
                    "added": added,
                    "removed": removed,
                    "pct_change": pct_val,
                    "status": "alert" if row.get("alert") else str(row.get("status") or "ok"),
                    "added_sample": add_s,
                    "removed_sample": rem_s,
                    "v4_ips_added": v4_add,
                    "v4_ips_removed": v4_rem,
                    "v4_ip_pct_change": v4_pct,
                    "v6_space_pct_change": v6_pct,
                    "reaggregation_only": reagg,
                    "widened_count": w_cnt,
                    "widened_sample": w_sample,
                })
        # Pad any source missing from this historical day
        for src_name, deltas in per_source_deltas.items():
            if len(deltas) < len(total_added) + 1:
                deltas.append(0)
        total_added.append(day_add)
        total_removed.append(day_rem)
        total_v4_ips_added.append(day_v4_add if has_v4_day else None)
        total_v4_ips_removed.append(day_v4_rem if has_v4_day else None)
        movers.sort(key=lambda m: (-m["churn"], m["vendor"]))
        top_movers.append(movers[:3])

    recent_events.sort(key=lambda e: (e["date"], e["added"] + e["removed"]), reverse=True)
    recent_events = recent_events[:20]

    # Build vendor rows from union of report sources and known snapshot files
    all_sources = list(dict.fromkeys(
        list(sources_report.keys())
        + [s for s in SOURCE_TO_VENDOR if (snapshots_dir / f"{s}.json").exists()]
    ))

    vendors: list[dict[str, Any]] = []
    total_v4 = 0
    total_v6 = 0
    total_v4_ips = 0
    total_urls = 0
    changed_today = 0
    alerts_today = 0

    for src_name in all_sources:
        snap = _read_json(snapshots_dir / f"{src_name}.json")
        entries = snap.get("entries") or []
        counts = count_snapshot_entries(entries)
        v4_ips_total = count_unique_v4_ips(entries)
        rep_row = sources_report.get(src_name) or {}

        vendor_name = SOURCE_TO_VENDOR.get(src_name, src_name)
        prefixes_total = counts["v4"] + counts["v6"]
        if prefixes_total == 0 and rep_row.get("count"):
            prefixes_total = int(rep_row["count"])

        total_v4 += counts["v4"]
        total_v6 += counts["v6"]
        total_v4_ips += v4_ips_total
        total_urls += counts["urls"]

        added = int(rep_row.get("added") or 0)
        removed = int(rep_row.get("removed") or 0)
        if (added or removed) and _is_real_churn(rep_row):
            changed_today += 1
        is_alert = bool(rep_row.get("alert"))
        if is_alert:
            alerts_today += 1

        raw_status = str(rep_row.get("status") or "ok")
        status = "alert" if is_alert else ("error" if raw_status != "ok" else "ok")

        deltas = per_source_deltas.get(src_name) or (
            [added + removed if _is_real_churn(rep_row) else 0] if dates else []
        )
        if len(deltas) < len(dates):
            deltas = [0] * (len(dates) - len(deltas)) + deltas
        deltas = deltas[-history_days:]

        changes_newest = list(reversed(per_source_changes.get(src_name, [])))[:5]
        last_ch = changes_newest[0] if changes_newest else None

        vendors.append({
            "source": src_name,
            "vendor": vendor_name,
            "status": status,
            "status_detail": raw_status,
            "alert": is_alert,
            "alert_reasons": list(rep_row.get("alert_reasons") or []),
            "lists_count": lists_per_vendor.get(vendor_name, 0),
            "prefixes_total": prefixes_total,
            "v4_count": counts["v4"],
            "v6_count": counts["v6"],
            "v4_ips_total": v4_ips_total,
            "url_count": counts["urls"],
            "added": added,
            "removed": removed,
            "pct_change": float(rep_row.get("pct_change") or 0.0),
            "min_v4_prefix": rep_row.get("min_v4_prefix"),
            "min_v6_prefix": rep_row.get("min_v6_prefix"),
            "fetched_at": snap.get("fetched_at") or report.get("fetched_at") or "",
            "docs": vendor_docs.get(vendor_name, ""),
            "added_sample": list(rep_row.get("added_sample") or [])[:5],
            "removed_sample": list(rep_row.get("removed_sample") or [])[:5],
            "last_change_date": last_ch["date"] if last_ch else None,
            "last_change_added": last_ch["added"] if last_ch else 0,
            "last_change_removed": last_ch["removed"] if last_ch else 0,
            "last_change_pct": last_ch["pct_change"] if last_ch else 0.0,
            "last_change_added_sample": last_ch["added_sample"] if last_ch else [],
            "last_change_removed_sample": last_ch["removed_sample"] if last_ch else [],
            "last_change_v4_ips_added": last_ch["v4_ips_added"] if last_ch else None,
            "last_change_v4_ips_removed": last_ch["v4_ips_removed"] if last_ch else None,
            "last_change_reaggregation_only": bool(last_ch["reaggregation_only"]) if last_ch else False,
            "last_change_widened_count": int(last_ch["widened_count"]) if last_ch else 0,
            "last_change_widened_sample": list(last_ch["widened_sample"]) if last_ch else [],
            "recent_changes": changes_newest,
            "total_30d_churn": sum(deltas),
            "daily_deltas": deltas,
        })

    vendors.sort(key=lambda v: (-v["prefixes_total"], v["vendor"]))

    guard_vendors_raw = guard.get("vendors") or {}
    guard_vendors = {str(k): len(v) for k, v in sorted(guard_vendors_raw.items()) if isinstance(v, list)}
    guard_total = sum(guard_vendors.values())

    return {
        "summary": {
            "vendors_count": len(vendors),
            "lists_count": len(catalog.get("lists") or []),
            "total_prefixes": total_v4 + total_v6,
            "total_v4": total_v4,
            "total_v6": total_v6,
            "total_v4_ips": total_v4_ips,
            "total_urls": total_urls,
            "changed_today": changed_today,
            "alerts_today": alerts_today,
            "last_fetched_at": report.get("fetched_at") or "",
            "ownership_guard_prefixes": guard_total,
            "ownership_guard_vendors": len(guard_vendors),
        },
        "vendors": vendors,
        "history": {
            "dates": dates,
            "total_added": total_added,
            "total_removed": total_removed,
            "total_v4_ips_added": total_v4_ips_added,
            "total_v4_ips_removed": total_v4_ips_removed,
            "top_movers": top_movers,
        },
        "recent_events": recent_events,
        "ownership_guard": {
            "generated_at": guard.get("generated_at") or "",
            "total_prefixes": guard_total,
            "vendors": guard_vendors,
        },
    }


def compute_feed_overlap(
    sets_by_feed: dict[str, set[str]],
    feed_meta: dict[str, dict[str, Any]] | None = None,
    max_matrix: int = 16,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Compute per-feed uniqueness and pairwise overlap matrix.

    Pure function over in-memory indicator sets. Emits aggregate counts and
    percentages only, never raw indicator strings.
    """
    per_feed: dict[str, dict[str, Any]] = {}
    non_empty = {name: s for name, s in sets_by_feed.items() if s}

    for name, my_set in sets_by_feed.items():
        total = len(my_set)
        if total == 0:
            per_feed[name] = {
                "unique_count": 0,
                "unique_pct": 0.0,
                "shared_pct": 0.0,
                "top_overlaps": [],
            }
            continue
        others_union: set[str] = set()
        overlaps: list[dict[str, Any]] = []
        for other_name, other_set in non_empty.items():
            if other_name == name:
                continue
            shared = len(my_set & other_set)
            if shared > 0:
                others_union |= (my_set & other_set)
                overlaps.append({
                    "feed": other_name,
                    "shared": shared,
                    "pct_of_self": round(100.0 * shared / total, 1),
                })
        overlaps.sort(key=lambda o: (-o["pct_of_self"], -o["shared"], o["feed"]))
        unique_count = total - len(others_union)
        unique_pct = round(100.0 * unique_count / total, 1)
        per_feed[name] = {
            "unique_count": unique_count,
            "unique_pct": unique_pct,
            "shared_pct": round(100.0 - unique_pct, 1),
            "top_overlaps": overlaps[:3],
        }

    meta = feed_meta or {}
    matrix_names = sorted(
        non_empty.keys(),
        key=lambda n: (
            not bool(meta.get(n, {}).get("default_enabled", True)),
            -len(non_empty[n]),
            n,
        ),
    )[:max_matrix]

    rows: list[list[float]] = []
    for row_name in matrix_names:
        r_set = non_empty[row_name]
        r_len = len(r_set)
        row_vals: list[float] = []
        for col_name in matrix_names:
            if row_name == col_name:
                row_vals.append(100.0)
            else:
                shared = len(r_set & non_empty[col_name])
                row_vals.append(round(100.0 * shared / r_len, 1))
        rows.append(row_vals)

    return per_feed, {"feeds": matrix_names, "rows": rows}


def _parse_freshness_hours(last_modified: str | None, now_ts: float) -> float | None:
    if not last_modified:
        return None
    try:
        dt = parsedate_to_datetime(last_modified)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        hours = (now_ts - dt.timestamp()) / 3600.0
        return round(max(0.0, hours), 1)
    except (TypeError, ValueError, OverflowError):
        return None


def _parse_spamhaus_metadata_hours(body: str, now_ts: float | None = None) -> float | None:
    """Return age in hours from Spamhaus NDJSON metadata line, or None."""
    now = time.time() if now_ts is None else now_ts
    for raw in reversed((body or "").splitlines()):
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict) and obj.get("type") == "metadata":
            ts = obj.get("timestamp")
            if isinstance(ts, (int, float)) and not isinstance(ts, bool):
                return round(max(0.0, (now - float(ts)) / 3600.0), 1)
    return None


def _fetch_spamhaus_v6_metadata_hours(timeout: int) -> float | None:
    """Fetch Spamhaus DROPv6 companion JSON for its hourly publication heartbeat."""
    import urllib.request

    try:
        req = urllib.request.Request(
            "https://www.spamhaus.org/drop/drop_v6.json",
            headers={"User-Agent": "threat-feed-me"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        return _parse_spamhaus_metadata_hours(body)
    except Exception:
        return None


def _short_error(exc: Exception) -> str:
    msg = str(exc).strip().splitlines()[0] if str(exc) else type(exc).__name__
    return msg[:140]


def _probe_one_feed(entry: dict[str, Any], timeout: int) -> tuple[dict[str, Any], set[str]]:
    from threatfeedme.feed_ingestor import FeedIngestor
    from threatfeedme.models import FeedSource

    name = str(entry["name"])
    kind = "domain" if entry.get("indicator_kind") == "domain" else "ip"
    feed_type = str(entry.get("feed_type") or "threat_intel")
    default_enabled = bool(entry.get("enabled", True))
    include_ipv6 = bool(entry.get("include_ipv6", False))

    row: dict[str, Any] = {
        "name": name,
        "kind": kind,
        "feed_type": feed_type,
        "default_enabled": default_enabled,
        "include_ipv6": include_ipv6,
        "status": "ok",
        "error": None,
        "count": 0,
        "fetch_ms": 0,
        "last_modified": None,
        "freshness_hours": None,
    }

    started = time.monotonic()
    try:
        feed = FeedSource(
            name=name,
            url=str(entry["url"]),
            feed_type=feed_type,
            update_interval=int(entry.get("update_interval") or 3600),
            scraper=entry.get("scraper"),
            enabled=True,
            indicator_kind=kind,
            include_ipv6=include_ipv6,
        )
        ingestor = FeedIngestor(
            _NoCacheDB(),
            allow_private_urls=False,
            ingest_ipv6=include_ipv6,
        )
        # Apply bounded per-probe timeout via FeedIngestor's _fetch_url default
        orig_fetch_url = ingestor._fetch_url
        ingestor._fetch_url = lambda f, _t=timeout: orig_fetch_url(f, timeout=_t)
        items = ingestor.fetch_feed(feed)
        values: set[str] = set()
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    val = (item.get("cidr") or item.get("ip") or "").strip()
                    if val:
                        values.add(val)
        validators = getattr(ingestor, "_pending_validators", None)
        last_mod = validators[1] if isinstance(validators, tuple) and len(validators) >= 2 else None
        row["count"] = len(values)
        row["last_modified"] = last_mod
        row["freshness_hours"] = _parse_freshness_hours(last_mod, time.time())
        if name == "spamhaus_drop_v6":
            meta_hours = _fetch_spamhaus_v6_metadata_hours(timeout)
            if meta_hours is not None:
                row["freshness_hours"] = meta_hours
        row["fetch_ms"] = int((time.monotonic() - started) * 1000)
        return row, values
    except Exception as exc:
        row["status"] = "error"
        row["error"] = _short_error(exc)
        row["fetch_ms"] = int((time.monotonic() - started) * 1000)
        return row, set()


def _select_public_feeds(feed_catalog_path: Path) -> list[dict[str, Any]]:
    data = yaml.safe_load(feed_catalog_path.read_text(encoding="utf-8")) or {}
    feeds = data.get("feeds") or []
    selected: list[dict[str, Any]] = []
    for f in feeds:
        if not isinstance(f, dict):
            continue
        if f.get("requires_auth") or f.get("local_file"):
            continue
        if f.get("name") in RETIRED_TOMBSTONE_FEEDS:
            continue
        if f.get("scraper") in ("crowdsec_lapi", "crowdsec_console"):
            continue
        selected.append(f)
    return selected


def merge_feed_history(
    previous_history: list[dict[str, Any]],
    today_date: str,
    feed_rows: list[dict[str, Any]],
    max_days: int = 30,
) -> list[dict[str, Any]]:
    """Upsert today's aggregate feed-health snapshot into rolling 30-day history."""
    by_date: dict[str, dict[str, Any]] = {}
    for row in previous_history or []:
        if isinstance(row, dict) and row.get("date"):
            by_date[str(row["date"])] = row

    ok_count = sum(1 for r in feed_rows if r.get("status") == "ok")
    err_count = sum(1 for r in feed_rows if r.get("status") != "ok")
    ip_total = sum(int(r.get("count") or 0) for r in feed_rows if r.get("kind") == "ip")
    dom_total = sum(int(r.get("count") or 0) for r in feed_rows if r.get("kind") == "domain")
    per_feed_ok = {str(r["name"]): (r.get("status") == "ok") for r in feed_rows}

    by_date[today_date] = {
        "date": today_date,
        "ok_count": ok_count,
        "error_count": err_count,
        "total_ip_entries": ip_total,
        "total_domain_entries": dom_total,
        "per_feed_ok": per_feed_ok,
    }
    dates = sorted(by_date.keys())[-max_days:]
    return [by_date[d] for d in dates]


def build_feeds_section(
    feed_catalog_path: Path,
    previous_history: list[dict[str, Any]] | None = None,
    skip_feeds: bool = False,
    timeout: int = 25,
    max_workers: int = 6,
    out_ip_sets: dict[str, set[str]] | None = None,
    previous_items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build Panel 2 (Public Threat Feed Truth Index) using aggregate metrics only."""
    from threatfeedme.feed_metadata import get_feed_metadata

    catalog_feeds = _select_public_feeds(feed_catalog_path)
    today_date = time.strftime("%Y-%m-%d", time.gmtime())
    prev_by_name = {
        str(it["name"]): it
        for it in (previous_items or [])
        if isinstance(it, dict) and it.get("name")
    }

    if skip_feeds:
        rows = []
        for f in catalog_feeds:
            fname = str(f["name"])
            meta = get_feed_metadata(fname)
            prev = prev_by_name.get(fname) or {}
            rows.append({
                "name": fname,
                "kind": "domain" if f.get("indicator_kind") == "domain" else "ip",
                "feed_type": str(f.get("feed_type") or "threat_intel"),
                "default_enabled": bool(f.get("enabled", True)),
                "include_ipv6": bool(f.get("include_ipv6", False)),
                "publisher": meta["publisher"],
                "license": meta["license"],
                "source_type": meta["source_type"],
                "homepage": meta.get("homepage") or "",
                "summary": meta.get("summary") or "",
                "status": "skipped",
                "error": None,
                "count": 0,
                "fetch_ms": 0,
                "last_modified": None,
                "freshness_hours": None,
                "content_hash": prev.get("content_hash"),
                "last_content_change_date": prev.get("last_content_change_date"),
                "unchanged_days": int(prev.get("unchanged_days") or 0),
                "unique_count": 0,
                "unique_pct": 0.0,
                "shared_pct": 0.0,
                "top_overlaps": [],
            })
        return {
            "summary": {
                "probed_count": 0,
                "ok_count": 0,
                "error_count": 0,
                "total_ip_entries": 0,
                "unique_ip_entries": 0,
                "total_domain_entries": 0,
                "unique_domain_entries": 0,
            },
            "items": rows,
            "overlap_matrix": {
                "ip": {"feeds": [], "rows": []},
                "domain": {"feeds": [], "rows": []},
            },
            "history": list(previous_history or []),
            "graveyard": GRAVEYARD,
        }

    ip_sets: dict[str, set[str]] = {}
    domain_sets: dict[str, set[str]] = {}
    raw_rows: dict[str, dict[str, Any]] = {}
    meta_map: dict[str, dict[str, Any]] = {}

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_probe_one_feed, f, timeout): f for f in catalog_feeds}
        for fut in as_completed(futures):
            row, values = fut.result()
            name = row["name"]
            raw_rows[name] = row
            meta_map[name] = row
            if row["kind"] == "domain":
                domain_sets[name] = values
            else:
                ip_sets[name] = values

    ip_overlap, ip_matrix = compute_feed_overlap(ip_sets, meta_map)
    dom_overlap, dom_matrix = compute_feed_overlap(domain_sets, meta_map)

    items: list[dict[str, Any]] = []
    for f in catalog_feeds:
        name = str(f["name"])
        row = raw_rows[name]
        meta = get_feed_metadata(name)
        row["publisher"] = meta["publisher"]
        row["license"] = meta["license"]
        row["source_type"] = meta["source_type"]
        row["homepage"] = meta.get("homepage") or ""
        row["summary"] = meta.get("summary") or ""

        prev = prev_by_name.get(name) or {}
        if row["status"] == "ok":
            vals = domain_sets[name] if row["kind"] == "domain" else ip_sets[name]
            chash = hashlib.sha256("\n".join(sorted(vals)).encode("utf-8")).hexdigest()[:16]
            if prev.get("content_hash") == chash and prev.get("last_content_change_date"):
                last_change = str(prev["last_content_change_date"])
                try:
                    unchanged_days = max(
                        0, (date.fromisoformat(today_date) - date.fromisoformat(last_change)).days
                    )
                except ValueError:
                    unchanged_days = 0
            else:
                last_change = today_date
                unchanged_days = 0
            row["content_hash"] = chash
            row["last_content_change_date"] = last_change
            row["unchanged_days"] = unchanged_days
        else:
            row["content_hash"] = prev.get("content_hash")
            row["last_content_change_date"] = prev.get("last_content_change_date")
            row["unchanged_days"] = int(prev.get("unchanged_days") or 0)

        ov = dom_overlap.get(name) if row["kind"] == "domain" else ip_overlap.get(name)
        if ov:
            row.update(ov)
        else:
            row.update(unique_count=0, unique_pct=0.0, shared_pct=0.0, top_overlaps=[])
        items.append(row)

    items.sort(key=lambda r: (
        r["kind"],
        not r["default_enabled"],
        r["status"] != "ok",
        -r["count"],
        r["name"],
    ))

    ip_union = set().union(*ip_sets.values()) if ip_sets else set()
    dom_union = set().union(*domain_sets.values()) if domain_sets else set()
    ok_count = sum(1 for r in items if r["status"] == "ok")
    error_count = sum(1 for r in items if r["status"] != "ok")

    history = merge_feed_history(previous_history or [], today_date, items)
    if out_ip_sets is not None:
        out_ip_sets.update(ip_sets)

    return {
        "summary": {
            "probed_count": len(items),
            "ok_count": ok_count,
            "error_count": error_count,
            "total_ip_entries": sum(len(s) for s in ip_sets.values()),
            "unique_ip_entries": len(ip_union),
            "total_domain_entries": sum(len(s) for s in domain_sets.values()),
            "unique_domain_entries": len(dom_union),
        },
        "items": items,
        "overlap_matrix": {
            "ip": ip_matrix,
            "domain": dom_matrix,
        },
        "history": history,
        "graveyard": GRAVEYARD,
    }


STACK_SERVICES: list[dict[str, Any]] = [
    {"key": "cloudflare", "label": "Cloudflare", "category": "guard", "protected_by_default": True},
    {"key": "google_frontends", "label": "Google Frontends", "category": "guard", "protected_by_default": True},
    {"key": "m365", "label": "Microsoft 365", "category": "guard", "protected_by_default": True},
    {"key": "aws_cloudfront", "label": "AWS CloudFront", "category": "guard", "protected_by_default": True},
    {"key": "github", "label": "GitHub Frontends & Pages", "category": "guard", "protected_by_default": True},
    {"key": "fastly", "label": "Fastly", "category": "guard", "protected_by_default": True},
    {"key": "dns_resolvers", "label": "Public DNS Resolvers", "category": "guard", "protected_by_default": True},
    {"key": "okta", "label": "Okta", "category": "saas", "protected_by_default": False},
    {"key": "zoom", "label": "Zoom", "category": "saas", "protected_by_default": False},
    {"key": "atlassian", "label": "Atlassian", "category": "saas", "protected_by_default": False},
    {"key": "stripe", "label": "Stripe", "category": "saas", "protected_by_default": False},
]

_SAAS_SNAPSHOTS: dict[str, str] = {
    "okta": "okta_ips",
    "zoom": "zoom_ips",
    "atlassian": "atlassian_ips",
    "stripe": "stripe_ips",
}


def load_stack_service_cidrs(snapshots_dir: Path, catalog_dir: Path) -> dict[str, list[str]]:
    """Load CIDR lists for the 11 non-rentable cloud/SaaS frontend services."""
    from threatfeedme.ownership_guard import BAKED_VENDORS

    guard_doc = _read_json(catalog_dir / "ownership_guard.json")
    guard_vendors = guard_doc.get("vendors") or {}

    def _merge(*groups: Any) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for g in groups:
            for item in g or ():
                val = str(item).strip()
                if val and val not in seen:
                    seen.add(val)
                    out.append(val)
        return out

    cidrs: dict[str, list[str]] = {
        "cloudflare": _merge(guard_vendors.get("cloudflare"), BAKED_VENDORS.get("cloudflare")),
        "google_frontends": _merge(guard_vendors.get("google_frontends")),
        "m365": _merge(guard_vendors.get("m365")),
        "aws_cloudfront": _merge(guard_vendors.get("aws_cloudfront")),
        "github": _merge(guard_vendors.get("github_frontends"), BAKED_VENDORS.get("github_pages")),
        "fastly": _merge(guard_vendors.get("fastly")),
        "dns_resolvers": _merge(BAKED_VENDORS.get("dns_resolvers")),
    }

    for key, snap_name in _SAAS_SNAPSHOTS.items():
        snap = _read_json(snapshots_dir / f"{snap_name}.json")
        vals: list[str] = []
        for entry in snap.get("entries") or ():
            raw = str(entry).split("|")[-1].strip()
            if raw:
                vals.append(raw)
        cidrs[key] = _merge(vals)

    return cidrs


def compute_friendly_fire(
    ip_sets: dict[str, set[str]],
    service_cidrs: dict[str, list[str]],
    feed_meta: dict[str, dict[str, Any]] | None = None,
    previous_history: list[dict[str, Any]] | None = None,
    today_date: str | None = None,
    max_days: int = 30,
) -> dict[str, Any]:
    """Compute daily Friendly-Fire Index across live IP feeds and cloud/SaaS frontends.

    Runs strictly in memory and emits aggregate counts/percentages only.
    """
    from threatfeedme.ownership_guard import _IntervalIndex, _parse_range_bounds

    meta = feed_meta or {}
    today = today_date or time.strftime("%Y-%m-%d", time.gmtime())

    # Build per-service IPv4/IPv6 interval indexes
    svc_indexes: dict[str, dict[int, _IntervalIndex]] = {}
    svc_prefix_counts: dict[str, int] = {}
    for svc in STACK_SERVICES:
        key = svc["key"]
        by_ver: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
        count = 0
        for raw in service_cidrs.get(key) or ():
            parsed = _parse_range_bounds(raw)
            if parsed is None:
                continue
            ver, lo, hi = parsed
            by_ver[ver].append((lo, hi, key))
            count += 1
        svc_indexes[key] = {4: _IntervalIndex(by_ver[4]), 6: _IntervalIndex(by_ver[6])}
        svc_prefix_counts[key] = count

    # Map every unique IP/CIDR -> reporting feeds
    ip_to_feeds: dict[str, list[str]] = {}
    for feed_name, vals in ip_sets.items():
        for v in vals:
            ip_to_feeds.setdefault(v, []).append(feed_name)

    svc_unique: dict[str, int] = {s["key"]: 0 for s in STACK_SERVICES}
    svc_multi: dict[str, int] = {s["key"]: 0 for s in STACK_SERVICES}
    svc_feed_counts: dict[str, dict[str, int]] = {s["key"]: {} for s in STACK_SERVICES}
    feed_vendor_counts: dict[str, dict[str, int]] = {fn: {} for fn in ip_sets}
    feed_hit_counts: dict[str, int] = {fn: 0 for fn in ip_sets}

    all_hits = 0
    multi_hits = 0
    guard_hits = 0
    saas_hits = 0
    guard_keys = {s["key"] for s in STACK_SERVICES if s["category"] == "guard"}
    saas_keys = {s["key"] for s in STACK_SERVICES if s["category"] == "saas"}

    for val, reporting_feeds in ip_to_feeds.items():
        parsed = _parse_range_bounds(val)
        if parsed is None:
            continue
        ver, lo, hi = parsed
        matched_svcs: list[str] = []
        for svc in STACK_SERVICES:
            k = svc["key"]
            if svc_indexes[k][ver].find_overlap(lo, hi) is not None:
                matched_svcs.append(k)
        if not matched_svcs:
            continue

        is_multi = len(reporting_feeds) >= 2
        all_hits += 1
        if is_multi:
            multi_hits += 1
        if any(k in guard_keys for k in matched_svcs):
            guard_hits += 1
        if any(k in saas_keys for k in matched_svcs):
            saas_hits += 1

        for fn in reporting_feeds:
            feed_hit_counts[fn] = feed_hit_counts.get(fn, 0) + 1
            for k in matched_svcs:
                vc = feed_vendor_counts.setdefault(fn, {})
                vc[k] = vc.get(k, 0) + 1

        for k in matched_svcs:
            svc_unique[k] += 1
            if is_multi:
                svc_multi[k] += 1
            fc = svc_feed_counts[k]
            for fn in reporting_feeds:
                fc[fn] = fc.get(fn, 0) + 1

    services_out: list[dict[str, Any]] = []
    for svc in STACK_SERVICES:
        k = svc["key"]
        fc = svc_feed_counts[k]
        top_feeds = [
            {"feed": fn, "count": cnt}
            for fn, cnt in sorted(fc.items(), key=lambda x: (-x[1], x[0]))[:5]
        ]
        services_out.append({
            "key": k,
            "label": svc["label"],
            "category": svc["category"],
            "protected_by_default": svc["protected_by_default"],
            "prefixes_tracked": svc_prefix_counts[k],
            "unique_ips_listed": svc_unique[k],
            "multi_feed_ips": svc_multi[k],
            "feeds_colliding": len(fc),
            "top_offending_feeds": top_feeds,
        })
    services_out.sort(key=lambda s: (-s["unique_ips_listed"], s["label"]))

    by_feed_out: list[dict[str, Any]] = []
    for fn, vals in ip_sets.items():
        total = len(vals)
        hits = feed_hit_counts.get(fn, 0)
        pct = round(100.0 * hits / total, 2) if total > 0 else 0.0
        by_feed_out.append({
            "feed": fn,
            "default_enabled": bool(meta.get(fn, {}).get("default_enabled", True)),
            "total_entries": total,
            "friendly_fire_count": hits,
            "friendly_fire_pct": pct,
            "vendors_hit": dict(sorted(feed_vendor_counts.get(fn, {}).items())),
        })
    by_feed_out.sort(key=lambda r: (-r["friendly_fire_count"], r["feed"]))

    # History upsert only when feeds were actually probed
    hist_by_date: dict[str, dict[str, Any]] = {
        str(row["date"]): row
        for row in (previous_history or [])
        if isinstance(row, dict) and row.get("date")
    }
    if ip_sets:
        hist_by_date[today] = {
            "date": today,
            "total_unique_ips": all_hits,
            "multi_feed_ips": multi_hits,
            "by_vendor": {k: svc_unique[k] for k in sorted(svc_unique) if svc_unique[k] > 0},
        }
    hist_dates = sorted(hist_by_date.keys())[-max_days:]
    history_out = [hist_by_date[d] for d in hist_dates]

    return {
        "summary": {
            "total_unique_ips": all_hits,
            "multi_feed_ips": multi_hits,
            "guard_protected_ips": guard_hits,
            "saas_ips": saas_hits,
            "vendors_hit_count": sum(1 for s in services_out if s["unique_ips_listed"] > 0),
            "feeds_with_collisions": sum(1 for r in by_feed_out if r["friendly_fire_count"] > 0),
            "total_ip_feeds": len(ip_sets),
        },
        "services": services_out,
        "by_feed": by_feed_out,
        "history": history_out,
    }


def build_radar(
    snapshots_dir: Path,
    catalog_dir: Path,
    out_path: Path,
    feed_catalog_path: Path,
    repo_dir: Path | None = None,
    history_days: int = 30,
    skip_feeds: bool = False,
    feed_timeout: int = 25,
) -> dict[str, Any]:
    """Build the complete radar.json payload and write it to out_path."""
    existing = _read_json(out_path)
    prev_feed_history = (existing.get("feeds") or {}).get("history") or []
    prev_feed_items = (existing.get("feeds") or {}).get("items") or []
    prev_ff_history = (existing.get("friendly_fire") or {}).get("history") or []

    cloud = build_cloud_section(
        snapshots_dir=snapshots_dir,
        catalog_dir=catalog_dir,
        repo_dir=repo_dir,
        history_days=history_days,
    )
    ip_sets: dict[str, set[str]] = {}
    feeds = build_feeds_section(
        feed_catalog_path=feed_catalog_path,
        previous_history=prev_feed_history,
        skip_feeds=skip_feeds,
        timeout=feed_timeout,
        out_ip_sets=ip_sets,
        previous_items=prev_feed_items,
    )
    service_cidrs = load_stack_service_cidrs(snapshots_dir, catalog_dir)
    feed_meta = {item["name"]: item for item in feeds.get("items") or []}
    friendly_fire = compute_friendly_fire(
        ip_sets=ip_sets,
        service_cidrs=service_cidrs,
        feed_meta=feed_meta,
        previous_history=prev_ff_history,
        max_days=history_days,
    )
    ff_by_feed = {row["feed"]: row for row in friendly_fire.get("by_feed") or []}
    for item in feeds.get("items") or []:
        ff_row = ff_by_feed.get(item["name"])
        if ff_row:
            item["friendly_fire_count"] = ff_row["friendly_fire_count"]
            item["friendly_fire_pct"] = ff_row["friendly_fire_pct"]
            item["friendly_fire_vendors"] = list(ff_row["vendors_hit"].keys())
            item["friendly_fire_vendor_counts"] = dict(ff_row["vendors_hit"])
        else:
            item["friendly_fire_count"] = 0
            item["friendly_fire_pct"] = 0.0
            item["friendly_fire_vendors"] = []
            item["friendly_fire_vendor_counts"] = {}

    payload = {
        "schema_version": 1,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cloud": cloud,
        "feeds": feeds,
        "friendly_fire": friendly_fire,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    return payload


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--snapshots", default="snapshots",
                    help="directory holding infra-watch <source>.json + report.json")
    ap.add_argument("--catalog", default="catalog",
                    help="directory holding catalog.json and ownership_guard.json")
    ap.add_argument("--repo", default=".",
                    help="git repo/worktree containing infra-snapshots history")
    ap.add_argument("--feed-catalog", default=str(_REPO_ROOT / "feed_catalog.yaml"),
                    help="path to feed_catalog.yaml")
    ap.add_argument("--out", default="catalog/radar.json",
                    help="output path for radar.json")
    ap.add_argument("--history-days", type=int, default=30,
                    help="days of git history to aggregate")
    ap.add_argument("--skip-feeds", action="store_true",
                    help="skip live threat-feed probing (offline/fast build)")
    ap.add_argument("--feed-timeout", type=int, default=25,
                    help="per-feed HTTP timeout in seconds")
    args = ap.parse_args(argv)

    payload = build_radar(
        snapshots_dir=Path(args.snapshots),
        catalog_dir=Path(args.catalog),
        out_path=Path(args.out),
        feed_catalog_path=Path(args.feed_catalog),
        repo_dir=Path(args.repo) if args.repo else None,
        history_days=args.history_days,
        skip_feeds=args.skip_feeds,
        feed_timeout=args.feed_timeout,
    )
    c_sum = payload["cloud"]["summary"]
    f_sum = payload["feeds"]["summary"]
    print(
        f"radar: {c_sum['vendors_count']} cloud vendors ({c_sum['total_prefixes']} prefixes, "
        f"{c_sum['lists_count']} lists), {f_sum['ok_count']}/{f_sum['probed_count']} feeds ok"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
