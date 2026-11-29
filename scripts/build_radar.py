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
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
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
    top_movers: list[list[dict[str, Any]]] = []
    per_source_deltas: dict[str, list[int]] = {}
    per_source_changes: dict[str, list[dict[str, Any]]] = {}
    recent_events: list[dict[str, Any]] = []

    for date_str, rep in history_rows:
        srcs = rep.get("sources") or {}
        day_add = 0
        day_rem = 0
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
            churn = added + removed
            per_source_deltas.setdefault(src_name, []).append(churn)
            if churn > 0:
                vendor_name = SOURCE_TO_VENDOR.get(src_name, src_name)
                add_s = list(row.get("added_sample") or [])[:5]
                rem_s = list(row.get("removed_sample") or [])[:5]
                pct_val = float(row.get("pct_change") or 0.0)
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
                })
        # Pad any source missing from this historical day
        for src_name, deltas in per_source_deltas.items():
            if len(deltas) < len(total_added) + 1:
                deltas.append(0)
        total_added.append(day_add)
        total_removed.append(day_rem)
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
    total_urls = 0
    changed_today = 0
    alerts_today = 0

    for src_name in all_sources:
        snap = _read_json(snapshots_dir / f"{src_name}.json")
        entries = snap.get("entries") or []
        counts = count_snapshot_entries(entries)
        rep_row = sources_report.get(src_name) or {}

        vendor_name = SOURCE_TO_VENDOR.get(src_name, src_name)
        prefixes_total = counts["v4"] + counts["v6"]
        if prefixes_total == 0 and rep_row.get("count"):
            prefixes_total = int(rep_row["count"])

        total_v4 += counts["v4"]
        total_v6 += counts["v6"]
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
) -> dict[str, Any]:
    """Build Panel 2 (Public Threat Feed Truth Index) using aggregate metrics only."""
    catalog_feeds = _select_public_feeds(feed_catalog_path)
    today_date = time.strftime("%Y-%m-%d", time.gmtime())

    if skip_feeds:
        rows = []
        for f in catalog_feeds:
            rows.append({
                "name": str(f["name"]),
                "kind": "domain" if f.get("indicator_kind") == "domain" else "ip",
                "feed_type": str(f.get("feed_type") or "threat_intel"),
                "default_enabled": bool(f.get("enabled", True)),
                "include_ipv6": bool(f.get("include_ipv6", False)),
                "status": "skipped",
                "error": None,
                "count": 0,
                "fetch_ms": 0,
                "last_modified": None,
                "freshness_hours": None,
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

    cloud = build_cloud_section(
        snapshots_dir=snapshots_dir,
        catalog_dir=catalog_dir,
        repo_dir=repo_dir,
        history_days=history_days,
    )
    feeds = build_feeds_section(
        feed_catalog_path=feed_catalog_path,
        previous_history=prev_feed_history,
        skip_feeds=skip_feeds,
        timeout=feed_timeout,
    )

    payload = {
        "schema_version": 1,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cloud": cloud,
        "feeds": feeds,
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
