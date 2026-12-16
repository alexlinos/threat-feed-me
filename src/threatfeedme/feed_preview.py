"""Read-only Blast Radius Preview for disabled and awaiting-review feeds (2.8.0).

Fetches a candidate or opt-in feed into memory without acquiring the live
refresh lock or writing to SQLite, then simulates SafetyFilter, Ownership
Guard, Never-Block, overlap discounting, and tier promotions.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Callable, Dict, List, Optional

from threatfeedme.feed_ingestor import FeedIngestor
from threatfeedme.models import ConfidenceTier, FeedSource
from threatfeedme.ownership_guard import OwnershipGuard
from threatfeedme.safety import SafetyFilter
from threatfeedme.scorer import ConfidenceScorer, FP_DEGRADED_FACTOR


class _NoCacheDB:
    """Stateless stub satisfying FeedIngestor._fetch_url's cache lookup."""

    def get_feed_http_cache(self, _feed_name: str):
        return None, None

    def set_feed_http_cache(self, _feed_name: str, _etag=None, _last_modified=None) -> None:
        return None


def preview_feed_impact(
    db,
    config: Optional[Dict[str, Any]],
    feed: FeedSource,
    *,
    fetch_fn: Optional[Callable[[FeedSource], List[Dict[str, Any]]]] = None,
    timeout: int = 20,
) -> Dict[str, Any]:
    """Simulate enabling ``feed`` without mutating SQLite or HTTP cache."""
    cfg = config or {}
    kind = getattr(feed, "indicator_kind", "ip") or "ip"

    if fetch_fn is not None:
        raw_items = fetch_fn(feed) or []
    else:
        ing = FeedIngestor(_NoCacheDB(), cfg)
        orig_fetch_url = ing._fetch_url
        ing._fetch_url = lambda f, _t=timeout: orig_fetch_url(f, timeout=_t)
        raw_items = ing.fetch_feed(feed) or []

    parsed_map: Dict[str, str] = {}
    for item in raw_items:
        if isinstance(item, dict):
            db_key = (item.get("ip") or "").strip()
            check_val = (item.get("cidr") or item.get("ip") or "").strip()
            if db_key:
                # Prefer CIDR notation for SafetyFilter / OwnershipGuard checks when present.
                if db_key not in parsed_map or (item.get("cidr") and "/" in str(item.get("cidr"))):
                    parsed_map[db_key] = check_val

    safety = SafetyFilter.from_config(cfg)
    guard = OwnershipGuard.from_config(cfg, db=db) if kind == "ip" else None
    never_block = {
        n.value.strip().lower()
        for n in (db.get_never_block() if hasattr(db, "get_never_block") else [])
        if (n.kind or "ip") == kind
    }

    safety_excluded = 0
    guard_vendors: Counter[str] = Counter()
    never_block_hits = 0
    eligible: set[str] = set()

    for db_key, check_val in parsed_map.items():
        if safety.excluded_reason(check_val):
            safety_excluded += 1
            continue
        if guard is not None:
            vendor = guard.match(check_val)
            if vendor:
                guard_vendors[vendor] += 1
                continue
        if db_key.lower() in never_block or check_val.lower() in never_block:
            never_block_hits += 1
            continue
        eligible.add(db_key)

    # Read current tier totals via GROUP BY and look up only eligible keys in chunks.
    existing: Dict[str, tuple[str, float]] = {}
    current_high = 0
    current_medium = 0
    current_everything = 0
    eligible_list = sorted(eligible)
    with db._cursor() as cur:
        cur.execute(
            "SELECT tier, COUNT(*) AS cnt FROM indicators WHERE kind = ? GROUP BY tier",
            (kind,),
        )
        for row in cur.fetchall():
            cnt = int(row["cnt"] or 0)
            tier = (row["tier"] or ConfidenceTier.LOW.value).lower()
            current_everything += cnt
            if tier == ConfidenceTier.HIGH.value:
                current_high += cnt
            elif tier == ConfidenceTier.MEDIUM.value:
                current_medium += cnt
        for i in range(0, len(eligible_list), 500):
            chunk = eligible_list[i:i + 500]
            placeholders = ",".join("?" for _ in chunk)
            cur.execute(
                f"SELECT ip, tier, effective_votes FROM indicators "
                f"WHERE kind = ? AND ip IN ({placeholders})",
                [kind, *chunk],
            )
            for row in cur.fetchall():
                tier = (row["tier"] or ConfidenceTier.LOW.value).lower()
                votes = float(row["effective_votes"] or 0.0)
                existing[row["ip"]] = (tier, votes)

    overlap_vals = sorted(eligible & set(existing.keys()))
    net_new = len(eligible) - len(overlap_vals)
    already_present = len(overlap_vals)

    # Compute exact overlap against enabled feeds in chunks of 500.
    overlap_counts: Counter[str] = Counter()
    if overlap_vals:
        with db._cursor() as cur:
            for i in range(0, len(overlap_vals), 500):
                chunk = overlap_vals[i:i + 500]
                placeholders = ",".join("?" for _ in chunk)
                cur.execute(
                    f"SELECT s.source_name, COUNT(DISTINCT i.ip) AS cnt "
                    f"FROM indicator_sources s "
                    f"JOIN indicators i ON i.id = s.indicator_id "
                    f"WHERE i.kind = ? AND i.ip IN ({placeholders}) "
                    f"GROUP BY s.source_name",
                    [kind, *chunk],
                )
                for row in cur.fetchall():
                    if row["source_name"] != feed.name:
                        overlap_counts[row["source_name"]] += int(row["cnt"] or 0)

    denom = len(eligible) or 1
    top_overlaps: List[Dict[str, Any]] = [
        {"feed": fname, "count": cnt, "pct": round(cnt / denom * 100.0, 1)}
        for fname, cnt in overlap_counts.most_common(3)
        if cnt > 0
    ]
    max_overlap_ratio = (top_overlaps[0]["pct"] / 100.0) if top_overlaps else 0.0

    scorer = ConfidenceScorer(db, cfg)
    med_b, high_b = scorer._stored_breaks(kind=kind)
    med_b, high_b = scorer._clamp_breaks(med_b, high_b, kind=kind)

    fp_ok = scorer.feed_penalty.get(feed.name, 1.0) >= FP_DEGRADED_FACTOR
    hc_cfg = ((cfg.get("scoring") or {}).get("high_confidence") or {})
    auth_domains = set(hc_cfg.get("authoritative_domain_feeds") or [])
    is_authoritative = kind == "domain" and feed.name in auth_domains and fp_ok

    med_cfg = ((cfg.get("scoring") or {}).get("medium_confidence") or {})
    auth_ips = set(med_cfg.get("authoritative_ip_feeds") or [])
    is_authoritative_ip = kind == "ip" and feed.name in auth_ips and fp_ok

    shared_platform_guarded = 0
    promoted_high = 0
    promoted_medium = 0

    if is_authoritative:
        for val in eligible:
            if scorer._is_shared_platform(val):
                shared_platform_guarded += 1
                continue
            cur_tier = existing.get(val, (ConfidenceTier.LOW.value, 0.0))[0]
            if cur_tier != ConfidenceTier.HIGH.value:
                promoted_high += 1
                if cur_tier == ConfidenceTier.MEDIUM.value:
                    promoted_medium -= 1
    elif is_authoritative_ip:
        added_vote = max(0.15, 1.0 - max_overlap_ratio)
        for val in eligible:
            if val in existing:
                cur_tier, cur_votes = existing[val]
                new_votes = cur_votes + added_vote
                if cur_tier == ConfidenceTier.LOW.value:
                    if new_votes > high_b:
                        promoted_high += 1
                    else:
                        promoted_medium += 1
                elif cur_tier == ConfidenceTier.MEDIUM.value and new_votes > high_b:
                    promoted_high += 1
                    promoted_medium -= 1
            else:
                promoted_medium += 1
    else:
        added_vote = max(0.15, 1.0 - max_overlap_ratio)
        for val in overlap_vals:
            cur_tier, cur_votes = existing[val]
            new_votes = cur_votes + added_vote
            if cur_tier == ConfidenceTier.LOW.value:
                if new_votes >= high_b:
                    promoted_high += 1
                elif new_votes >= med_b:
                    promoted_medium += 1
            elif cur_tier == ConfidenceTier.MEDIUM.value and new_votes >= high_b:
                promoted_high += 1
                promoted_medium -= 1

    guard_hits = sum(guard_vendors.values())
    warnings: List[str] = []
    if is_authoritative:
        warnings.append(
            "Authoritative domain feed: non-shared-platform entries promote directly to High on 1 vote."
        )
    elif is_authoritative_ip:
        warnings.append(
            "Authoritative IP feed: entries promote directly to Medium on 1 sighting (still gated by Ownership Guard and Never-Block)."
        )
    if top_overlaps and top_overlaps[0]["pct"] >= 80.0:
        warnings.append(
            f"High overlap: {top_overlaps[0]['pct']}% of entries are already in {top_overlaps[0]['feed']}."
        )
    if guard_hits:
        warnings.append(
            f"Ownership Guard will suppress {guard_hits} protected cloud/SaaS entries automatically."
        )

    current_medium_cum = current_high + current_medium
    delta_medium_cum = promoted_high + promoted_medium
    proj_high = current_high + promoted_high
    proj_medium_cum = max(0, current_medium_cum + delta_medium_cum)
    proj_everything = current_everything + net_new

    return {
        "feed": feed.name,
        "kind": kind,
        "parsed_count": len(parsed_map),
        "eligible_count": len(eligible),
        "net_new": net_new,
        "already_present": already_present,
        "safety_excluded": safety_excluded,
        "ownership_guard_hits": guard_hits,
        "ownership_guard_vendors": dict(guard_vendors),
        "never_block_hits": never_block_hits,
        "authoritative": is_authoritative or is_authoritative_ip,
        "shared_platform_guarded": shared_platform_guarded,
        "top_overlaps": top_overlaps,
        "tiers": {
            "current": {"high": current_high, "medium": current_medium_cum, "everything": current_everything},
            "delta": {"high": promoted_high, "medium": delta_medium_cum, "everything": net_new},
            "projected": {"high": proj_high, "medium": proj_medium_cum, "everything": proj_everything},
        },
        "warnings": warnings,
    }
