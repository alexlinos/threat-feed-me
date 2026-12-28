"""Read-only Blast Radius Preview for disabled and awaiting-review feeds (2.8.0).

Fetches a candidate or opt-in feed into memory without acquiring the live
refresh lock or writing to SQLite, then simulates SafetyFilter, Ownership
Guard, Never-Block, overlap discounting, and tier promotions.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Callable, Dict, List, Optional

from threatfeedme.database import CURRENT_ATTRIBUTION_SQL
from threatfeedme.feed_ingestor import NOT_MODIFIED
from threatfeedme.models import ConfidenceTier, FeedSource
from threatfeedme.ownership_guard import OwnershipGuard
from threatfeedme.pipeline import build_ingestor, scorer_config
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
        raw_items = fetch_fn(feed)
    else:
        ing = build_ingestor(db, cfg, fetch_db=_NoCacheDB())
        orig_fetch_url = ing._fetch_url
        ing._fetch_url = lambda f, _t=timeout, **kw: orig_fetch_url(f, timeout=_t, **kw)
        raw_items = ing.fetch_feed(feed)

    if raw_items is NOT_MODIFIED or raw_items is None:
        raw_items = []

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
    nb_matcher = db.get_never_block_matcher() if hasattr(db, "get_never_block_matcher") else None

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
        if nb_matcher and (nb_matcher.matches(check_val)
                           or (db_key != check_val and nb_matcher.matches(db_key))):
            never_block_hits += 1
            continue
        eligible.add(db_key)

    # Read current tier totals via GROUP BY and look up only eligible keys in chunks.
    existing: Dict[str, tuple[str, float]] = {}
    current_high = 0
    current_medium = 0
    current_everything = 0
    eligible_list = sorted(eligible)
    # Entries only switched-off feeds list are not served, so they are not part
    # of today's lists, and this feed listing them adds them.
    unserved = {ip: tier for ip, k, tier in
                db.disabled_only_rows(db.disabled_feed_names()) if k == kind}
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

    for ip, tier in unserved.items():
        existing.pop(ip, None)
        current_everything -= 1
        current_high -= tier == ConfidenceTier.HIGH.value
        current_medium -= tier == ConfidenceTier.MEDIUM.value

    overlap_vals = sorted(eligible & set(existing.keys()))
    net_new = len(eligible) - len(overlap_vals)
    already_present = len(overlap_vals)

    scorer = ConfidenceScorer(db, scorer_config(db, cfg))
    med_b, high_b = scorer.thresholds_for(kind)
    netblocks = scorer._load_netblock_sources() if kind == "ip" else None

    # Compute exact overlap and active existing sources per indicator in chunks of 500.
    overlap_counts: Counter[str] = Counter()
    existing_sources: Dict[str, set[str]] = {}
    current_sql = f" AND {CURRENT_ATTRIBUTION_SQL}" if scorer.current_votes else ""
    if overlap_vals:
        with db._cursor() as cur:
            for i in range(0, len(overlap_vals), 500):
                chunk = overlap_vals[i:i + 500]
                placeholders = ",".join("?" for _ in chunk)
                cur.execute(
                    f"SELECT i.ip, s.source_name "
                    f"FROM indicator_sources s "
                    f"JOIN indicators i ON i.id = s.indicator_id "
                    f"WHERE i.kind = ? AND i.ip IN ({placeholders}){current_sql}",
                    [kind, *chunk],
                )
                for row in cur.fetchall():
                    src = row["source_name"]
                    if src != feed.name and src not in scorer.disabled_sources:
                        ip_val = row["ip"]
                        srcs = existing_sources.setdefault(ip_val, set())
                        if src not in srcs:
                            srcs.add(src)
                            overlap_counts[src] += 1

    denom = len(eligible) or 1
    top_overlaps: List[Dict[str, Any]] = [
        {"feed": fname, "count": cnt, "pct": round(cnt / denom * 100.0, 1)}
        for fname, cnt in overlap_counts.most_common(3)
        if cnt > 0
    ]

    # Seed the throwaway scorer instance with this candidate feed's overlap
    # and type so promotion math reuses the exact production vote and tier logic.
    overlap_map = dict(scorer._load_overlap())
    scorer._source_sizes = dict(scorer._source_sizes)
    scorer._source_sizes[feed.name] = len(eligible)
    for fname, cnt in overlap_counts.items():
        smaller = min(len(eligible), scorer._source_sizes.get(fname, len(eligible)))
        if smaller:
            ratio = min(1.0, cnt / smaller)
            overlap_map[(feed.name, fname)] = overlap_map[(fname, feed.name)] = ratio
    scorer._overlap = overlap_map
    scorer._votes_memo = {}
    scorer.source_types[feed.name] = feed.feed_type.value
    if feed.name not in scorer.source_weights:
        penalty = scorer.feed_penalty.get(feed.name, 1.0)
        scorer.source_weights[feed.name] = float(feed.weight) * penalty

    fp_ok = scorer.feed_penalty.get(feed.name, 1.0) >= FP_DEGRADED_FACTOR
    config_urls = cfg.get("config_feed_urls") or {
        f.get("name"): f.get("url")
        for f in cfg.get("feeds", []) or []
        if isinstance(f, dict)
    }
    prov_ok = not getattr(feed, "local_file", False) and (
        not config_urls or config_urls.get(feed.name) == feed.url
    )

    hc_cfg = ((cfg.get("scoring") or {}).get("high_confidence") or {})
    auth_domains = set(hc_cfg.get("authoritative_domain_feeds") or [])
    is_authoritative = kind == "domain" and feed.name in auth_domains and fp_ok and prov_ok

    med_cfg = ((cfg.get("scoring") or {}).get("medium_confidence") or {})
    auth_ips = set(med_cfg.get("authoritative_ip_feeds") or [])
    is_authoritative_ip = kind == "ip" and feed.name in auth_ips and fp_ok and prov_ok

    if is_authoritative:
        scorer.authoritative_sources = set(scorer.authoritative_sources) | {feed.name}
    if is_authoritative_ip:
        scorer.authoritative_ip_sources = set(scorer.authoritative_ip_sources) | {feed.name}

    shared_platform_guarded = 0
    promoted_high = 0
    promoted_medium = 0

    for val in eligible:
        cur_tier = existing.get(val, (ConfidenceTier.LOW.value, 0.0))[0]
        if is_authoritative and scorer._is_shared_platform(val):
            shared_platform_guarded += 1
        base_sources = set(existing_sources.get(val, set()))
        if netblocks is not None:
            base_sources |= {
                s for s in scorer._netblock_sources_for(val, netblocks)
                if s != feed.name and s not in scorer.disabled_sources
            }
        new_sources = sorted(base_sources | {feed.name})
        new_votes = scorer._effective_votes(new_sources)
        new_tier = scorer._tier_from_votes(
            new_votes, new_sources, med_b, high_b, kind=kind, value=val
        ).value
        if cur_tier == ConfidenceTier.LOW.value:
            if new_tier == ConfidenceTier.HIGH.value:
                promoted_high += 1
            elif new_tier == ConfidenceTier.MEDIUM.value:
                promoted_medium += 1
        elif cur_tier == ConfidenceTier.MEDIUM.value and new_tier == ConfidenceTier.HIGH.value:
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
