"""Unified on-the-fly Feed Governance & Provenance Report (2.8.0).

100% local and aggregate-only: joins baked provenance/license metadata from
``feed_metadata`` with live SQLite telemetry, Ownership Guard state, and
false-positive reputation metrics without making outbound network requests or
exposing raw IP/domain indicators.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from threatfeedme import __version__, catalog_sync, ownership_guard
from threatfeedme.feed_metadata import (
    FEED_METADATA,
    RETIRED_CATALOG_FEEDS,
    format_source_type,
    get_feed_metadata,
)
from threatfeedme.ownership_guard import OwnershipGuard
from threatfeedme.scorer import fp_penalty_factor
from threatfeedme.telemetry import feed_telemetry


# How a shipped feed's row can have arrived (feeds.added_by). A shipped feed
# that later left the metadata table is still not the operator's own.
_SHIPPED_BY = frozenset({"seed", "sync-defaults", "sync-catalog"})


def _top_overlap_map(matrix: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Return {feed_name: {'feed': partner, 'pct': int}} for highest overlap > 0."""
    top: Dict[str, Dict[str, Any]] = {}
    for row in matrix or []:
        name = row.get("name")
        best_other = None
        best_pct = 0
        for cell in row.get("cells") or []:
            pct = cell.get("pct")
            if pct is not None and pct > best_pct:
                best_pct = int(pct)
                best_other = cell.get("other")
        if name and best_other and best_pct > 0:
            top[name] = {"feed": best_other, "pct": best_pct}
    return top


def build_feed_report(db, config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Assemble the complete Feed Governance & Provenance Report dictionary."""
    cfg = config or {}
    feed_sources = db.get_feed_sources()
    tele = feed_telemetry(db)
    tele_by_name = {r["name"]: r for r in tele.get("rows") or []}
    top_overlaps = _top_overlap_map(tele.get("matrix") or [])

    provenance = db.get_feed_provenance()
    fp_counts = db.get_feed_fp_counts()
    report_counts = db.get_feed_report_counts()

    guard_status = ownership_guard.status(db, cfg)
    guard = OwnershipGuard.from_config(cfg, db=db)
    prefix_count = sum(guard.vendor_counts.values())

    scoring_cfg = cfg.get("scoring") or {}
    hc_cfg = scoring_cfg.get("high_confidence") or {}
    authoritative_domains = set(hc_cfg.get("authoritative_domain_feeds") or [])

    catalog_feeds: List[Dict[str, Any]] = []
    custom_feeds: List[Dict[str, Any]] = []
    non_commercial_enabled: List[str] = []
    attributions: List[Dict[str, str]] = []
    seen_attrs = set()

    enabled_ip = 0
    enabled_domain = 0

    for fsrc in feed_sources:
        name = fsrc.name
        if name in RETIRED_CATALOG_FEEDS and not fsrc.enabled:
            continue
        kind = getattr(fsrc, "indicator_kind", "ip") or "ip"
        meta = get_feed_metadata(name)
        t_row = tele_by_name.get(name) or {}
        fp = fp_counts.get(name, 0)
        reported = report_counts.get(name, 0)
        penalty = round(fp_penalty_factor(fp, reported), 3) if fp else 1.0

        row = {
            "name": name,
            "url": fsrc.url,
            "kind": kind,
            "feed_type": fsrc.feed_type.value,
            "enabled": bool(fsrc.enabled),
            "requires_auth": bool(fsrc.requires_auth),
            "added_by": provenance.get(name) or "unknown",
            "authoritative": kind == "domain" and name in authoritative_domains,
            "publisher": meta["publisher"],
            "homepage": meta["homepage"],
            "source_type": meta["source_type"],
            "source_type_label": meta.get("source_type_label") or format_source_type(meta["source_type"]),
            "license": meta["license"],
            "commercial_ok": meta["commercial_ok"],
            "attribution": meta["attribution"],
            "summary": meta["summary"],
            "indicators": t_row.get("indicators", 0),
            "exclusive": t_row.get("exclusive", 0),
            "exclusive_pct": t_row.get("exclusive_pct", 0),
            "first_reports": t_row.get("first_reports", 0),
            "new": t_row.get("new", 0),
            "top_overlap": top_overlaps.get(name),
            "twin": t_row.get("twin"),
            "fp_count": fp,
            "fp_penalty_factor": penalty,
            "health": t_row.get("health") or {"state": "unknown", "level": "muted", "detail": "no telemetry"},
        }

        if fsrc.enabled:
            if kind == "domain":
                enabled_domain += 1
            else:
                enabled_ip += 1
            if meta["commercial_ok"] is False:
                non_commercial_enabled.append(name)
            attr_text = (meta.get("attribution") or "").strip()
            if attr_text and attr_text not in seen_attrs:
                seen_attrs.add(attr_text)
                attributions.append({
                    "feed": name,
                    "publisher": meta["publisher"],
                    "license": meta["license"],
                    "attribution": attr_text,
                    "homepage": meta["homepage"],
                })

        if name in FEED_METADATA or provenance.get(name) in _SHIPPED_BY:
            catalog_feeds.append(row)
        else:
            custom_feeds.append(row)

    # The percentage is a share of the SMALLER feed, so the larger one "holds"
    # it: "98% in phishunt" on a feed 100 times phishunt's size was backwards.
    sizes = {n: t.get("indicators", 0) for n, t in tele_by_name.items()}
    for r in catalog_feeds + custom_feeds:
        top = r["top_overlap"]
        if top:
            top["holds"] = r["indicators"] > sizes.get(top["feed"], 0)

    # Sort enabled feeds first, then by exclusive indicator contribution.
    catalog_feeds.sort(key=lambda r: (not r["enabled"], r["kind"], -r["exclusive"], r["name"]))
    custom_feeds.sort(key=lambda r: (not r["enabled"], r["kind"], -r["exclusive"], r["name"]))

    enabled_total = enabled_ip + enabled_domain
    disabled_total = sum(1 for r in catalog_feeds + custom_feeds if not r["enabled"])

    kind_tier_counts: Dict[str, Dict[str, int]] = {"ip": {}, "domain": {}}
    with db._cursor() as cur:
        cur.execute("SELECT kind, tier, COUNT(*) AS cnt FROM indicators GROUP BY kind, tier")
        for row in cur.fetchall():
            k = (row["kind"] or "ip").lower()
            t = (row["tier"] or "low").lower()
            bucket = kind_tier_counts.setdefault(k, {})
            bucket[t] = bucket.get(t, 0) + int(row["cnt"] or 0)

    ip_high = kind_tier_counts["ip"].get("high", 0)
    ip_medium = ip_high + kind_tier_counts["ip"].get("medium", 0)
    ip_total = sum(kind_tier_counts["ip"].values())
    dom_high = kind_tier_counts["domain"].get("high", 0)
    dom_medium = dom_high + kind_tier_counts["domain"].get("medium", 0)
    dom_total = sum(kind_tier_counts["domain"].values())

    executive = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "version": __version__,
        "catalog_version": db.get_setting(catalog_sync.CATALOG_VERSION_KEY),
        "enabled_feeds": enabled_total,
        "disabled_feeds": disabled_total,
        "custom_feeds": len(custom_feeds),
        "enabled_ip_feeds": enabled_ip,
        "enabled_domain_feeds": enabled_domain,
        "tiers": {
            "total": ip_total + dom_total,
            "high": ip_high + dom_high,
            "medium": ip_medium + dom_medium,
            "ip_total": ip_total,
            "ip_high": ip_high,
            "ip_medium": ip_medium,
            "domain_total": dom_total,
            "domain_high": dom_high,
            "domain_medium": dom_medium,
        },
        "ownership_guard": {
            "enabled": bool(guard_status.get("enabled")),
            "bundle_loaded": bool(guard_status.get("bundle_loaded")),
            "vendor_count": len(guard_status.get("vendors") or []),
            "prefix_count": prefix_count,
            "vendors": guard_status.get("vendors") or [],
        },
        "non_commercial_enabled": sorted(non_commercial_enabled),
    }

    return {
        "executive": executive,
        "attributions": attributions,
        "catalog_feeds": catalog_feeds,
        "custom_feeds": custom_feeds,
    }


def _commercial_label(val: Any) -> str:
    if val is True:
        return "Yes"
    if val is False:
        return "Non-commercial"
    return "Check terms"


def render_feed_report_markdown(report: Dict[str, Any]) -> str:
    """Render ``build_feed_report()`` output as audit-ready Markdown."""
    ex = report["executive"]
    tiers = ex["tiers"]
    og = ex["ownership_guard"]
    all_feeds = report["catalog_feeds"] + report["custom_feeds"]
    enabled = [r for r in all_feeds if r["enabled"]]
    disabled = [r for r in report["catalog_feeds"] if not r["enabled"]]

    lines: List[str] = [
        "# Threat Feed Me - Feed Governance & Provenance Report",
        "",
        f"Generated: {ex['generated_at']} | App version: v{ex['version']} | "
        f"Catalog version: {ex['catalog_version'] or 'baked'}",
        "",
        "## 1. Executive Posture",
        "",
        f"- **Active feeds:** {ex['enabled_feeds']} enabled "
        f"({ex['enabled_ip_feeds']} IP, {ex['enabled_domain_feeds']} domain); "
        f"{ex['disabled_feeds']} opt-in/disabled; {ex['custom_feeds']} custom",
        f"- **IP output tiers:** High {tiers['ip_high']:,} | Medium {tiers['ip_medium']:,} | Everything {tiers['ip_total']:,}",
        f"- **Domain output tiers:** High {tiers['domain_high']:,} | Medium {tiers['domain_medium']:,} | Everything {tiers['domain_total']:,}",
        f"- **Ownership Guard:** {'Enabled' if og['enabled'] else 'Disabled'} "
        f"({og['vendor_count']} cloud/SaaS vendors, {og['prefix_count']:,} protected prefixes; "
        f"remote bundle {'loaded' if og['bundle_loaded'] else 'builtin only'})",
    ]
    if ex["non_commercial_enabled"]:
        lines.append(
            "- **Non-commercial license notice:** "
            + ", ".join(ex["non_commercial_enabled"])
            + " carry non-commercial or no-redistribution terms."
        )
    lines.append("")

    lines.extend([
        "## 2. Enabled Source & License Register",
        "",
        "| Feed | Kind | Publisher | Type | License | Commercial Use | Auth |",
        "|---|---|---|---|---|---|---|",
    ])
    for r in enabled:
        lines.append(
            f"| `{r['name']}` | {r['kind']} | {r['publisher']} | "
            f"{r.get('source_type_label') or r['source_type']} | "
            f"{r['license']} | {_commercial_label(r['commercial_ok'])} | "
            f"{'Key' if r['requires_auth'] else 'Keyless'} |"
        )
    lines.append("")

    lines.extend([
        "## 3. Signal Quality & Overlap (Live)",
        "",
        "| Feed | Entries | Unique | Top Overlap | FP Count | FP Factor | Health |",
        "|---|---:|---:|---|---:|---:|---|",
    ])
    for r in enabled:
        top = r["top_overlap"]
        ov = (f"{'holds ' if top['holds'] else ''}{top['pct']}% {'of' if top['holds'] else 'in'} `{top['feed']}`"
              if top else "none")
        lines.append(
            f"| `{r['name']}` | {r['indicators']:,} | {r['exclusive_pct']}% ({r['exclusive']:,}) | "
            f"{ov} | {r['fp_count']} | {r['fp_penalty_factor']:.2f} | {r['health']['state']} |"
        )
    lines.append("")

    lines.append("## 4. Required & Recommended Attributions")
    lines.append("")
    if report["attributions"]:
        for a in report["attributions"]:
            lines.append(f"- **{a['feed']}** ({a['license']}): {a['attribution']}")
    else:
        lines.append("No enabled feeds currently require explicit attribution.")
    lines.append("")

    lines.extend([
        "## 5. Custom / Operator-Added Feeds",
        "",
    ])
    if report["custom_feeds"]:
        lines.append("| Feed | Kind | Enabled | Entries | Health | Added By |")
        lines.append("|---|---|---|---:|---|---|")
        for r in report["custom_feeds"]:
            lines.append(
                f"| `{r['name']}` | {r['kind']} | {'Yes' if r['enabled'] else 'No'} | "
                f"{r['indicators']:,} | {r['health']['state']} | {r['added_by']} |"
            )
    else:
        lines.append("No custom or operator-added feeds configured.")
    lines.append("")

    if disabled:
        lines.extend([
            "## 6. Opt-In / Disabled Catalog Feeds",
            "",
            "| Feed | Kind | Publisher | License | Auth Required |",
            "|---|---|---|---|---|",
        ])
        for r in disabled:
            lines.append(
                f"| `{r['name']}` | {r['kind']} | {r['publisher']} | {r['license']} | "
                f"{'Yes' if r['requires_auth'] else 'No'} |"
            )
        lines.append("")

    return "\n".join(lines)
